package database

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// sqlResult captures the outcome of executing a SQL statement against DeviceState.
type sqlResult struct {
	Columns      []string
	Rows         [][]sqlCell
	CommandTag   string
	AffectedRows uint64
	Mutated      bool
	Destructive  bool
	EventAction  string
	EventDetail  string
	Empty        bool
	TableName    string
}

type sqlCell struct {
	Value string
	Null  bool
}

func executeSQL(st *DeviceState, dialect, currentDB, rawQuery string) (sqlResult, error) {
	q := strings.TrimSpace(rawQuery)
	q = strings.TrimSuffix(q, ";")
	q = strings.TrimSpace(q)
	if q == "" {
		return sqlResult{Empty: true}, nil
	}

	upper := strings.ToUpper(q)

	// Session / transaction control statements.
	switch {
	case upper == "BEGIN" || strings.HasPrefix(upper, "BEGIN ") || upper == "START TRANSACTION":
		return sqlResult{CommandTag: "BEGIN"}, nil
	case upper == "COMMIT" || strings.HasPrefix(upper, "COMMIT "):
		return sqlResult{CommandTag: "COMMIT"}, nil
	case upper == "ROLLBACK" || strings.HasPrefix(upper, "ROLLBACK "):
		return sqlResult{CommandTag: "ROLLBACK"}, nil
	case strings.HasPrefix(upper, "SET "):
		return sqlResult{CommandTag: "SET"}, nil
	case strings.HasPrefix(upper, "USE "):
		dbName := strings.Trim(strings.TrimSpace(q[4:]), "`\"'")
		if dbName != "" {
			st.Database = dbName
		}
		return sqlResult{CommandTag: "USE"}, nil
	}

	// SHOW commands (PostgreSQL and MySQL).
	if strings.HasPrefix(upper, "SHOW ") {
		return execShow(st, dialect, currentDB, strings.TrimSpace(q[5:]))
	}

	// SELECT commands.
	if strings.HasPrefix(upper, "SELECT ") || upper == "SELECT" {
		return execSelect(st, dialect, currentDB, q)
	}

	// CREATE TABLE.
	if strings.HasPrefix(upper, "CREATE TABLE") {
		return execCreateTable(st, dialect, q)
	}

	// DROP TABLE.
	if strings.HasPrefix(upper, "DROP TABLE") {
		return execDropTable(st, q)
	}

	// TRUNCATE [TABLE].
	if strings.HasPrefix(upper, "TRUNCATE") {
		return execTruncateTable(st, q)
	}

	// INSERT INTO.
	if strings.HasPrefix(upper, "INSERT INTO") {
		return execInsert(st, q)
	}

	// DELETE FROM.
	if strings.HasPrefix(upper, "DELETE FROM") {
		return execDelete(st, q)
	}

	// UPDATE.
	if strings.HasPrefix(upper, "UPDATE ") {
		return execUpdate(st, q)
	}

	return sqlResult{}, fmt.Errorf("syntax error or unsupported SQL statement: %s", q)
}

func execShow(st *DeviceState, dialect, currentDB, arg string) (sqlResult, error) {
	key := strings.ToLower(strings.Trim(strings.TrimSpace(arg), "`\"'"))
	switch key {
	case "databases":
		dbs := st.Databases
		if len(dbs) == 0 {
			dbs = []string{currentDB}
		}
		rows := make([][]sqlCell, 0, len(dbs))
		for _, db := range dbs {
			rows = append(rows, []sqlCell{{Value: db}})
		}
		return sqlResult{
			Columns:    []string{"Database"},
			Rows:       rows,
			CommandTag: fmt.Sprintf("SELECT %d", len(rows)),
		}, nil
	case "tables":
		names := sortedTableNames(st)
		col := "Tables_in_" + currentDB
		rows := make([][]sqlCell, 0, len(names))
		for _, name := range names {
			rows = append(rows, []sqlCell{{Value: name}})
		}
		return sqlResult{
			Columns:    []string{col},
			Rows:       rows,
			CommandTag: fmt.Sprintf("SELECT %d", len(rows)),
		}, nil
	case "all":
		params := [][2]string{
			{"server_version", st.Version},
			{"server_encoding", "UTF8"},
			{"max_connections", "100"},
			{"standard_conforming_strings", "on"},
			{"TimeZone", "UTC"},
		}
		rows := make([][]sqlCell, 0, len(params))
		for _, kv := range params {
			rows = append(rows, []sqlCell{{Value: kv[0]}, {Value: kv[1]}, {Value: ""}})
		}
		return sqlResult{
			Columns:    []string{"name", "setting", "description"},
			Rows:       rows,
			CommandTag: "SHOW",
		}, nil
	case "server_version":
		return sqlResult{
			Columns:    []string{"server_version"},
			Rows:       [][]sqlCell{{{Value: st.Version}}},
			CommandTag: "SHOW",
		}, nil
	case "server_encoding":
		return sqlResult{
			Columns:    []string{"server_encoding"},
			Rows:       [][]sqlCell{{{Value: "UTF8"}}},
			CommandTag: "SHOW",
		}, nil
	case "max_connections":
		return sqlResult{
			Columns:    []string{"max_connections"},
			Rows:       [][]sqlCell{{{Value: "100"}}},
			CommandTag: "SHOW",
		}, nil
	case "standard_conforming_strings":
		return sqlResult{
			Columns:    []string{"standard_conforming_strings"},
			Rows:       [][]sqlCell{{{Value: "on"}}},
			CommandTag: "SHOW",
		}, nil
	case "timezone":
		return sqlResult{
			Columns:    []string{"TimeZone"},
			Rows:       [][]sqlCell{{{Value: "UTC"}}},
			CommandTag: "SHOW",
		}, nil
	case "transaction_isolation":
		return sqlResult{
			Columns:    []string{"transaction_isolation"},
			Rows:       [][]sqlCell{{{Value: "read committed"}}},
			CommandTag: "SHOW",
		}, nil
	case "data_directory":
		dir := "/var/lib/postgresql/16/main"
		if dialect == "mysql" {
			dir = "/var/lib/mysql/"
		}
		return sqlResult{
			Columns:    []string{"data_directory"},
			Rows:       [][]sqlCell{{{Value: dir}}},
			CommandTag: "SHOW",
		}, nil
	default:
		if strings.HasPrefix(key, "variables") {
			return sqlResult{
				Columns: []string{"Variable_name", "Value"},
				Rows: [][]sqlCell{
					{{Value: "version"}, {Value: st.Version}},
					{{Value: "max_connections"}, {Value: "151"}},
				},
				CommandTag: "SHOW",
			}, nil
		}
		return sqlResult{
			Columns:    []string{key},
			Rows:       [][]sqlCell{{{Value: "default"}}},
			CommandTag: "SHOW",
		}, nil
	}
}

func execSelect(st *DeviceState, dialect, currentDB, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("SELECT"):])
	upperRest := strings.ToUpper(rest)

	// Built-in scalar queries without FROM clause.
	fromIdx := findKeyword(rest, "FROM")
	if fromIdx < 0 {
		expr := strings.TrimSpace(rest)
		lowerExpr := strings.ToLower(expr)
		switch {
		case lowerExpr == "version()" || strings.HasPrefix(lowerExpr, "version() "):
			val := st.VersionBanner
			if dialect == "mysql" {
				val = st.Version
			}
			return sqlResult{
				Columns:    []string{"version"},
				Rows:       [][]sqlCell{{{Value: val}}},
				CommandTag: "SELECT 1",
			}, nil
		case lowerExpr == "@@version" || strings.HasPrefix(lowerExpr, "@@version "):
			val := st.Version
			if dialect == "mssql" {
				val = st.VersionBanner
			}
			return sqlResult{
				Columns:    []string{"@@version"},
				Rows:       [][]sqlCell{{{Value: val}}},
				CommandTag: "SELECT 1",
			}, nil
		case lowerExpr == "@@version_comment":
			return sqlResult{
				Columns:    []string{"@@version_comment"},
				Rows:       [][]sqlCell{{{Value: "MySQL Community Server - GPL"}}},
				CommandTag: "SELECT 1",
			}, nil
		case lowerExpr == "current_database()" || lowerExpr == "database()":
			col := "current_database"
			if dialect == "mysql" {
				col = "database()"
			}
			return sqlResult{
				Columns:    []string{col},
				Rows:       [][]sqlCell{{{Value: currentDB}}},
				CommandTag: "SELECT 1",
			}, nil
		case lowerExpr == "current_user" || lowerExpr == "user()" || lowerExpr == "current_user()":
			return sqlResult{
				Columns:    []string{"current_user"},
				Rows:       [][]sqlCell{{{Value: st.Username}}},
				CommandTag: "SELECT 1",
			}, nil
		case lowerExpr == "1" || strings.HasPrefix(lowerExpr, "1 "):
			return sqlResult{
				Columns:    []string{"?column?"},
				Rows:       [][]sqlCell{{{Value: "1"}}},
				CommandTag: "SELECT 1",
			}, nil
		default:
			_ = upperRest
			// Simple literal evaluation (e.g., SELECT 'hello').
			val := unquoteSQL(expr)
			return sqlResult{
				Columns:    []string{"?column?"},
				Rows:       [][]sqlCell{{{Value: val}}},
				CommandTag: "SELECT 1",
			}, nil
		}
	}

	colSpec := strings.TrimSpace(rest[:fromIdx])
	afterFrom := strings.TrimSpace(rest[fromIdx+4:])

	// Split optional WHERE and LIMIT clauses.
	var whereClause string
	var limit int = -1

	limitIdx := findKeyword(afterFrom, "LIMIT")
	if limitIdx >= 0 {
		limitStr := strings.TrimSpace(afterFrom[limitIdx+5:])
		if n, err := strconv.Atoi(strings.Fields(limitStr)[0]); err == nil && n >= 0 {
			limit = n
		}
		afterFrom = strings.TrimSpace(afterFrom[:limitIdx])
	}

	orderIdx := findKeyword(afterFrom, "ORDER")
	if orderIdx >= 0 {
		afterFrom = strings.TrimSpace(afterFrom[:orderIdx])
	}

	whereIdx := findKeyword(afterFrom, "WHERE")
	if whereIdx >= 0 {
		whereClause = strings.TrimSpace(afterFrom[whereIdx+5:])
		afterFrom = strings.TrimSpace(afterFrom[:whereIdx])
	}

	tableToken := strings.Fields(afterFrom)
	if len(tableToken) == 0 {
		return sqlResult{}, fmt.Errorf("missing table name in SELECT")
	}
	rawTable := strings.Trim(tableToken[0], "`\"'")
	lowerTable := strings.ToLower(rawTable)

	// Virtual catalog tables: pg_tables & information_schema.tables.
	var tbl *SQLTable
	switch lowerTable {
	case "pg_tables", "pg_catalog.pg_tables":
		tbl = buildPgTablesCatalog(st)
	case "information_schema.tables":
		tbl = buildInfoSchemaTablesCatalog(st, currentDB)
	default:
		// Support schema-qualified names like public.users or appdb.users.
		lookup := lowerTable
		if dot := strings.LastIndex(lookup, "."); dot >= 0 {
			lookup = strings.Trim(lookup[dot+1:], "`\"'")
		}
		tbl = findTable(st, lookup)
		if tbl == nil {
			return sqlResult{}, fmt.Errorf("relation %q does not exist", rawTable)
		}
	}

	// Determine selected columns.
	var selectedCols []string
	countStar := false
	if strings.EqualFold(strings.ReplaceAll(colSpec, " ", ""), "COUNT(*)") {
		countStar = true
		selectedCols = []string{"count"}
	} else if colSpec == "*" {
		selectedCols = append([]string(nil), tbl.Columns...)
	} else {
		parts := splitCSV(colSpec)
		for _, p := range parts {
			col := strings.TrimSpace(p)
			// Handle "col AS alias" by taking the source column name.
			if asIdx := findKeyword(col, "AS"); asIdx >= 0 {
				col = strings.TrimSpace(col[:asIdx])
			}
			col = strings.Trim(col, "`\"'")
			if dot := strings.LastIndex(col, "."); dot >= 0 {
				col = col[dot+1:]
			}
			selectedCols = append(selectedCols, col)
		}
	}

	// Filter rows.
	matched := make([]map[string]string, 0, len(tbl.Rows))
	for _, row := range tbl.Rows {
		if whereClause == "" || matchWhere(row, whereClause) {
			matched = append(matched, row)
			if !countStar && limit >= 0 && len(matched) >= limit {
				break
			}
		}
	}

	if countStar {
		return sqlResult{
			Columns:    selectedCols,
			Rows:       [][]sqlCell{{{Value: strconv.Itoa(len(matched))}}},
			CommandTag: "SELECT 1",
			TableName:  tbl.Name,
		}, nil
	}

	rows := make([][]sqlCell, 0, len(matched))
	for _, r := range matched {
		cells := make([]sqlCell, len(selectedCols))
		for i, col := range selectedCols {
			val, ok := lookupRowCol(r, col)
			if !ok {
				cells[i] = sqlCell{Null: true}
			} else {
				cells[i] = sqlCell{Value: val}
			}
		}
		rows = append(rows, cells)
	}

	return sqlResult{
		Columns:    selectedCols,
		Rows:       rows,
		CommandTag: fmt.Sprintf("SELECT %d", len(rows)),
		TableName:  tbl.Name,
	}, nil
}

func execCreateTable(st *DeviceState, dialect, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("CREATE TABLE"):])
	upperRest := strings.ToUpper(rest)
	ifNotExists := false
	if strings.HasPrefix(upperRest, "IF NOT EXISTS ") {
		ifNotExists = true
		rest = strings.TrimSpace(rest[len("IF NOT EXISTS "):])
	}

	openParen := strings.Index(rest, "(")
	closeParen := strings.LastIndex(rest, ")")
	if openParen < 0 || closeParen <= openParen {
		return sqlResult{}, fmt.Errorf("invalid CREATE TABLE syntax")
	}

	rawName := strings.TrimSpace(rest[:openParen])
	if dot := strings.LastIndex(rawName, "."); dot >= 0 {
		rawName = rawName[dot+1:]
	}
	tableName := strings.ToLower(strings.Trim(rawName, "`\"'"))
	if tableName == "" {
		return sqlResult{}, fmt.Errorf("table name must not be empty")
	}

	if existing := findTable(st, tableName); existing != nil {
		if ifNotExists {
			return sqlResult{CommandTag: "CREATE TABLE"}, nil
		}
		return sqlResult{}, fmt.Errorf("relation %q already exists", tableName)
	}

	colDefs := splitCSV(rest[openParen+1 : closeParen])
	cols := make([]string, 0, len(colDefs))
	for _, def := range colDefs {
		fields := strings.Fields(strings.TrimSpace(def))
		if len(fields) == 0 {
			continue
		}
		firstUpper := strings.ToUpper(fields[0])
		if firstUpper == "PRIMARY" || firstUpper == "FOREIGN" || firstUpper == "UNIQUE" || firstUpper == "CONSTRAINT" || firstUpper == "CHECK" {
			continue
		}
		colName := strings.Trim(fields[0], "`\"'")
		if colName != "" {
			cols = append(cols, colName)
		}
	}
	if len(cols) == 0 {
		return sqlResult{}, fmt.Errorf("CREATE TABLE requires at least one column")
	}

	schema := "public"
	if dialect == "mysql" {
		schema = st.Database
	} else if dialect == "mssql" {
		schema = "dbo"
	}

	if st.Tables == nil {
		st.Tables = make(map[string]*SQLTable)
	}
	st.Tables[tableName] = &SQLTable{
		Name:    tableName,
		Schema:  schema,
		Columns: cols,
		Rows:    make([]map[string]string, 0),
	}

	return sqlResult{
		CommandTag:  "CREATE TABLE",
		Mutated:     true,
		EventAction: "create_table",
		EventDetail: fmt.Sprintf("CREATE TABLE %s (%s)", tableName, strings.Join(cols, ", ")),
		TableName:   tableName,
	}, nil
}

func execDropTable(st *DeviceState, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("DROP TABLE"):])
	upperRest := strings.ToUpper(rest)
	ifExists := false
	if strings.HasPrefix(upperRest, "IF EXISTS ") {
		ifExists = true
		rest = strings.TrimSpace(rest[len("IF EXISTS "):])
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return sqlResult{}, fmt.Errorf("missing table name in DROP TABLE")
	}
	rawName := strings.Trim(fields[0], "`\"'")
	if dot := strings.LastIndex(rawName, "."); dot >= 0 {
		rawName = rawName[dot+1:]
	}
	tableName := strings.ToLower(rawName)

	if findTable(st, tableName) == nil {
		if ifExists {
			return sqlResult{CommandTag: "DROP TABLE"}, nil
		}
		return sqlResult{}, fmt.Errorf("table %q does not exist", tableName)
	}
	deleteTable(st, tableName)
	return sqlResult{
		CommandTag:  "DROP TABLE",
		Mutated:     true,
		Destructive: true,
		EventAction: "drop_table",
		EventDetail: fmt.Sprintf("DROP TABLE %s", tableName),
		TableName:   tableName,
	}, nil
}

func execTruncateTable(st *DeviceState, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("TRUNCATE"):])
	if strings.HasPrefix(strings.ToUpper(rest), "TABLE ") {
		rest = strings.TrimSpace(rest[len("TABLE "):])
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return sqlResult{}, fmt.Errorf("missing table name in TRUNCATE")
	}
	rawName := strings.Trim(fields[0], "`\"'")
	if dot := strings.LastIndex(rawName, "."); dot >= 0 {
		rawName = rawName[dot+1:]
	}
	tbl := findTable(st, rawName)
	if tbl == nil {
		return sqlResult{}, fmt.Errorf("relation %q does not exist", rawName)
	}
	prevCount := uint64(len(tbl.Rows))
	tbl.Rows = make([]map[string]string, 0)
	return sqlResult{
		CommandTag:   "TRUNCATE TABLE",
		AffectedRows: prevCount,
		Mutated:      true,
		Destructive:  true,
		EventAction:  "truncate_table",
		EventDetail:  fmt.Sprintf("TRUNCATE TABLE %s (%d rows removed)", tbl.Name, prevCount),
		TableName:    tbl.Name,
	}, nil
}

func execInsert(st *DeviceState, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("INSERT INTO"):])
	valsIdx := findKeyword(rest, "VALUES")
	if valsIdx < 0 {
		return sqlResult{}, fmt.Errorf("INSERT requires VALUES clause")
	}

	header := strings.TrimSpace(rest[:valsIdx])
	valuesPart := strings.TrimSpace(rest[valsIdx+len("VALUES"):])

	var rawTable string
	var explicitCols []string

	if openParen := strings.Index(header, "("); openParen >= 0 {
		closeParen := strings.LastIndex(header, ")")
		if closeParen <= openParen {
			return sqlResult{}, fmt.Errorf("malformed column list in INSERT")
		}
		rawTable = strings.TrimSpace(header[:openParen])
		for _, c := range splitCSV(header[openParen+1 : closeParen]) {
			explicitCols = append(explicitCols, strings.Trim(strings.TrimSpace(c), "`\"'"))
		}
	} else {
		rawTable = strings.TrimSpace(header)
	}

	if dot := strings.LastIndex(rawTable, "."); dot >= 0 {
		rawTable = rawTable[dot+1:]
	}
	rawTable = strings.Trim(rawTable, "`\"'")
	tbl := findTable(st, rawTable)
	if tbl == nil {
		return sqlResult{}, fmt.Errorf("relation %q does not exist", rawTable)
	}

	cols := tbl.Columns
	if len(explicitCols) > 0 {
		cols = explicitCols
	}

	tuples, err := parseValueTuples(valuesPart)
	if err != nil {
		return sqlResult{}, err
	}
	if len(tuples) == 0 {
		return sqlResult{}, fmt.Errorf("INSERT VALUES contained no rows")
	}

	for _, tup := range tuples {
		if len(tup) != len(cols) {
			return sqlResult{}, fmt.Errorf("INSERT has %d columns but %d values", len(cols), len(tup))
		}
		row := make(map[string]string, len(cols))
		for i, col := range cols {
			rawVal := strings.TrimSpace(tup[i])
			if strings.EqualFold(rawVal, "NULL") {
				continue
			}
			row[col] = unquoteSQL(rawVal)
		}
		tbl.Rows = append(tbl.Rows, row)
	}

	n := uint64(len(tuples))
	return sqlResult{
		CommandTag:   fmt.Sprintf("INSERT 0 %d", n),
		AffectedRows: n,
		Mutated:      true,
		EventAction:  "insert",
		EventDetail:  fmt.Sprintf("INSERT %d row(s) into %s", n, tbl.Name),
		TableName:    tbl.Name,
	}, nil
}

func execDelete(st *DeviceState, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("DELETE FROM"):])
	var rawTable, whereClause string
	if whereIdx := findKeyword(rest, "WHERE"); whereIdx >= 0 {
		rawTable = strings.TrimSpace(rest[:whereIdx])
		whereClause = strings.TrimSpace(rest[whereIdx+5:])
	} else {
		rawTable = strings.TrimSpace(rest)
	}
	if dot := strings.LastIndex(rawTable, "."); dot >= 0 {
		rawTable = rawTable[dot+1:]
	}
	rawTable = strings.Trim(rawTable, "`\"'")
	tbl := findTable(st, rawTable)
	if tbl == nil {
		return sqlResult{}, fmt.Errorf("relation %q does not exist", rawTable)
	}

	kept := make([]map[string]string, 0, len(tbl.Rows))
	var deleted uint64
	for _, row := range tbl.Rows {
		if whereClause == "" || matchWhere(row, whereClause) {
			deleted++
		} else {
			kept = append(kept, row)
		}
	}
	tbl.Rows = kept

	return sqlResult{
		CommandTag:   fmt.Sprintf("DELETE %d", deleted),
		AffectedRows: deleted,
		Mutated:      deleted > 0,
		Destructive:  true,
		EventAction:  "delete",
		EventDetail:  fmt.Sprintf("DELETE %d row(s) from %s", deleted, tbl.Name),
		TableName:    tbl.Name,
	}, nil
}

func execUpdate(st *DeviceState, q string) (sqlResult, error) {
	rest := strings.TrimSpace(q[len("UPDATE"):])
	setIdx := findKeyword(rest, "SET")
	if setIdx < 0 {
		return sqlResult{}, fmt.Errorf("UPDATE requires SET clause")
	}
	rawTable := strings.Trim(strings.TrimSpace(rest[:setIdx]), "`\"'")
	if dot := strings.LastIndex(rawTable, "."); dot >= 0 {
		rawTable = rawTable[dot+1:]
	}
	tbl := findTable(st, rawTable)
	if tbl == nil {
		return sqlResult{}, fmt.Errorf("relation %q does not exist", rawTable)
	}

	afterSet := strings.TrimSpace(rest[setIdx+3:])
	var setClause, whereClause string
	if whereIdx := findKeyword(afterSet, "WHERE"); whereIdx >= 0 {
		setClause = strings.TrimSpace(afterSet[:whereIdx])
		whereClause = strings.TrimSpace(afterSet[whereIdx+5:])
	} else {
		setClause = afterSet
	}

	assignments := splitCSV(setClause)
	updates := make(map[string]string, len(assignments))
	for _, a := range assignments {
		eq := strings.Index(a, "=")
		if eq < 0 {
			return sqlResult{}, fmt.Errorf("invalid SET assignment: %s", a)
		}
		k := strings.Trim(strings.TrimSpace(a[:eq]), "`\"'")
		v := unquoteSQL(strings.TrimSpace(a[eq+1:]))
		updates[k] = v
	}

	var updated uint64
	for _, row := range tbl.Rows {
		if whereClause == "" || matchWhere(row, whereClause) {
			for k, v := range updates {
				row[k] = v
			}
			updated++
		}
	}

	return sqlResult{
		CommandTag:   fmt.Sprintf("UPDATE %d", updated),
		AffectedRows: updated,
		Mutated:      updated > 0,
		EventAction:  "update",
		EventDetail:  fmt.Sprintf("UPDATE %d row(s) in %s", updated, tbl.Name),
		TableName:    tbl.Name,
	}, nil
}

func buildPgTablesCatalog(st *DeviceState) *SQLTable {
	names := sortedTableNames(st)
	rows := make([]map[string]string, 0, len(names))
	for _, name := range names {
		tbl := st.Tables[name]
		schema := tbl.Schema
		if schema == "" {
			schema = "public"
		}
		rows = append(rows, map[string]string{
			"schemaname":  schema,
			"tablename":   tbl.Name,
			"tableowner":  st.Username,
			"tablespace":  "",
			"hasindexes":  "t",
			"hasrules":    "f",
			"hastriggers": "f",
		})
	}
	return &SQLTable{
		Name:    "pg_tables",
		Schema:  "pg_catalog",
		Columns: []string{"schemaname", "tablename", "tableowner", "tablespace", "hasindexes", "hasrules", "hastriggers"},
		Rows:    rows,
	}
}

func buildInfoSchemaTablesCatalog(st *DeviceState, currentDB string) *SQLTable {
	names := sortedTableNames(st)
	rows := make([]map[string]string, 0, len(names))
	for _, name := range names {
		tbl := st.Tables[name]
		schema := tbl.Schema
		if schema == "" {
			schema = "public"
		}
		rows = append(rows, map[string]string{
			"table_catalog": currentDB,
			"table_schema":  schema,
			"table_name":    tbl.Name,
			"table_type":    "BASE TABLE",
		})
	}
	return &SQLTable{
		Name:    "tables",
		Schema:  "information_schema",
		Columns: []string{"table_catalog", "table_schema", "table_name", "table_type"},
		Rows:    rows,
	}
}

func sortedTableNames(st *DeviceState) []string {
	names := make([]string, 0, len(st.Tables))
	for k := range st.Tables {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func findTable(st *DeviceState, name string) *SQLTable {
	if st.Tables == nil {
		return nil
	}
	if tbl, ok := st.Tables[name]; ok {
		return tbl
	}
	lower := strings.ToLower(name)
	for k, tbl := range st.Tables {
		if strings.ToLower(k) == lower || strings.ToLower(tbl.Name) == lower {
			return tbl
		}
	}
	return nil
}

func deleteTable(st *DeviceState, name string) {
	lower := strings.ToLower(name)
	for k := range st.Tables {
		if strings.ToLower(k) == lower {
			delete(st.Tables, k)
			return
		}
	}
}

func lookupRowCol(row map[string]string, col string) (string, bool) {
	if v, ok := row[col]; ok {
		return v, true
	}
	lower := strings.ToLower(col)
	for k, v := range row {
		if strings.ToLower(k) == lower {
			return v, true
		}
	}
	return "", false
}

// matchWhere evaluates simple AND-conjunctions of `col = val` / `col != val` / `col <> val` predicates.
func matchWhere(row map[string]string, clause string) bool {
	parts := splitByKeyword(clause, "AND")
	for _, p := range parts {
		cond := strings.TrimSpace(p)
		cond = strings.TrimPrefix(cond, "(")
		cond = strings.TrimSuffix(cond, ")")
		cond = strings.TrimSpace(cond)
		if cond == "" {
			continue
		}
		if idx := strings.Index(cond, "!="); idx >= 0 {
			col := strings.Trim(strings.TrimSpace(cond[:idx]), "`\"'")
			want := unquoteSQL(strings.TrimSpace(cond[idx+2:]))
			got, ok := lookupRowCol(row, col)
			if !ok || got == want {
				return false
			}
			continue
		}
		if idx := strings.Index(cond, "<>"); idx >= 0 {
			col := strings.Trim(strings.TrimSpace(cond[:idx]), "`\"'")
			want := unquoteSQL(strings.TrimSpace(cond[idx+2:]))
			got, ok := lookupRowCol(row, col)
			if !ok || got == want {
				return false
			}
			continue
		}
		if idx := strings.Index(cond, "="); idx >= 0 {
			col := strings.Trim(strings.TrimSpace(cond[:idx]), "`\"'")
			want := unquoteSQL(strings.TrimSpace(cond[idx+1:]))
			got, ok := lookupRowCol(row, col)
			if !ok || got != want {
				return false
			}
			continue
		}
	}
	return true
}

func unquoteSQL(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(s[1:len(s)-1], `""`, `"`)
	}
	return s
}

// findKeyword returns the byte offset of an unquoted standalone SQL keyword (case-insensitive), or -1.
func findKeyword(s, kw string) int {
	inSingle := false
	inDouble := false
	depth := 0
	kwLen := len(kw)
	upper := strings.ToUpper(s)
	kwUpper := strings.ToUpper(kw)

	for i := 0; i <= len(s)-kwLen; i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == '(' {
			depth++
			continue
		}
		if c == ')' {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if upper[i:i+kwLen] == kwUpper {
			beforeOK := i == 0 || !isIdentChar(s[i-1])
			afterOK := i+kwLen == len(s) || !isIdentChar(s[i+kwLen])
			if beforeOK && afterOK {
				return i
			}
		}
	}
	return -1
}

func splitByKeyword(s, kw string) []string {
	var out []string
	rem := s
	for {
		idx := findKeyword(rem, kw)
		if idx < 0 {
			out = append(out, rem)
			break
		}
		out = append(out, rem[:idx])
		rem = rem[idx+len(kw):]
	}
	return out
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func splitCSV(s string) []string {
	var out []string
	inSingle := false
	inDouble := false
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			switch c {
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
				}
			case ',':
				if depth == 0 {
					out = append(out, s[start:i])
					start = i + 1
				}
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func parseValueTuples(s string) ([][]string, error) {
	var tuples [][]string
	inSingle := false
	inDouble := false
	depth := 0
	start := -1

	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == '(' {
			if depth == 0 {
				start = i + 1
			}
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 && start >= 0 {
				tuples = append(tuples, splitCSV(s[start:i]))
				start = -1
			} else if depth < 0 {
				return nil, fmt.Errorf("unbalanced parentheses in VALUES")
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unclosed parenthesis in VALUES")
	}
	return tuples, nil
}
