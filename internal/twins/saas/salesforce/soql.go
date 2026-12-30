package salesforce

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

type soqlTokenKind int

const (
	tokEOF soqlTokenKind = iota
	tokIdent
	tokString
	tokNumber
	tokComma
	tokLParen
	tokRParen
	tokOp // =, !=, <>, <, <=, >, >=
	tokStar
)

type soqlToken struct {
	kind soqlTokenKind
	val  string
}

func tokenizeSOQL(input string) ([]soqlToken, error) {
	var tokens []soqlToken
	i := 0
	n := len(input)
	for i < n {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		switch ch {
		case ',':
			tokens = append(tokens, soqlToken{kind: tokComma, val: ","})
			i++
		case '(':
			tokens = append(tokens, soqlToken{kind: tokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, soqlToken{kind: tokRParen, val: ")"})
			i++
		case '*':
			tokens = append(tokens, soqlToken{kind: tokStar, val: "*"})
			i++
		case '=':
			tokens = append(tokens, soqlToken{kind: tokOp, val: "="})
			i++
		case '!':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, soqlToken{kind: tokOp, val: "!="})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected character '!' at position %d", i)
			}
		case '<':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, soqlToken{kind: tokOp, val: "<="})
				i += 2
			} else if i+1 < n && input[i+1] == '>' {
				tokens = append(tokens, soqlToken{kind: tokOp, val: "!="})
				i += 2
			} else {
				tokens = append(tokens, soqlToken{kind: tokOp, val: "<"})
				i++
			}
		case '>':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, soqlToken{kind: tokOp, val: ">="})
				i += 2
			} else {
				tokens = append(tokens, soqlToken{kind: tokOp, val: ">"})
				i++
			}
		case '\'':
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if input[i] == '\\' && i+1 < n {
					sb.WriteByte(input[i+1])
					i += 2
					continue
				}
				if input[i] == '\'' {
					if i+1 < n && input[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal")
			}
			tokens = append(tokens, soqlToken{kind: tokString, val: sb.String()})
		default:
			if ch == '-' || (ch >= '0' && ch <= '9') {
				start := i
				if ch == '-' {
					i++
					if i >= n || input[i] < '0' || input[i] > '9' {
						return nil, fmt.Errorf("unexpected '-' at position %d", start)
					}
				}
				dotSeen := false
				for i < n {
					c := input[i]
					if c >= '0' && c <= '9' {
						i++
					} else if c == '.' && !dotSeen {
						dotSeen = true
						i++
					} else {
						break
					}
				}
				tokens = append(tokens, soqlToken{kind: tokNumber, val: input[start:i]})
			} else if isIdentStart(ch) {
				start := i
				for i < n && isIdentPart(input[i]) {
					i++
				}
				tokens = append(tokens, soqlToken{kind: tokIdent, val: input[start:i]})
			} else {
				return nil, fmt.Errorf("unexpected character %q at position %d", ch, i)
			}
		}
	}
	tokens = append(tokens, soqlToken{kind: tokEOF})
	return tokens, nil
}

func isIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isIdentPart(ch byte) bool {
	return isIdentStart(ch) || (ch >= '0' && ch <= '9') || ch == '.'
}

type soqlOrderBy struct {
	field      string
	desc       bool
	nullsLast  bool
	nullsSet   bool
}

type soqlQuery struct {
	fields     []string
	isCount    bool
	selectAll  bool
	fromObject string
	where      soqlExpr
	orderBy    []soqlOrderBy
	limit      int
	hasLimit   bool
	offset     int
}

type soqlExpr interface {
	eval(fields map[string]any) bool
}

type soqlOrExpr struct{ left, right soqlExpr }
type soqlAndExpr struct{ left, right soqlExpr }
type soqlNotExpr struct{ inner soqlExpr }

type soqlCompareExpr struct {
	field string
	op    string
	value any
}

type soqlInExpr struct {
	field  string
	negate bool
	values []any
}

func (e *soqlOrExpr) eval(f map[string]any) bool  { return e.left.eval(f) || e.right.eval(f) }
func (e *soqlAndExpr) eval(f map[string]any) bool { return e.left.eval(f) && e.right.eval(f) }
func (e *soqlNotExpr) eval(f map[string]any) bool { return !e.inner.eval(f) }

func (e *soqlCompareExpr) eval(f map[string]any) bool {
	_, fieldVal, exists := lookupFieldCI(f, e.field)
	if !exists {
		fieldVal = nil
	}
	switch e.op {
	case "=":
		return soqlEqual(fieldVal, e.value)
	case "!=":
		return !soqlEqual(fieldVal, e.value)
	case "LIKE":
		if fieldVal == nil || e.value == nil {
			return false
		}
		return matchSOQLLike(fmt.Sprint(fieldVal), fmt.Sprint(e.value))
	case "<", "<=", ">", ">=":
		cmp, ok := soqlCompare(fieldVal, e.value)
		if !ok {
			return false
		}
		switch e.op {
		case "<":
			return cmp < 0
		case "<=":
			return cmp <= 0
		case ">":
			return cmp > 0
		case ">=":
			return cmp >= 0
		}
	}
	return false
}

func (e *soqlInExpr) eval(f map[string]any) bool {
	_, fieldVal, exists := lookupFieldCI(f, e.field)
	if !exists {
		fieldVal = nil
	}
	matched := false
	for _, candidate := range e.values {
		if soqlEqual(fieldVal, candidate) {
			matched = true
			break
		}
	}
	if e.negate {
		return !matched
	}
	return matched
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case float32:
		return float64(x), true
	default:
		return 0, false
	}
}

func soqlEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if af, aok := toFloat(a); aok {
		if bf, bok := toFloat(b); bok {
			return af == bf
		}
	}
	if ab, aok := a.(bool); aok {
		if bb, bok := b.(bool); bok {
			return ab == bb
		}
	}
	return strings.EqualFold(fmt.Sprint(a), fmt.Sprint(b))
}

func soqlCompare(a, b any) (int, bool) {
	if a == nil || b == nil {
		return 0, false
	}
	if af, aok := toFloat(a); aok {
		if bf, bok := toFloat(b); bok {
			switch {
			case af < bf:
				return -1, true
			case af > bf:
				return 1, true
			default:
				return 0, true
			}
		}
	}
	if ab, aok := a.(bool); aok {
		if bb, bok := b.(bool); bok {
			switch {
			case !ab && bb:
				return -1, true
			case ab && !bb:
				return 1, true
			default:
				return 0, true
			}
		}
	}
	as := strings.ToLower(fmt.Sprint(a))
	bs := strings.ToLower(fmt.Sprint(b))
	return strings.Compare(as, bs), true
}

// matchSOQLLike performs case-insensitive SQL/SOQL LIKE matching (% = any sequence, _ = single rune).
func matchSOQLLike(text, pattern string) bool {
	tRunes := []rune(strings.ToLower(text))
	pRunes := []rune(strings.ToLower(pattern))

	// Parse pattern into tokens distinguishing escaped literals from wildcards.
	type patAtom struct {
		kind byte // 'c' literal, '%' any, '_' single
		ch   rune
	}
	var atoms []patAtom
	for i := 0; i < len(pRunes); i++ {
		if pRunes[i] == '\\' && i+1 < len(pRunes) {
			atoms = append(atoms, patAtom{kind: 'c', ch: pRunes[i+1]})
			i++
		} else if pRunes[i] == '%' {
			atoms = append(atoms, patAtom{kind: '%'})
		} else if pRunes[i] == '_' {
			atoms = append(atoms, patAtom{kind: '_'})
		} else {
			atoms = append(atoms, patAtom{kind: 'c', ch: pRunes[i]})
		}
	}

	// Standard DP matching.
	m, k := len(tRunes), len(atoms)
	prev := make([]bool, k+1)
	prev[0] = true
	for j := 1; j <= k; j++ {
		if atoms[j-1].kind == '%' {
			prev[j] = prev[j-1]
		}
	}
	for i := 1; i <= m; i++ {
		curr := make([]bool, k+1)
		for j := 1; j <= k; j++ {
			switch atoms[j-1].kind {
			case '%':
				curr[j] = curr[j-1] || prev[j]
			case '_':
				curr[j] = prev[j-1]
			case 'c':
				curr[j] = prev[j-1] && tRunes[i-1] == atoms[j-1].ch
			}
		}
		prev = curr
	}
	return prev[k]
}

type soqlParser struct {
	tokens []soqlToken
	pos    int
}

func (p *soqlParser) peek() soqlToken {
	if p.pos >= len(p.tokens) {
		return soqlToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *soqlParser) next() soqlToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *soqlParser) matchKeyword(kw string) bool {
	tok := p.peek()
	if tok.kind == tokIdent && strings.EqualFold(tok.val, kw) {
		p.pos++
		return true
	}
	return false
}

func parseSOQL(raw string) (*soqlQuery, error) {
	tokens, err := tokenizeSOQL(raw)
	if err != nil {
		return nil, err
	}
	p := &soqlParser{tokens: tokens}
	if !p.matchKeyword("SELECT") {
		return nil, fmt.Errorf("query must start with SELECT")
	}

	q := &soqlQuery{}

	// Parse SELECT field list.
	for {
		tok := p.peek()
		if tok.kind == tokStar {
			p.next()
			q.selectAll = true
		} else if tok.kind == tokIdent {
			p.next()
			if strings.EqualFold(tok.val, "COUNT") && p.peek().kind == tokLParen {
				p.next()
				if p.peek().kind == tokIdent {
					p.next() // COUNT(Id)
				}
				if p.peek().kind != tokRParen {
					return nil, fmt.Errorf("expected ')' after COUNT(")
				}
				p.next()
				q.isCount = true
			} else if strings.EqualFold(tok.val, "FIELDS") && p.peek().kind == tokLParen {
				p.next()
				scopeTok := p.next()
				if scopeTok.kind != tokIdent {
					return nil, fmt.Errorf("expected ALL, STANDARD, or CUSTOM inside FIELDS()")
				}
				if p.peek().kind != tokRParen {
					return nil, fmt.Errorf("expected ')' after FIELDS(%s", scopeTok.val)
				}
				p.next()
				q.selectAll = true
			} else {
				q.fields = append(q.fields, tok.val)
			}
		} else {
			return nil, fmt.Errorf("expected field name in SELECT clause, got %q", tok.val)
		}

		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}

	if !p.matchKeyword("FROM") {
		return nil, fmt.Errorf("expected FROM clause")
	}
	fromTok := p.next()
	if fromTok.kind != tokIdent {
		return nil, fmt.Errorf("expected sObject name after FROM")
	}
	q.fromObject = fromTok.val

	if p.matchKeyword("WHERE") {
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		q.where = expr
	}

	if p.matchKeyword("ORDER") {
		if !p.matchKeyword("BY") {
			return nil, fmt.Errorf("expected BY after ORDER")
		}
		for {
			fTok := p.next()
			if fTok.kind != tokIdent {
				return nil, fmt.Errorf("expected field name in ORDER BY")
			}
			ob := soqlOrderBy{field: fTok.val}
			if p.matchKeyword("ASC") {
				ob.desc = false
			} else if p.matchKeyword("DESC") {
				ob.desc = true
			}
			if p.matchKeyword("NULLS") {
				if p.matchKeyword("FIRST") {
					ob.nullsLast = false
					ob.nullsSet = true
				} else if p.matchKeyword("LAST") {
					ob.nullsLast = true
					ob.nullsSet = true
				} else {
					return nil, fmt.Errorf("expected FIRST or LAST after NULLS")
				}
			}
			q.orderBy = append(q.orderBy, ob)
			if p.peek().kind == tokComma {
				p.next()
				continue
			}
			break
		}
	}

	if p.matchKeyword("LIMIT") {
		limTok := p.next()
		if limTok.kind != tokNumber {
			return nil, fmt.Errorf("expected integer after LIMIT")
		}
		lim, err := strconv.Atoi(limTok.val)
		if err != nil || lim < 0 {
			return nil, fmt.Errorf("invalid LIMIT value %q", limTok.val)
		}
		q.limit = lim
		q.hasLimit = true
	}

	if p.matchKeyword("OFFSET") {
		offTok := p.next()
		if offTok.kind != tokNumber {
			return nil, fmt.Errorf("expected integer after OFFSET")
		}
		off, err := strconv.Atoi(offTok.val)
		if err != nil || off < 0 {
			return nil, fmt.Errorf("invalid OFFSET value %q", offTok.val)
		}
		q.offset = off
	}

	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q", p.peek().val)
	}
	return q, nil
}

func (p *soqlParser) parseOr() (soqlExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &soqlOrExpr{left: left, right: right}
	}
	return left, nil
}

func (p *soqlParser) parseAnd() (soqlExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("AND") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &soqlAndExpr{left: left, right: right}
	}
	return left, nil
}

func (p *soqlParser) parseNot() (soqlExpr, error) {
	if p.matchKeyword("NOT") {
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &soqlNotExpr{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *soqlParser) parsePrimary() (soqlExpr, error) {
	if p.peek().kind == tokLParen {
		p.next()
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')'")
		}
		p.next()
		return expr, nil
	}

	fieldTok := p.next()
	if fieldTok.kind != tokIdent {
		return nil, fmt.Errorf("expected field name in WHERE clause, got %q", fieldTok.val)
	}

	// Support NOT IN / NOT LIKE
	if p.matchKeyword("NOT") {
		if p.matchKeyword("IN") {
			vals, err := p.parseLiteralList()
			if err != nil {
				return nil, err
			}
			return &soqlInExpr{field: fieldTok.val, negate: true, values: vals}, nil
		}
		if p.matchKeyword("LIKE") {
			val, err := p.parseLiteral()
			if err != nil {
				return nil, err
			}
			return &soqlNotExpr{inner: &soqlCompareExpr{field: fieldTok.val, op: "LIKE", value: val}}, nil
		}
		return nil, fmt.Errorf("expected IN or LIKE after NOT")
	}

	if p.matchKeyword("IN") {
		vals, err := p.parseLiteralList()
		if err != nil {
			return nil, err
		}
		return &soqlInExpr{field: fieldTok.val, values: vals}, nil
	}

	if p.matchKeyword("LIKE") {
		val, err := p.parseLiteral()
		if err != nil {
			return nil, err
		}
		return &soqlCompareExpr{field: fieldTok.val, op: "LIKE", value: val}, nil
	}

	opTok := p.next()
	if opTok.kind != tokOp {
		return nil, fmt.Errorf("expected comparison operator after %q, got %q", fieldTok.val, opTok.val)
	}
	val, err := p.parseLiteral()
	if err != nil {
		return nil, err
	}
	return &soqlCompareExpr{field: fieldTok.val, op: opTok.val, value: val}, nil
}

func (p *soqlParser) parseLiteralList() ([]any, error) {
	if p.peek().kind != tokLParen {
		return nil, fmt.Errorf("expected '(' after IN")
	}
	p.next()
	var vals []any
	for {
		val, err := p.parseLiteral()
		if err != nil {
			return nil, err
		}
		vals = append(vals, val)
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	if p.peek().kind != tokRParen {
		return nil, fmt.Errorf("expected ')' after IN list")
	}
	p.next()
	return vals, nil
}

func (p *soqlParser) parseLiteral() (any, error) {
	tok := p.next()
	switch tok.kind {
	case tokString:
		return tok.val, nil
	case tokNumber:
		if strings.Contains(tok.val, ".") {
			return strconv.ParseFloat(tok.val, 64)
		}
		if iv, err := strconv.ParseInt(tok.val, 10, 64); err == nil {
			return float64(iv), nil
		}
		return strconv.ParseFloat(tok.val, 64)
	case tokIdent:
		switch strings.ToLower(tok.val) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected identifier %q where literal was expected", tok.val)
		}
	default:
		return nil, fmt.Errorf("expected literal value, got %q", tok.val)
	}
}

// handleQuery serves GET /services/data/v{version}/query?q=... and /queryAll?q=...
func (t *Twin) handleQuery(w http.ResponseWriter, r *http.Request, version string, subParts []string) {
	if r.Method != http.MethodGet {
		writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		return
	}
	if len(subParts) > 0 {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}

	rawQ := strings.TrimSpace(r.URL.Query().Get("q"))
	if rawQ == "" {
		writeSFError(w, http.StatusBadRequest, "MALFORMED_QUERY", "A query string parameter 'q' is required")
		return
	}

	q, err := parseSOQL(rawQ)
	if err != nil {
		writeSFError(w, http.StatusBadRequest, "MALFORMED_QUERY", err.Error())
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, q.fromObject, false)
	if !ok {
		writeSFError(w, http.StatusBadRequest, "INVALID_TYPE", fmt.Sprintf("sObject type '%s' is not supported.", q.fromObject))
		return
	}

	allRecs, err := t.listRecordsByTypeLocked(ctx, canonType)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}

	// Filter records with WHERE clause.
	matched := make([]SObjectRecord, 0, len(allRecs))
	for _, rec := range allRecs {
		if q.where == nil || q.where.eval(rec.Fields) {
			matched = append(matched, rec)
		}
	}

	// Sort records with ORDER BY.
	if len(q.orderBy) > 0 {
		sort.SliceStable(matched, func(i, j int) bool {
			for _, ob := range q.orderBy {
				_, vi, _ := lookupFieldCI(matched[i].Fields, ob.field)
				_, vj, _ := lookupFieldCI(matched[j].Fields, ob.field)
				if vi == nil && vj == nil {
					continue
				}
				nullsLast := ob.nullsLast
				if !ob.nullsSet {
					nullsLast = ob.desc
				}
				if vi == nil {
					return !nullsLast
				}
				if vj == nil {
					return nullsLast
				}
				cmp, ok := soqlCompare(vi, vj)
				if !ok || cmp == 0 {
					continue
				}
				if ob.desc {
					return cmp > 0
				}
				return cmp < 0
			}
			return false
		})
	}

	// Apply OFFSET and LIMIT.
	if q.offset > 0 {
		if q.offset >= len(matched) {
			matched = nil
		} else {
			matched = matched[q.offset:]
		}
	}
	if q.hasLimit && q.limit < len(matched) {
		matched = matched[:q.limit]
	}

	if q.isCount {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"totalSize": len(matched),
			"done":      true,
			"records":   []any{},
		})
		return
	}

	schema := t.schemaForTypeLocked(ctx, canonType)
	outRecords := make([]map[string]any, 0, len(matched))
	for _, rec := range matched {
		row := make(map[string]any, len(q.fields)+1)
		row["attributes"] = map[string]string{
			"type": rec.Type,
			"url":  fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, rec.Type, rec.ID),
		}
		if q.selectAll {
			maps.Copy(row, rec.Fields)
		} else {
			for _, fieldExpr := range q.fields {
				if strings.Contains(fieldExpr, ".") {
					t.resolveParentFieldLocked(ctx, version, rec, fieldExpr, row)
					continue
				}
				if foundKey, val, ok := lookupFieldCI(rec.Fields, fieldExpr); ok {
					row[foundKey] = val
				} else {
					row[canonicalizeFieldName(schema, fieldExpr)] = nil
				}
			}
		}
		outRecords = append(outRecords, row)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"totalSize": len(outRecords),
		"done":      true,
		"records":   outRecords,
	})
}

// resolveParentFieldLocked resolves single-level parent relationship fields like Account.Name
// on records that store AccountId (or <Rel>Id).
func (t *Twin) resolveParentFieldLocked(ctx context.Context, version string, rec SObjectRecord, expr string, row map[string]any) {
	parts := strings.SplitN(expr, ".", 2)
	relName := parts[0]
	childField := parts[1]

	refField := relName + "Id"
	_, refVal, ok := lookupFieldCI(rec.Fields, refField)
	if !ok || refVal == nil || fmt.Sprint(refVal) == "" {
		if _, exists := row[relName]; !exists {
			row[relName] = nil
		}
		return
	}

	parentType, validType := t.resolveObjectTypeLocked(ctx, relName, false)
	if !validType {
		if _, exists := row[relName]; !exists {
			row[relName] = nil
		}
		return
	}
	parentRec, found, err := t.getRecordLocked(ctx, parentType, fmt.Sprint(refVal))
	if err != nil || !found {
		if _, exists := row[relName]; !exists {
			row[relName] = nil
		}
		return
	}

	nested, ok := row[parentType].(map[string]any)
	if !ok || nested == nil {
		nested = map[string]any{
			"attributes": map[string]string{
				"type": parentRec.Type,
				"url":  fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, parentRec.Type, parentRec.ID),
			},
		}
		row[parentType] = nested
	}
	if fk, v, exists := lookupFieldCI(parentRec.Fields, childField); exists {
		nested[fk] = v
	} else {
		nested[childField] = nil
	}
}
