package confluence

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

type cqlTokenKind int

const (
	tokEOF cqlTokenKind = iota
	tokIdent
	tokString
	tokLParen
	tokRParen
	tokComma
	tokOp // =, !=, ~, !~
)

type cqlToken struct {
	kind cqlTokenKind
	val  string
}

func tokenizeCQL(input string) ([]cqlToken, error) {
	var tokens []cqlToken
	i := 0
	n := len(input)

	for i < n {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		switch ch {
		case '(':
			tokens = append(tokens, cqlToken{kind: tokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, cqlToken{kind: tokRParen, val: ")"})
			i++
		case ',':
			tokens = append(tokens, cqlToken{kind: tokComma, val: ","})
			i++
		case '=':
			tokens = append(tokens, cqlToken{kind: tokOp, val: "="})
			i++
		case '~':
			tokens = append(tokens, cqlToken{kind: tokOp, val: "~"})
			i++
		case '!':
			if i+1 < n && (input[i+1] == '=' || input[i+1] == '~') {
				tokens = append(tokens, cqlToken{kind: tokOp, val: input[i : i+2]})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected character '!' at position %d", i)
			}
		case '"', '\'':
			quote := ch
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if input[i] == '\\' && i+1 < n {
					sb.WriteByte(input[i+1])
					i += 2
					continue
				}
				if input[i] == quote {
					closed = true
					i++
					break
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted string in CQL query")
			}
			tokens = append(tokens, cqlToken{kind: tokString, val: sb.String()})
		default:
			start := i
			for i < n {
				c := input[i]
				if unicode.IsSpace(rune(c)) || c == '(' || c == ')' || c == ',' || c == '=' || c == '~' || c == '!' || c == '"' || c == '\'' {
					break
				}
				i++
			}
			tokens = append(tokens, cqlToken{kind: tokIdent, val: input[start:i]})
		}
	}
	tokens = append(tokens, cqlToken{kind: tokEOF})
	return tokens, nil
}

type cqlExpr interface {
	eval(doc searchDoc) bool
}

type cqlBinary struct {
	op    string // AND, OR
	left  cqlExpr
	right cqlExpr
}

func (b cqlBinary) eval(doc searchDoc) bool {
	if b.op == "AND" {
		return b.left.eval(doc) && b.right.eval(doc)
	}
	return b.left.eval(doc) || b.right.eval(doc)
}

type cqlNot struct {
	inner cqlExpr
}

func (n cqlNot) eval(doc searchDoc) bool {
	return !n.inner.eval(doc)
}

type cqlPredicate struct {
	field  string
	op     string // =, !=, ~, !~, IN, NOT IN
	values []string
}

func (p cqlPredicate) eval(doc searchDoc) bool {
	switch p.op {
	case "=":
		return doc.matchesExact(p.field, p.values[0])
	case "!=":
		return !doc.matchesExact(p.field, p.values[0])
	case "~":
		return doc.matchesContains(p.field, p.values[0])
	case "!~":
		return !doc.matchesContains(p.field, p.values[0])
	case "IN":
		for _, v := range p.values {
			if doc.matchesExact(p.field, v) {
				return true
			}
		}
		return false
	case "NOT IN":
		for _, v := range p.values {
			if doc.matchesExact(p.field, v) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

type cqlParser struct {
	tokens []cqlToken
	pos    int
}

func (p *cqlParser) peek() cqlToken {
	if p.pos >= len(p.tokens) {
		return cqlToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *cqlParser) next() cqlToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func parseCQL(query string) (cqlExpr, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("empty CQL query")
	}
	tokens, err := tokenizeCQL(query)
	if err != nil {
		return nil, err
	}
	// Strip optional trailing ORDER BY clause (e.g. "ORDER BY lastModified DESC").
	for i := 0; i < len(tokens)-1; i++ {
		if tokens[i].kind == tokIdent && strings.EqualFold(tokens[i].val, "ORDER") &&
			tokens[i+1].kind == tokIdent && strings.EqualFold(tokens[i+1].val, "BY") {
			tokens = append(tokens[:i], cqlToken{kind: tokEOF})
			break
		}
	}

	parser := &cqlParser{tokens: tokens}
	expr, err := parser.parseOr()
	if err != nil {
		return nil, err
	}
	if parser.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q in CQL query", parser.peek().val)
	}
	return expr, nil
}

func (p *cqlParser) parseOr() (cqlExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "OR") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = cqlBinary{op: "OR", left: left, right: right}
	}
	return left, nil
}

func (p *cqlParser) parseAnd() (cqlExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "AND") {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = cqlBinary{op: "AND", left: left, right: right}
	}
	return left, nil
}

func (p *cqlParser) parseUnary() (cqlExpr, error) {
	if p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "NOT") {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return cqlNot{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *cqlParser) parsePrimary() (cqlExpr, error) {
	if p.peek().kind == tokLParen {
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected closing ')' in CQL query")
		}
		p.next()
		return inner, nil
	}
	return p.parsePredicate()
}

func (p *cqlParser) parsePredicate() (cqlExpr, error) {
	fieldTok := p.next()
	if fieldTok.kind != tokIdent {
		return nil, fmt.Errorf("expected field name, got %q", fieldTok.val)
	}
	field := strings.ToLower(fieldTok.val)

	opTok := p.next()
	switch {
	case opTok.kind == tokOp:
		valTok := p.next()
		if valTok.kind != tokIdent && valTok.kind != tokString {
			return nil, fmt.Errorf("expected value after %q for field %q", opTok.val, field)
		}
		return cqlPredicate{field: field, op: opTok.val, values: []string{valTok.val}}, nil

	case opTok.kind == tokIdent && strings.EqualFold(opTok.val, "IN"):
		vals, err := p.parseValueList()
		if err != nil {
			return nil, err
		}
		return cqlPredicate{field: field, op: "IN", values: vals}, nil

	case opTok.kind == tokIdent && strings.EqualFold(opTok.val, "NOT"):
		nextTok := p.next()
		if nextTok.kind != tokIdent || !strings.EqualFold(nextTok.val, "IN") {
			return nil, fmt.Errorf("expected IN after NOT for field %q", field)
		}
		vals, err := p.parseValueList()
		if err != nil {
			return nil, err
		}
		return cqlPredicate{field: field, op: "NOT IN", values: vals}, nil

	default:
		return nil, fmt.Errorf("expected operator (=, !=, ~, !~, IN) after field %q, got %q", field, opTok.val)
	}
}

func (p *cqlParser) parseValueList() ([]string, error) {
	if p.peek().kind != tokLParen {
		return nil, fmt.Errorf("expected '(' after IN")
	}
	p.next()
	var vals []string
	for {
		tok := p.next()
		if tok.kind != tokIdent && tok.kind != tokString {
			return nil, fmt.Errorf("expected value inside IN (...), got %q", tok.val)
		}
		vals = append(vals, tok.val)
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		if p.peek().kind == tokRParen {
			p.next()
			break
		}
		return nil, fmt.Errorf("expected ',' or ')' inside IN (...), got %q", p.peek().val)
	}
	return vals, nil
}

type searchDoc struct {
	ID           string
	Type         string // "page", "comment"
	Status       string
	Title        string
	PlainBody    string
	SpaceID      string
	SpaceKey     string
	SpaceName    string
	ParentID     string
	AuthorID     string
	Labels       []string
	VersionNum   int
	LastModified string
	WebUI        string
}

func (d searchDoc) matchesExact(field, val string) bool {
	switch field {
	case "space", "space.key":
		return strings.EqualFold(d.SpaceKey, val) || d.SpaceID == val
	case "space.id":
		return d.SpaceID == val
	case "type":
		return strings.EqualFold(d.Type, val)
	case "id":
		return d.ID == val
	case "status":
		return strings.EqualFold(d.Status, val)
	case "title":
		return strings.EqualFold(d.Title, val)
	case "text":
		return d.matchesContains("text", val)
	case "label":
		for _, l := range d.Labels {
			if strings.EqualFold(l, val) {
				return true
			}
		}
		return false
	case "creator", "contributor":
		return strings.EqualFold(d.AuthorID, val)
	case "parent", "ancestor":
		return d.ParentID != "" && d.ParentID == val
	default:
		return false
	}
}

func (d searchDoc) matchesContains(field, val string) bool {
	needle := strings.ToLower(val)
	switch field {
	case "title":
		return strings.Contains(strings.ToLower(d.Title), needle)
	case "text":
		if strings.Contains(strings.ToLower(d.Title), needle) ||
			strings.Contains(strings.ToLower(d.PlainBody), needle) ||
			strings.Contains(strings.ToLower(d.SpaceKey), needle) ||
			strings.Contains(strings.ToLower(d.SpaceName), needle) {
			return true
		}
		for _, l := range d.Labels {
			if strings.Contains(strings.ToLower(l), needle) {
				return true
			}
		}
		return false
	case "space", "space.key":
		return strings.Contains(strings.ToLower(d.SpaceKey), needle) || strings.Contains(strings.ToLower(d.SpaceName), needle)
	case "label":
		for _, l := range d.Labels {
			if strings.Contains(strings.ToLower(l), needle) {
				return true
			}
		}
		return false
	case "creator", "contributor":
		return strings.Contains(strings.ToLower(d.AuthorID), needle)
	default:
		return false
	}
}

func (t *Twin) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeConfluenceError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", "")
		return
	}
	cql := strings.TrimSpace(r.URL.Query().Get("cql"))
	if cql == "" {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "cql query parameter is required", "Provide '?cql=...'")
		return
	}
	expr, err := parseCQL(cql)
	if err != nil {
		writeConfluenceError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid CQL query", err.Error())
		return
	}

	ctx := r.Context()
	spaces, err := t.listSpacesLocked(ctx)
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load spaces", err.Error())
		return
	}
	spaceByID := make(map[string]Space, len(spaces))
	for _, sp := range spaces {
		spaceByID[sp.ID] = sp
	}

	pages, err := t.listPagesLocked(ctx)
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load pages", err.Error())
		return
	}
	comments, err := t.listCommentsLocked(ctx)
	if err != nil {
		writeConfluenceError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "Failed to load comments", err.Error())
		return
	}

	pageByID := make(map[string]Page, len(pages))
	docs := make([]searchDoc, 0, len(pages)+len(comments))
	for _, p := range pages {
		pageByID[p.ID] = p
		sp := spaceByID[p.SpaceID]
		bodyVal := ""
		if p.Body.Storage != nil {
			bodyVal = p.Body.Storage.Value
		}
		parentID := ""
		if p.ParentID != nil {
			parentID = *p.ParentID
		}
		rawLabels := t.getPageLabelsLocked(ctx, p.ID)
		labelNames := make([]string, 0, len(rawLabels))
		for _, lbl := range rawLabels {
			labelNames = append(labelNames, lbl.Name)
		}
		lastMod := firstNonEmpty(p.Version.CreatedAt, p.CreatedAt)
		docs = append(docs, searchDoc{
			ID:           p.ID,
			Type:         "page",
			Status:       p.Status,
			Title:        p.Title,
			PlainBody:    stripHTML(bodyVal),
			SpaceID:      p.SpaceID,
			SpaceKey:     sp.Key,
			SpaceName:    sp.Name,
			ParentID:     parentID,
			AuthorID:     p.AuthorID,
			Labels:       labelNames,
			VersionNum:   p.Version.Number,
			LastModified: lastMod,
			WebUI:        p.Links["webui"],
		})
	}

	for _, c := range comments {
		parentPage := pageByID[c.PageID]
		sp := spaceByID[parentPage.SpaceID]
		bodyVal := ""
		if c.Body.Storage != nil {
			bodyVal = c.Body.Storage.Value
		}
		docs = append(docs, searchDoc{
			ID:           c.ID,
			Type:         "comment",
			Status:       c.Status,
			Title:        c.Title,
			PlainBody:    stripHTML(bodyVal),
			SpaceID:      parentPage.SpaceID,
			SpaceKey:     sp.Key,
			SpaceName:    sp.Name,
			ParentID:     c.PageID,
			AuthorID:     c.Version.AuthorID,
			VersionNum:   c.Version.Number,
			LastModified: c.Version.CreatedAt,
			WebUI:        c.Links["webui"],
		})
	}

	matched := make([]map[string]any, 0)
	for _, doc := range docs {
		if !expr.eval(doc) {
			continue
		}
		excerpt := doc.PlainBody
		if len(excerpt) > 200 {
			excerpt = excerpt[:200] + "..."
		}
		matched = append(matched, map[string]any{
			"content": map[string]any{
				"id":     doc.ID,
				"type":   doc.Type,
				"status": doc.Status,
				"title":  doc.Title,
				"space": map[string]any{
					"id":   doc.SpaceID,
					"key":  doc.SpaceKey,
					"name": doc.SpaceName,
				},
				"version": map[string]any{
					"number": doc.VersionNum,
				},
				"_links": map[string]string{
					"webui": doc.WebUI,
				},
			},
			"title":   doc.Title,
			"excerpt": excerpt,
			"url":     doc.WebUI,
			"resultGlobalContainer": map[string]any{
				"title":      doc.SpaceName,
				"displayUrl": "/spaces/" + doc.SpaceKey,
			},
			"lastModified": doc.LastModified,
		})
	}

	start := saasutil.IntQuery(r, "start", 0, 100000)
	limit := saasutil.IntQuery(r, "limit", 25, 250)
	if limit <= 0 {
		limit = 25
	}
	pageItems, _ := saasutil.PaginateSlice(matched, start, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results":   pageItems,
		"start":     start,
		"limit":     limit,
		"size":      len(pageItems),
		"totalSize": len(matched),
		"cqlQuery":  cql,
		"_links": map[string]string{
			"base":    t.baseURL(),
			"context": "/wiki",
		},
	})
}
