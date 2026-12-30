package okta

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// filterToken represents a single lexical unit in an Okta SCIM-style filter/search expression.
type filterToken struct {
	kind string // "word", "string", "lparen", "rparen"
	val  string
}

// filterExpr is a compiled AST node for an Okta filter/search expression.
type filterExpr interface {
	eval(doc map[string]any) bool
}

type andExpr struct {
	left, right filterExpr
}

func (e *andExpr) eval(doc map[string]any) bool {
	return e.left.eval(doc) && e.right.eval(doc)
}

type orExpr struct {
	left, right filterExpr
}

func (e *orExpr) eval(doc map[string]any) bool {
	return e.left.eval(doc) || e.right.eval(doc)
}

type cmpExpr struct {
	attr string
	op   string
	val  string
}

func (e *cmpExpr) eval(doc map[string]any) bool {
	vals := resolveAttrValues(doc, strings.Split(e.attr, "."))
	if e.op == "pr" {
		for _, v := range vals {
			if v != "" {
				return true
			}
		}
		return false
	}
	if len(vals) == 0 {
		return e.op == "ne"
	}
	if e.op == "ne" {
		for _, v := range vals {
			if strings.EqualFold(v, e.val) {
				return false
			}
		}
		return true
	}
	for _, v := range vals {
		if compareValue(v, e.op, e.val) {
			return true
		}
	}
	return false
}

func compareValue(actual, op, expected string) bool {
	aLow := strings.ToLower(actual)
	eLow := strings.ToLower(expected)
	switch op {
	case "eq":
		return aLow == eLow
	case "ne":
		return aLow != eLow
	case "co":
		return strings.Contains(aLow, eLow)
	case "sw":
		return strings.HasPrefix(aLow, eLow)
	case "ew":
		return strings.HasSuffix(aLow, eLow)
	case "gt":
		return actual > expected
	case "ge":
		return actual >= expected
	case "lt":
		return actual < expected
	case "le":
		return actual <= expected
	default:
		return false
	}
}

func resolveAttrValues(cur any, parts []string) []string {
	if cur == nil || len(parts) == 0 {
		return nil
	}
	switch node := cur.(type) {
	case []any:
		var out []string
		for _, elem := range node {
			out = append(out, resolveAttrValues(elem, parts)...)
		}
		return out
	case map[string]any:
		key := parts[0]
		var next any
		var found bool
		if v, ok := node[key]; ok {
			next = v
			found = true
		} else {
			for k, v := range node {
				if strings.EqualFold(k, key) {
					next = v
					found = true
					break
				}
			}
		}
		if !found || next == nil {
			return nil
		}
		if len(parts) == 1 {
			return flattenLeaf(next)
		}
		return resolveAttrValues(next, parts[1:])
	default:
		return nil
	}
}

func flattenLeaf(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			out = append(out, flattenLeaf(item)...)
		}
		return out
	case nil:
		return nil
	default:
		return []string{fmt.Sprint(x)}
	}
}

func tokenizeFilter(input string) ([]filterToken, error) {
	var tokens []filterToken
	runes := []rune(input)
	i := 0
	for i < len(runes) {
		ch := runes[i]
		if unicode.IsSpace(ch) {
			i++
			continue
		}
		switch ch {
		case '(':
			tokens = append(tokens, filterToken{kind: "lparen", val: "("})
			i++
		case ')':
			tokens = append(tokens, filterToken{kind: "rparen", val: ")"})
			i++
		case '"', '\'':
			quote := ch
			i++
			var sb strings.Builder
			closed := false
			for i < len(runes) {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
					sb.WriteRune(runes[i])
					i++
					continue
				}
				if runes[i] == quote {
					i++
					closed = true
					break
				}
				sb.WriteRune(runes[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal in filter")
			}
			tokens = append(tokens, filterToken{kind: "string", val: sb.String()})
		default:
			start := i
			for i < len(runes) && !unicode.IsSpace(runes[i]) && runes[i] != '(' && runes[i] != ')' && runes[i] != '"' && runes[i] != '\'' {
				i++
			}
			tokens = append(tokens, filterToken{kind: "word", val: string(runes[start:i])})
		}
	}
	return tokens, nil
}

type filterParser struct {
	tokens []filterToken
	pos    int
}

func parseFilter(raw string) (filterExpr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	tokens, err := tokenizeFilter(raw)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, nil
	}
	p := &filterParser{tokens: tokens}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		return nil, fmt.Errorf("unexpected token %q in filter", p.tokens[p.pos].val)
	}
	return expr, nil
}

func (p *filterParser) peek() (filterToken, bool) {
	if p.pos >= len(p.tokens) {
		return filterToken{}, false
	}
	return p.tokens[p.pos], true
}

func (p *filterParser) next() (filterToken, bool) {
	if p.pos >= len(p.tokens) {
		return filterToken{}, false
	}
	tok := p.tokens[p.pos]
	p.pos++
	return tok, true
}

func (p *filterParser) parseOr() (filterExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "word" || !strings.EqualFold(tok.val, "or") {
			break
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &orExpr{left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd() (filterExpr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "word" || !strings.EqualFold(tok.val, "and") {
			break
		}
		p.next()
		right, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}
		left = &andExpr{left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parsePrimary() (filterExpr, error) {
	tok, ok := p.next()
	if !ok {
		return nil, fmt.Errorf("unexpected end of filter expression")
	}
	if tok.kind == "lparen" {
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		closeTok, ok := p.next()
		if !ok || closeTok.kind != "rparen" {
			return nil, fmt.Errorf("missing closing ')' in filter expression")
		}
		return inner, nil
	}
	if tok.kind != "word" {
		return nil, fmt.Errorf("expected attribute name, got %q", tok.val)
	}
	attr := tok.val
	opTok, ok := p.next()
	if !ok || opTok.kind != "word" {
		return nil, fmt.Errorf("expected operator after %q", attr)
	}
	op := strings.ToLower(opTok.val)
	switch op {
	case "pr":
		return &cmpExpr{attr: attr, op: "pr"}, nil
	case "eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le":
		valTok, ok := p.next()
		if !ok || (valTok.kind != "string" && valTok.kind != "word") {
			return nil, fmt.Errorf("expected value after operator %q", op)
		}
		return &cmpExpr{attr: attr, op: op, val: valTok.val}, nil
	default:
		return nil, fmt.Errorf("unsupported filter operator %q", opTok.val)
	}
}

// matchesFilter evaluates an optional compiled filter expression against any JSON-serializable object.
func matchesFilter(expr filterExpr, item any) bool {
	if expr == nil {
		return true
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return false
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	return expr.eval(doc)
}
