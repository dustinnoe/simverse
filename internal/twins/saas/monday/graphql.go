package monday

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// GraphQL AST types for parsing and executing Monday.com API v2 queries and mutations.

type gqlDocument struct {
	Operations []*gqlOperation
	Fragments  map[string]*gqlFragment
}

type gqlOperation struct {
	Type         string // "query" or "mutation"
	Name         string
	VarDefs      []*gqlVarDef
	SelectionSet []*gqlSelection
}

type gqlVarDef struct {
	Name         string
	DefaultValue *gqlValue
}

type gqlFragment struct {
	Name          string
	TypeCondition string
	SelectionSet  []*gqlSelection
}

type gqlSelection struct {
	Kind           string // "field", "fragment_spread", "inline_fragment"
	Alias          string
	Name           string
	Arguments      map[string]*gqlValue
	SelectionSet   []*gqlSelection
	TypeCondition  string
	SkipDirective  *gqlValue
	InclDirective  *gqlValue
}

type gqlValueKind int

const (
	gqlValVariable gqlValueKind = iota
	gqlValInt
	gqlValFloat
	gqlValString
	gqlValBool
	gqlValNull
	gqlValEnum
	gqlValList
	gqlValObject
)

type gqlValue struct {
	Kind   gqlValueKind
	Str    string
	Int    int64
	Float  float64
	Bool   bool
	List   []*gqlValue
	Object map[string]*gqlValue
}

// Resolve evaluates a GraphQL AST value against runtime variables.
func (v *gqlValue) Resolve(vars map[string]any) (any, bool) {
	if v == nil {
		return nil, false
	}
	switch v.Kind {
	case gqlValVariable:
		if vars == nil {
			return nil, false
		}
		val, ok := vars[v.Str]
		return val, ok
	case gqlValInt:
		return v.Int, true
	case gqlValFloat:
		return v.Float, true
	case gqlValString, gqlValEnum:
		return v.Str, true
	case gqlValBool:
		return v.Bool, true
	case gqlValNull:
		return nil, true
	case gqlValList:
		out := make([]any, 0, len(v.List))
		for _, item := range v.List {
			rv, _ := item.Resolve(vars)
			out = append(out, rv)
		}
		return out, true
	case gqlValObject:
		out := make(map[string]any, len(v.Object))
		for k, fv := range v.Object {
			if rv, ok := fv.Resolve(vars); ok {
				out[k] = rv
			}
		}
		return out, true
	default:
		return nil, false
	}
}

// Lexer

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokName
	tokInt
	tokFloat
	tokString
	tokBang    // !
	tokDollar  // $
	tokLParen  // (
	tokRParen  // )
	tokSpread  // ...
	tokColon   // :
	tokEquals  // =
	tokAt      // @
	tokLBrack  // [
	tokRBrack  // ]
	tokLBrace  // {
	tokRBrace  // }
	tokPipe    // |
)

type token struct {
	kind tokenKind
	val  string
	pos  int
}

type lexer struct {
	src string
	pos int
}

func (l *lexer) skipIgnored() {
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ',' {
			l.pos++
			continue
		}
		if ch == '#' {
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			continue
		}
		// Skip UTF-8 BOM if present.
		if ch == 0xEF && l.pos+2 < len(l.src) && l.src[l.pos+1] == 0xBB && l.src[l.pos+2] == 0xBF {
			l.pos += 3
			continue
		}
		break
	}
}

func (l *lexer) nextToken() (token, error) {
	l.skipIgnored()
	if l.pos >= len(l.src) {
		return token{kind: tokEOF, pos: l.pos}, nil
	}
	start := l.pos
	ch := l.src[l.pos]
	switch ch {
	case '!':
		l.pos++
		return token{kind: tokBang, val: "!", pos: start}, nil
	case '$':
		l.pos++
		return token{kind: tokDollar, val: "$", pos: start}, nil
	case '(':
		l.pos++
		return token{kind: tokLParen, val: "(", pos: start}, nil
	case ')':
		l.pos++
		return token{kind: tokRParen, val: ")", pos: start}, nil
	case ':':
		l.pos++
		return token{kind: tokColon, val: ":", pos: start}, nil
	case '=':
		l.pos++
		return token{kind: tokEquals, val: "=", pos: start}, nil
	case '@':
		l.pos++
		return token{kind: tokAt, val: "@", pos: start}, nil
	case '[':
		l.pos++
		return token{kind: tokLBrack, val: "[", pos: start}, nil
	case ']':
		l.pos++
		return token{kind: tokRBrack, val: "]", pos: start}, nil
	case '{':
		l.pos++
		return token{kind: tokLBrace, val: "{", pos: start}, nil
	case '}':
		l.pos++
		return token{kind: tokRBrace, val: "}", pos: start}, nil
	case '|':
		l.pos++
		return token{kind: tokPipe, val: "|", pos: start}, nil
	case '.':
		if strings.HasPrefix(l.src[l.pos:], "...") {
			l.pos += 3
			return token{kind: tokSpread, val: "...", pos: start}, nil
		}
		return token{}, fmt.Errorf("unexpected character '.' at position %d", start)
	case '"':
		return l.readString()
	}

	if ch == '-' || (ch >= '0' && ch <= '9') {
		return l.readNumber()
	}
	if ch == '_' || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') {
		l.pos++
		for l.pos < len(l.src) {
			c := l.src[l.pos]
			if c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				l.pos++
			} else {
				break
			}
		}
		return token{kind: tokName, val: l.src[start:l.pos], pos: start}, nil
	}
	r, _ := utf8.DecodeRuneInString(l.src[l.pos:])
	return token{}, fmt.Errorf("unexpected character %q at position %d", r, start)
}

func (l *lexer) readNumber() (token, error) {
	start := l.pos
	isFloat := false
	if l.src[l.pos] == '-' {
		l.pos++
	}
	if l.pos >= len(l.src) || l.src[l.pos] < '0' || l.src[l.pos] > '9' {
		return token{}, fmt.Errorf("invalid number at position %d", start)
	}
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	if l.pos < len(l.src) && l.src[l.pos] == '.' {
		isFloat = true
		l.pos++
		if l.pos >= len(l.src) || l.src[l.pos] < '0' || l.src[l.pos] > '9' {
			return token{}, fmt.Errorf("invalid float at position %d", start)
		}
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
	}
	if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
		isFloat = true
		l.pos++
		if l.pos < len(l.src) && (l.src[l.pos] == '+' || l.src[l.pos] == '-') {
			l.pos++
		}
		if l.pos >= len(l.src) || l.src[l.pos] < '0' || l.src[l.pos] > '9' {
			return token{}, fmt.Errorf("invalid exponent at position %d", start)
		}
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
	}
	kind := tokInt
	if isFloat {
		kind = tokFloat
	}
	return token{kind: kind, val: l.src[start:l.pos], pos: start}, nil
}

func (l *lexer) readString() (token, error) {
	start := l.pos
	// Block string """..."""
	if strings.HasPrefix(l.src[l.pos:], `"""`) {
		l.pos += 3
		var sb strings.Builder
		for l.pos < len(l.src) {
			if strings.HasPrefix(l.src[l.pos:], `\"""`) {
				sb.WriteString(`"""`)
				l.pos += 4
				continue
			}
			if strings.HasPrefix(l.src[l.pos:], `"""`) {
				l.pos += 3
				return token{kind: tokString, val: sb.String(), pos: start}, nil
			}
			sb.WriteByte(l.src[l.pos])
			l.pos++
		}
		return token{}, fmt.Errorf("unterminated block string at position %d", start)
	}

	// Single-line string "..."
	l.pos++ // skip opening quote
	var sb strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '"' {
			l.pos++
			return token{kind: tokString, val: sb.String(), pos: start}, nil
		}
		if ch == '\n' || ch == '\r' {
			return token{}, fmt.Errorf("unterminated string literal at position %d", start)
		}
		if ch == '\\' {
			l.pos++
			if l.pos >= len(l.src) {
				return token{}, fmt.Errorf("unterminated escape sequence at position %d", start)
			}
			esc := l.src[l.pos]
			l.pos++
			switch esc {
			case '"', '\\', '/':
				sb.WriteByte(esc)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				if l.pos+4 > len(l.src) {
					return token{}, fmt.Errorf("invalid unicode escape at position %d", l.pos)
				}
				hexStr := l.src[l.pos : l.pos+4]
				u, err := strconv.ParseUint(hexStr, 16, 32)
				if err != nil {
					return token{}, fmt.Errorf("invalid unicode escape \\u%s", hexStr)
				}
				l.pos += 4
				r := rune(u)
				if utf16.IsSurrogate(r) && l.pos+6 <= len(l.src) && l.src[l.pos] == '\\' && l.src[l.pos+1] == 'u' {
					if u2, err2 := strconv.ParseUint(l.src[l.pos+2:l.pos+6], 16, 32); err2 == nil {
						r = utf16.DecodeRune(r, rune(u2))
						l.pos += 6
					}
				}
				sb.WriteRune(r)
			default:
				return token{}, fmt.Errorf("invalid escape character '\\%c' at position %d", esc, l.pos-1)
			}
			continue
		}
		sb.WriteByte(ch)
		l.pos++
	}
	return token{}, fmt.Errorf("unterminated string literal at position %d", start)
}

// Parser

type parser struct {
	tokens []token
	idx    int
}

func parseGraphQL(src string) (*gqlDocument, error) {
	lex := &lexer{src: src}
	var toks []token
	for {
		tok, err := lex.nextToken()
		if err != nil {
			return nil, err
		}
		toks = append(toks, tok)
		if tok.kind == tokEOF {
			break
		}
	}
	p := &parser{tokens: toks}
	return p.parseDocument()
}

func (p *parser) peek() token {
	if p.idx >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.idx]
}

func (p *parser) next() token {
	t := p.peek()
	if p.idx < len(p.tokens) {
		p.idx++
	}
	return t
}

func (p *parser) expect(kind tokenKind) (token, error) {
	t := p.peek()
	if t.kind != kind {
		return token{}, fmt.Errorf("unexpected token %q at position %d", t.val, t.pos)
	}
	return p.next(), nil
}

func (p *parser) parseDocument() (*gqlDocument, error) {
	doc := &gqlDocument{
		Fragments: make(map[string]*gqlFragment),
	}
	if p.peek().kind == tokEOF {
		return nil, fmt.Errorf("empty GraphQL document")
	}
	for p.peek().kind != tokEOF {
		t := p.peek()
		switch {
		case t.kind == tokLBrace:
			sels, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			doc.Operations = append(doc.Operations, &gqlOperation{
				Type:         "query",
				SelectionSet: sels,
			})
		case t.kind == tokName && (t.val == "query" || t.val == "mutation" || t.val == "subscription"):
			op, err := p.parseOperation()
			if err != nil {
				return nil, err
			}
			doc.Operations = append(doc.Operations, op)
		case t.kind == tokName && t.val == "fragment":
			frag, err := p.parseFragment()
			if err != nil {
				return nil, err
			}
			doc.Fragments[frag.Name] = frag
		default:
			return nil, fmt.Errorf("unexpected token %q at position %d", t.val, t.pos)
		}
	}
	if len(doc.Operations) == 0 {
		return nil, fmt.Errorf("GraphQL document contains no operation")
	}
	return doc, nil
}

func (p *parser) parseOperation() (*gqlOperation, error) {
	opTok := p.next()
	op := &gqlOperation{Type: opTok.val}
	if p.peek().kind == tokName {
		op.Name = p.next().val
	}
	if p.peek().kind == tokLParen {
		defs, err := p.parseVarDefs()
		if err != nil {
			return nil, err
		}
		op.VarDefs = defs
	}
	if err := p.skipDirectives(); err != nil {
		return nil, err
	}
	sels, err := p.parseSelectionSet()
	if err != nil {
		return nil, err
	}
	op.SelectionSet = sels
	return op, nil
}

func (p *parser) parseVarDefs() ([]*gqlVarDef, error) {
	if _, err := p.expect(tokLParen); err != nil {
		return nil, err
	}
	var defs []*gqlVarDef
	for p.peek().kind != tokRParen && p.peek().kind != tokEOF {
		if _, err := p.expect(tokDollar); err != nil {
			return nil, err
		}
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokColon); err != nil {
			return nil, err
		}
		if err := p.skipTypeRef(); err != nil {
			return nil, err
		}
		vd := &gqlVarDef{Name: nameTok.val}
		if p.peek().kind == tokEquals {
			p.next()
			val, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			vd.DefaultValue = val
		}
		if err := p.skipDirectives(); err != nil {
			return nil, err
		}
		defs = append(defs, vd)
	}
	if _, err := p.expect(tokRParen); err != nil {
		return nil, err
	}
	return defs, nil
}

func (p *parser) skipTypeRef() error {
	if p.peek().kind == tokLBrack {
		p.next()
		if err := p.skipTypeRef(); err != nil {
			return err
		}
		if _, err := p.expect(tokRBrack); err != nil {
			return err
		}
	} else {
		if _, err := p.expect(tokName); err != nil {
			return err
		}
	}
	if p.peek().kind == tokBang {
		p.next()
	}
	return nil
}

func (p *parser) parseFragment() (*gqlFragment, error) {
	p.next() // consume "fragment"
	nameTok, err := p.expect(tokName)
	if err != nil {
		return nil, err
	}
	onTok, err := p.expect(tokName)
	if err != nil || onTok.val != "on" {
		return nil, fmt.Errorf("expected 'on' in fragment definition at position %d", onTok.pos)
	}
	typeTok, err := p.expect(tokName)
	if err != nil {
		return nil, err
	}
	if err := p.skipDirectives(); err != nil {
		return nil, err
	}
	sels, err := p.parseSelectionSet()
	if err != nil {
		return nil, err
	}
	return &gqlFragment{
		Name:          nameTok.val,
		TypeCondition: typeTok.val,
		SelectionSet:  sels,
	}, nil
}

func (p *parser) parseSelectionSet() ([]*gqlSelection, error) {
	if _, err := p.expect(tokLBrace); err != nil {
		return nil, err
	}
	var sels []*gqlSelection
	for p.peek().kind != tokRBrace && p.peek().kind != tokEOF {
		if p.peek().kind == tokSpread {
			p.next()
			if p.peek().kind == tokName && p.peek().val != "on" {
				name := p.next().val
				skipDir, inclDir, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				sels = append(sels, &gqlSelection{
					Kind:          "fragment_spread",
					Name:          name,
					SkipDirective: skipDir,
					InclDirective: inclDir,
				})
				continue
			}
			var typeCond string
			if p.peek().kind == tokName && p.peek().val == "on" {
				p.next()
				tc, err := p.expect(tokName)
				if err != nil {
					return nil, err
				}
				typeCond = tc.val
			}
			skipDir, inclDir, err := p.parseDirectives()
			if err != nil {
				return nil, err
			}
			sub, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			sels = append(sels, &gqlSelection{
				Kind:          "inline_fragment",
				TypeCondition: typeCond,
				SelectionSet:  sub,
				SkipDirective: skipDir,
				InclDirective: inclDir,
			})
			continue
		}

		first, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		sel := &gqlSelection{
			Kind: "field",
			Name: first.val,
		}
		if p.peek().kind == tokColon {
			p.next()
			realName, err := p.expect(tokName)
			if err != nil {
				return nil, err
			}
			sel.Alias = first.val
			sel.Name = realName.val
		}
		if p.peek().kind == tokLParen {
			args, err := p.parseArguments()
			if err != nil {
				return nil, err
			}
			sel.Arguments = args
		}
		skipDir, inclDir, err := p.parseDirectives()
		if err != nil {
			return nil, err
		}
		sel.SkipDirective = skipDir
		sel.InclDirective = inclDir
		if p.peek().kind == tokLBrace {
			sub, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			sel.SelectionSet = sub
		}
		sels = append(sels, sel)
	}
	if _, err := p.expect(tokRBrace); err != nil {
		return nil, err
	}
	return sels, nil
}

func (p *parser) parseArguments() (map[string]*gqlValue, error) {
	if _, err := p.expect(tokLParen); err != nil {
		return nil, err
	}
	args := make(map[string]*gqlValue)
	for p.peek().kind != tokRParen && p.peek().kind != tokEOF {
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokColon); err != nil {
			return nil, err
		}
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		args[nameTok.val] = val
	}
	if _, err := p.expect(tokRParen); err != nil {
		return nil, err
	}
	return args, nil
}

func (p *parser) parseDirectives() (skipVal, inclVal *gqlValue, err error) {
	for p.peek().kind == tokAt {
		p.next()
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, nil, err
		}
		var args map[string]*gqlValue
		if p.peek().kind == tokLParen {
			args, err = p.parseArguments()
			if err != nil {
				return nil, nil, err
			}
		}
		switch nameTok.val {
		case "skip":
			if args != nil {
				skipVal = args["if"]
			}
		case "include":
			if args != nil {
				inclVal = args["if"]
			}
		}
	}
	return skipVal, inclVal, nil
}

func (p *parser) skipDirectives() error {
	_, _, err := p.parseDirectives()
	return err
}

func (p *parser) parseValue() (*gqlValue, error) {
	t := p.peek()
	switch t.kind {
	case tokDollar:
		p.next()
		n, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		return &gqlValue{Kind: gqlValVariable, Str: n.val}, nil
	case tokInt:
		p.next()
		iv, err := strconv.ParseInt(t.val, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q: %w", t.val, err)
		}
		return &gqlValue{Kind: gqlValInt, Int: iv, Str: t.val}, nil
	case tokFloat:
		p.next()
		fv, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid float %q: %w", t.val, err)
		}
		return &gqlValue{Kind: gqlValFloat, Float: fv, Str: t.val}, nil
	case tokString:
		p.next()
		return &gqlValue{Kind: gqlValString, Str: t.val}, nil
	case tokName:
		p.next()
		switch t.val {
		case "true":
			return &gqlValue{Kind: gqlValBool, Bool: true}, nil
		case "false":
			return &gqlValue{Kind: gqlValBool, Bool: false}, nil
		case "null":
			return &gqlValue{Kind: gqlValNull}, nil
		default:
			return &gqlValue{Kind: gqlValEnum, Str: t.val}, nil
		}
	case tokLBrack:
		p.next()
		var list []*gqlValue
		for p.peek().kind != tokRBrack && p.peek().kind != tokEOF {
			item, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			list = append(list, item)
		}
		if _, err := p.expect(tokRBrack); err != nil {
			return nil, err
		}
		return &gqlValue{Kind: gqlValList, List: list}, nil
	case tokLBrace:
		p.next()
		obj := make(map[string]*gqlValue)
		for p.peek().kind != tokRBrace && p.peek().kind != tokEOF {
			kTok, err := p.expect(tokName)
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(tokColon); err != nil {
				return nil, err
			}
			v, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			obj[kTok.val] = v
		}
		if _, err := p.expect(tokRBrace); err != nil {
			return nil, err
		}
		return &gqlValue{Kind: gqlValObject, Object: obj}, nil
	default:
		return nil, fmt.Errorf("unexpected token %q at position %d while parsing value", t.val, t.pos)
	}
}

// expandSelections flattens fragment spreads and inline fragments and applies @skip/@include directives.
func expandSelections(sels []*gqlSelection, frags map[string]*gqlFragment, vars map[string]any, typeName string) []*gqlSelection {
	var out []*gqlSelection
	for _, s := range sels {
		if shouldSkipSelection(s, vars) {
			continue
		}
		switch s.Kind {
		case "field":
			out = append(out, s)
		case "fragment_spread":
			if f, ok := frags[s.Name]; ok {
				if f.TypeCondition == "" || typeName == "" || strings.EqualFold(f.TypeCondition, typeName) {
					out = append(out, expandSelections(f.SelectionSet, frags, vars, typeName)...)
				}
			}
		case "inline_fragment":
			if s.TypeCondition == "" || typeName == "" || strings.EqualFold(s.TypeCondition, typeName) {
				out = append(out, expandSelections(s.SelectionSet, frags, vars, typeName)...)
			}
		}
	}
	return out
}

func shouldSkipSelection(s *gqlSelection, vars map[string]any) bool {
	if s.SkipDirective != nil {
		if v, ok := s.SkipDirective.Resolve(vars); ok {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	if s.InclDirective != nil {
		if v, ok := s.InclDirective.Resolve(vars); ok {
			if b, ok := v.(bool); ok && !b {
				return true
			}
		}
	}
	return false
}

func selectionKey(s *gqlSelection) string {
	if s.Alias != "" {
		return s.Alias
	}
	return s.Name
}

func resolveArgs(args map[string]*gqlValue, vars map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		if rv, ok := v.Resolve(vars); ok {
			out[k] = rv
		}
	}
	return out
}

func slugifyID(s string) string {
	var sb strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
			prevUnderscore = false
		} else if unicode.IsSpace(r) || r == '-' || r == '_' {
			if sb.Len() > 0 && !prevUnderscore {
				sb.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	return strings.Trim(sb.String(), "_")
}
