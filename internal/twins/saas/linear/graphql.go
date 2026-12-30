package linear

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// GraphQLRequest represents the JSON body of a POST /graphql request.
type GraphQLRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables,omitempty"`
	OperationName string         `json:"operationName,omitempty"`
}

// GraphQLError represents a single error entry in a GraphQL response.
type GraphQLError struct {
	Message    string         `json:"message"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

// GraphQLResponse represents the standard GraphQL response envelope.
type GraphQLResponse struct {
	Data   any            `json:"data,omitempty"`
	Errors []GraphQLError `json:"errors,omitempty"`
}

type gqlErr struct {
	code    string
	message string
}

func (e *gqlErr) Error() string { return e.message }

func newGQLErr(code, format string, args ...any) *gqlErr {
	return &gqlErr{code: code, message: fmt.Sprintf(format, args...)}
}

// --- AST types ---

type gqlDocument struct {
	operations []*gqlOperation
	fragments  map[string]*gqlFragment
}

type gqlOperation struct {
	kind         string // "query" or "mutation"
	name         string
	varDefaults  map[string]any
	selectionSet []*gqlSelection
}

type gqlFragment struct {
	name          string
	typeCondition string
	selectionSet  []*gqlSelection
}

type gqlSelection struct {
	// Either a regular field, a fragment spread (...Frag), or an inline fragment (... on Type { ... }).
	field          *gqlField
	fragmentSpread string
	inlineType     string
	inlineSet      []*gqlSelection
	directives     []*gqlDirective
}

type gqlField struct {
	alias        string
	name         string
	args         map[string]*gqlValue
	selectionSet []*gqlSelection
	directives   []*gqlDirective
}

func (f *gqlField) outputName() string {
	if f.alias != "" {
		return f.alias
	}
	return f.name
}

type gqlDirective struct {
	name string
	args map[string]*gqlValue
}

type gqlValueKind int

const (
	valNull gqlValueKind = iota
	valBool
	valInt
	valFloat
	valString
	valEnum
	valVariable
	valList
	valObject
)

type gqlValue struct {
	kind   gqlValueKind
	boolV  bool
	intV   int64
	floatV float64
	strV   string
	listV  []*gqlValue
	objV   map[string]*gqlValue
}

func (v *gqlValue) resolve(vars map[string]any) any {
	if v == nil {
		return nil
	}
	switch v.kind {
	case valNull:
		return nil
	case valBool:
		return v.boolV
	case valInt:
		return v.intV
	case valFloat:
		return v.floatV
	case valString, valEnum:
		return v.strV
	case valVariable:
		if vars == nil {
			return nil
		}
		return vars[v.strV]
	case valList:
		out := make([]any, 0, len(v.listV))
		for _, item := range v.listV {
			out = append(out, item.resolve(vars))
		}
		return out
	case valObject:
		out := make(map[string]any, len(v.objV))
		for k, fv := range v.objV {
			if fv.kind == valVariable {
				if vars == nil {
					continue
				}
				val, exists := vars[fv.strV]
				if !exists {
					continue
				}
				out[k] = val
				continue
			}
			out[k] = fv.resolve(vars)
		}
		return out
	default:
		return nil
	}
}

func resolveArgs(args map[string]*gqlValue, vars map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		if v.kind == valVariable {
			if vars == nil {
				continue
			}
			val, exists := vars[v.strV]
			if !exists {
				continue
			}
			out[k] = val
			continue
		}
		out[k] = v.resolve(vars)
	}
	return out
}

// --- Lexer ---

type tokKind int

const (
	tokEOF tokKind = iota
	tokName
	tokInt
	tokFloat
	tokString
	tokLBrace   // {
	tokRBrace   // }
	tokLParen   // (
	tokRParen   // )
	tokLBracket // [
	tokRBracket // ]
	tokColon    // :
	tokEquals   // =
	tokBang     // !
	tokDollar   // $
	tokAt       // @
	tokSpread   // ...
)

type token struct {
	kind tokKind
	val  string
	pos  int
}

type lexer struct {
	src string
	pos int
}

func (l *lexer) skipIgnored() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' {
			l.pos++
			continue
		}
		if c == '#' {
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			continue
		}
		break
	}
}

func (l *lexer) next() (token, error) {
	l.skipIgnored()
	if l.pos >= len(l.src) {
		return token{kind: tokEOF, pos: l.pos}, nil
	}
	start := l.pos
	c := l.src[l.pos]
	switch c {
	case '{':
		l.pos++
		return token{kind: tokLBrace, val: "{", pos: start}, nil
	case '}':
		l.pos++
		return token{kind: tokRBrace, val: "}", pos: start}, nil
	case '(':
		l.pos++
		return token{kind: tokLParen, val: "(", pos: start}, nil
	case ')':
		l.pos++
		return token{kind: tokRParen, val: ")", pos: start}, nil
	case '[':
		l.pos++
		return token{kind: tokLBracket, val: "[", pos: start}, nil
	case ']':
		l.pos++
		return token{kind: tokRBracket, val: "]", pos: start}, nil
	case ':':
		l.pos++
		return token{kind: tokColon, val: ":", pos: start}, nil
	case '=':
		l.pos++
		return token{kind: tokEquals, val: "=", pos: start}, nil
	case '!':
		l.pos++
		return token{kind: tokBang, val: "!", pos: start}, nil
	case '$':
		l.pos++
		return token{kind: tokDollar, val: "$", pos: start}, nil
	case '@':
		l.pos++
		return token{kind: tokAt, val: "@", pos: start}, nil
	case '.':
		if strings.HasPrefix(l.src[l.pos:], "...") {
			l.pos += 3
			return token{kind: tokSpread, val: "...", pos: start}, nil
		}
		return token{}, fmt.Errorf("unexpected '.' at position %d", start)
	case '"':
		return l.readString()
	}

	if c == '-' || (c >= '0' && c <= '9') {
		return l.readNumber()
	}
	if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return l.readName(), nil
	}
	return token{}, fmt.Errorf("unexpected character %q at position %d", c, start)
}

func (l *lexer) readName() token {
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			l.pos++
		} else {
			break
		}
	}
	return token{kind: tokName, val: l.src[start:l.pos], pos: start}
}

func (l *lexer) readNumber() (token, error) {
	start := l.pos
	isFloat := false
	if l.src[l.pos] == '-' {
		l.pos++
	}
	digitStart := l.pos
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	if l.pos == digitStart {
		return token{}, fmt.Errorf("invalid number at position %d", start)
	}
	if l.pos < len(l.src) && l.src[l.pos] == '.' {
		isFloat = true
		l.pos++
		fracStart := l.pos
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
		if l.pos == fracStart {
			return token{}, fmt.Errorf("invalid float at position %d", start)
		}
	}
	if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
		isFloat = true
		l.pos++
		if l.pos < len(l.src) && (l.src[l.pos] == '+' || l.src[l.pos] == '-') {
			l.pos++
		}
		expStart := l.pos
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
		if l.pos == expStart {
			return token{}, fmt.Errorf("invalid exponent at position %d", start)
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
		var b strings.Builder
		for l.pos < len(l.src) {
			if strings.HasPrefix(l.src[l.pos:], `\"""`) {
				b.WriteString(`"""`)
				l.pos += 4
				continue
			}
			if strings.HasPrefix(l.src[l.pos:], `"""`) {
				l.pos += 3
				return token{kind: tokString, val: b.String(), pos: start}, nil
			}
			b.WriteByte(l.src[l.pos])
			l.pos++
		}
		return token{}, fmt.Errorf("unterminated block string at position %d", start)
	}

	l.pos++ // skip opening "
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '"' {
			l.pos++
			return token{kind: tokString, val: b.String(), pos: start}, nil
		}
		if c == '\n' || c == '\r' {
			return token{}, fmt.Errorf("unterminated string at position %d", start)
		}
		if c == '\\' {
			l.pos++
			if l.pos >= len(l.src) {
				return token{}, fmt.Errorf("unterminated escape at position %d", start)
			}
			esc := l.src[l.pos]
			l.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if l.pos+4 > len(l.src) {
					return token{}, fmt.Errorf("invalid unicode escape at position %d", l.pos)
				}
				code, err := strconv.ParseInt(l.src[l.pos:l.pos+4], 16, 32)
				if err != nil {
					return token{}, fmt.Errorf("invalid unicode escape at position %d", l.pos)
				}
				b.WriteRune(rune(code))
				l.pos += 4
			default:
				return token{}, fmt.Errorf("invalid escape \\%c at position %d", esc, l.pos-1)
			}
			continue
		}
		b.WriteByte(c)
		l.pos++
	}
	return token{}, fmt.Errorf("unterminated string at position %d", start)
}

// --- Parser ---

type parser struct {
	tokens []token
	pos    int
}

func parseGraphQL(src string) (*gqlDocument, error) {
	lex := &lexer{src: src}
	var toks []token
	for {
		t, err := lex.next()
		if err != nil {
			return nil, err
		}
		toks = append(toks, t)
		if t.kind == tokEOF {
			break
		}
	}
	p := &parser{tokens: toks}
	return p.parseDocument()
}

func (p *parser) peek() token {
	if p.pos >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *parser) peekAt(offset int) token {
	idx := p.pos + offset
	if idx >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[idx]
}

func (p *parser) advance() token {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *parser) expect(kind tokKind) (token, error) {
	t := p.peek()
	if t.kind != kind {
		return token{}, fmt.Errorf("unexpected token %q at position %d", t.val, t.pos)
	}
	p.pos++
	return t, nil
}

func (p *parser) parseDocument() (*gqlDocument, error) {
	doc := &gqlDocument{
		fragments: make(map[string]*gqlFragment),
	}
	if p.peek().kind == tokEOF {
		return nil, fmt.Errorf("empty GraphQL query")
	}
	for p.peek().kind != tokEOF {
		t := p.peek()
		switch {
		case t.kind == tokLBrace:
			sel, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			doc.operations = append(doc.operations, &gqlOperation{
				kind:         "query",
				varDefaults:  map[string]any{},
				selectionSet: sel,
			})
		case t.kind == tokName && (t.val == "query" || t.val == "mutation" || t.val == "subscription"):
			op, err := p.parseOperation()
			if err != nil {
				return nil, err
			}
			doc.operations = append(doc.operations, op)
		case t.kind == tokName && t.val == "fragment":
			frag, err := p.parseFragmentDef()
			if err != nil {
				return nil, err
			}
			doc.fragments[frag.name] = frag
		default:
			return nil, fmt.Errorf("unexpected token %q at position %d", t.val, t.pos)
		}
	}
	if len(doc.operations) == 0 {
		return nil, fmt.Errorf("document contains no operations")
	}
	return doc, nil
}

func (p *parser) parseOperation() (*gqlOperation, error) {
	kindTok := p.advance()
	op := &gqlOperation{
		kind:        kindTok.val,
		varDefaults: map[string]any{},
	}
	if p.peek().kind == tokName {
		op.name = p.advance().val
	}
	if p.peek().kind == tokLParen {
		if err := p.parseVarDefs(op.varDefaults); err != nil {
			return nil, err
		}
	}
	// Skip optional directives on operation
	if _, err := p.parseDirectives(); err != nil {
		return nil, err
	}
	sel, err := p.parseSelectionSet()
	if err != nil {
		return nil, err
	}
	op.selectionSet = sel
	return op, nil
}

func (p *parser) parseVarDefs(defaults map[string]any) error {
	if _, err := p.expect(tokLParen); err != nil {
		return err
	}
	for p.peek().kind != tokRParen && p.peek().kind != tokEOF {
		if _, err := p.expect(tokDollar); err != nil {
			return err
		}
		nameTok, err := p.expect(tokName)
		if err != nil {
			return err
		}
		if _, err := p.expect(tokColon); err != nil {
			return err
		}
		if err := p.parseTypeRef(); err != nil {
			return err
		}
		if p.peek().kind == tokEquals {
			p.advance()
			val, err := p.parseValue()
			if err != nil {
				return err
			}
			defaults[nameTok.val] = val.resolve(nil)
		}
		if _, err := p.parseDirectives(); err != nil {
			return err
		}
	}
	_, err := p.expect(tokRParen)
	return err
}

func (p *parser) parseTypeRef() error {
	if p.peek().kind == tokLBracket {
		p.advance()
		if err := p.parseTypeRef(); err != nil {
			return err
		}
		if _, err := p.expect(tokRBracket); err != nil {
			return err
		}
	} else {
		if _, err := p.expect(tokName); err != nil {
			return err
		}
	}
	if p.peek().kind == tokBang {
		p.advance()
	}
	return nil
}

func (p *parser) parseFragmentDef() (*gqlFragment, error) {
	p.advance() // "fragment"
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
	if _, err := p.parseDirectives(); err != nil {
		return nil, err
	}
	sel, err := p.parseSelectionSet()
	if err != nil {
		return nil, err
	}
	return &gqlFragment{
		name:          nameTok.val,
		typeCondition: typeTok.val,
		selectionSet:  sel,
	}, nil
}

func (p *parser) parseSelectionSet() ([]*gqlSelection, error) {
	if _, err := p.expect(tokLBrace); err != nil {
		return nil, err
	}
	var sels []*gqlSelection
	for p.peek().kind != tokRBrace && p.peek().kind != tokEOF {
		if p.peek().kind == tokSpread {
			p.advance()
			if p.peek().kind == tokName && p.peek().val == "on" {
				p.advance()
				typeTok, err := p.expect(tokName)
				if err != nil {
					return nil, err
				}
				dirs, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				sub, err := p.parseSelectionSet()
				if err != nil {
					return nil, err
				}
				sels = append(sels, &gqlSelection{
					inlineType: typeTok.val,
					inlineSet:  sub,
					directives: dirs,
				})
			} else if p.peek().kind == tokLBrace || p.peek().kind == tokAt {
				dirs, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				sub, err := p.parseSelectionSet()
				if err != nil {
					return nil, err
				}
				sels = append(sels, &gqlSelection{
					inlineSet:  sub,
					directives: dirs,
				})
			} else {
				fragTok, err := p.expect(tokName)
				if err != nil {
					return nil, err
				}
				dirs, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				sels = append(sels, &gqlSelection{
					fragmentSpread: fragTok.val,
					directives:     dirs,
				})
			}
			continue
		}
		field, err := p.parseField()
		if err != nil {
			return nil, err
		}
		sels = append(sels, &gqlSelection{field: field})
	}
	if _, err := p.expect(tokRBrace); err != nil {
		return nil, err
	}
	return sels, nil
}

func (p *parser) parseField() (*gqlField, error) {
	first, err := p.expect(tokName)
	if err != nil {
		return nil, err
	}
	f := &gqlField{name: first.val}
	if p.peek().kind == tokColon {
		p.advance()
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		f.alias = first.val
		f.name = nameTok.val
	}
	if p.peek().kind == tokLParen {
		args, err := p.parseArguments()
		if err != nil {
			return nil, err
		}
		f.args = args
	}
	dirs, err := p.parseDirectives()
	if err != nil {
		return nil, err
	}
	f.directives = dirs
	if p.peek().kind == tokLBrace {
		sel, err := p.parseSelectionSet()
		if err != nil {
			return nil, err
		}
		f.selectionSet = sel
	}
	return f, nil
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

func (p *parser) parseDirectives() ([]*gqlDirective, error) {
	var dirs []*gqlDirective
	for p.peek().kind == tokAt {
		p.advance()
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		d := &gqlDirective{name: nameTok.val}
		if p.peek().kind == tokLParen {
			args, err := p.parseArguments()
			if err != nil {
				return nil, err
			}
			d.args = args
		}
		dirs = append(dirs, d)
	}
	return dirs, nil
}

func (p *parser) parseValue() (*gqlValue, error) {
	t := p.peek()
	switch t.kind {
	case tokDollar:
		p.advance()
		nameTok, err := p.expect(tokName)
		if err != nil {
			return nil, err
		}
		return &gqlValue{kind: valVariable, strV: nameTok.val}, nil
	case tokInt:
		p.advance()
		n, err := strconv.ParseInt(t.val, 10, 64)
		if err != nil {
			return nil, err
		}
		return &gqlValue{kind: valInt, intV: n}, nil
	case tokFloat:
		p.advance()
		f, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return nil, err
		}
		return &gqlValue{kind: valFloat, floatV: f}, nil
	case tokString:
		p.advance()
		return &gqlValue{kind: valString, strV: t.val}, nil
	case tokName:
		p.advance()
		switch t.val {
		case "true":
			return &gqlValue{kind: valBool, boolV: true}, nil
		case "false":
			return &gqlValue{kind: valBool, boolV: false}, nil
		case "null":
			return &gqlValue{kind: valNull}, nil
		default:
			return &gqlValue{kind: valEnum, strV: t.val}, nil
		}
	case tokLBracket:
		p.advance()
		var items []*gqlValue
		for p.peek().kind != tokRBracket && p.peek().kind != tokEOF {
			item, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		if _, err := p.expect(tokRBracket); err != nil {
			return nil, err
		}
		return &gqlValue{kind: valList, listV: items}, nil
	case tokLBrace:
		p.advance()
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
		return &gqlValue{kind: valObject, objV: obj}, nil
	default:
		return nil, fmt.Errorf("unexpected value token %q at position %d", t.val, t.pos)
	}
}

// --- Execution / Selection Set Projection ---

type gqlObject interface {
	typeName() string
	resolveField(ec *execCtx, field *gqlField, args map[string]any) (any, error)
}

func shouldInclude(dirs []*gqlDirective, vars map[string]any) bool {
	for _, d := range dirs {
		args := resolveArgs(d.args, vars)
		switch d.name {
		case "skip":
			if b, ok := args["if"].(bool); ok && b {
				return false
			}
		case "include":
			if b, ok := args["if"].(bool); ok && !b {
				return false
			}
		}
	}
	return true
}

func collectFields(doc *gqlDocument, sels []*gqlSelection, typeName string, vars map[string]any, visited map[string]bool) []*gqlField {
	var out []*gqlField
	for _, sel := range sels {
		if !shouldInclude(sel.directives, vars) {
			continue
		}
		if sel.field != nil {
			if !shouldInclude(sel.field.directives, vars) {
				continue
			}
			out = append(out, sel.field)
			continue
		}
		if sel.fragmentSpread != "" {
			if visited[sel.fragmentSpread] {
				continue
			}
			frag, ok := doc.fragments[sel.fragmentSpread]
			if !ok {
				continue
			}
			if frag.typeCondition != "" && typeName != "" && frag.typeCondition != typeName {
				continue
			}
			visited[sel.fragmentSpread] = true
			out = append(out, collectFields(doc, frag.selectionSet, typeName, vars, visited)...)
			continue
		}
		if sel.inlineSet != nil {
			if sel.inlineType != "" && typeName != "" && sel.inlineType != typeName {
				continue
			}
			out = append(out, collectFields(doc, sel.inlineSet, typeName, vars, visited)...)
		}
	}
	return out
}

func projectValue(ec *execCtx, val any, sel []*gqlSelection) (any, error) {
	if val == nil {
		return nil, nil
	}
	switch x := val.(type) {
	case gqlObject:
		if len(sel) == 0 {
			return nil, nil
		}
		fields := collectFields(ec.doc, sel, x.typeName(), ec.vars, map[string]bool{})
		res := make(map[string]any, len(fields))
		for _, f := range fields {
			if f.name == "__typename" {
				res[f.outputName()] = x.typeName()
				continue
			}
			args := resolveArgs(f.args, ec.vars)
			fv, err := x.resolveField(ec, f, args)
			if err != nil {
				return nil, err
			}
			pv, err := projectValue(ec, fv, f.selectionSet)
			if err != nil {
				return nil, err
			}
			res[f.outputName()] = pv
		}
		return res, nil
	case []gqlObject:
		out := make([]any, 0, len(x))
		for _, item := range x {
			pv, err := projectValue(ec, item, sel)
			if err != nil {
				return nil, err
			}
			out = append(out, pv)
		}
		return out, nil
	case map[string]any:
		if len(sel) == 0 {
			return x, nil
		}
		fields := collectFields(ec.doc, sel, "", ec.vars, map[string]bool{})
		res := make(map[string]any, len(fields))
		for _, f := range fields {
			v := x[f.name]
			pv, err := projectValue(ec, v, f.selectionSet)
			if err != nil {
				return nil, err
			}
			res[f.outputName()] = pv
		}
		return res, nil
	default:
		return val, nil
	}
}

// Helper conversions for argument maps.
func argString(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	default:
		return fmt.Sprint(x), true
	}
}

func argInt(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

func argFloat(m map[string]any, key string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func argBool(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func argMap(m map[string]any, key string) (map[string]any, bool) {
	if m == nil {
		return nil, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false
	}
	sub, ok := v.(map[string]any)
	return sub, ok
}

func argStringSlice(m map[string]any, key string) ([]string, bool) {
	if m == nil {
		return nil, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false
	}
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if item == nil {
				continue
			}
			out = append(out, fmt.Sprint(item))
		}
		return out, true
	default:
		return nil, false
	}
}

// isWhitespaceOnly checks if a query string is blank.
func isWhitespaceOnly(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
