package airtable

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// formulaTokenKind identifies a lexical token in an Airtable filterByFormula expression.
type formulaTokenKind int

const (
	tokEOF formulaTokenKind = iota
	tokIdent
	tokField
	tokString
	tokNumber
	tokLParen
	tokRParen
	tokComma
	tokEq
	tokNeq
	tokLt
	tokLte
	tokGt
	tokGte
	tokPlus
	tokMinus
	tokStar
	tokSlash
	tokAmp
)

type formulaToken struct {
	kind formulaTokenKind
	text string
	pos  int
}

func tokenizeFormula(src string) ([]formulaToken, error) {
	var tokens []formulaToken
	i := 0
	n := len(src)

	for i < n {
		ch := src[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}

		switch ch {
		case '(':
			tokens = append(tokens, formulaToken{kind: tokLParen, text: "(", pos: i})
			i++
		case ')':
			tokens = append(tokens, formulaToken{kind: tokRParen, text: ")", pos: i})
			i++
		case ',':
			tokens = append(tokens, formulaToken{kind: tokComma, text: ",", pos: i})
			i++
		case '+':
			tokens = append(tokens, formulaToken{kind: tokPlus, text: "+", pos: i})
			i++
		case '-':
			tokens = append(tokens, formulaToken{kind: tokMinus, text: "-", pos: i})
			i++
		case '*':
			tokens = append(tokens, formulaToken{kind: tokStar, text: "*", pos: i})
			i++
		case '/':
			tokens = append(tokens, formulaToken{kind: tokSlash, text: "/", pos: i})
			i++
		case '&':
			tokens = append(tokens, formulaToken{kind: tokAmp, text: "&", pos: i})
			i++
		case '=':
			tokens = append(tokens, formulaToken{kind: tokEq, text: "=", pos: i})
			i++
		case '!':
			if i+1 < n && src[i+1] == '=' {
				tokens = append(tokens, formulaToken{kind: tokNeq, text: "!=", pos: i})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '!' at position %d", i)
			}
		case '<':
			if i+1 < n && src[i+1] == '=' {
				tokens = append(tokens, formulaToken{kind: tokLte, text: "<=", pos: i})
				i += 2
			} else if i+1 < n && src[i+1] == '>' {
				tokens = append(tokens, formulaToken{kind: tokNeq, text: "<>", pos: i})
				i += 2
			} else {
				tokens = append(tokens, formulaToken{kind: tokLt, text: "<", pos: i})
				i++
			}
		case '>':
			if i+1 < n && src[i+1] == '=' {
				tokens = append(tokens, formulaToken{kind: tokGte, text: ">=", pos: i})
				i += 2
			} else {
				tokens = append(tokens, formulaToken{kind: tokGt, text: ">", pos: i})
				i++
			}
		case '{':
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if src[i] == '\\' && i+1 < n {
					sb.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == '}' {
					closed = true
					i++
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated field reference starting at position %d", start)
			}
			tokens = append(tokens, formulaToken{kind: tokField, text: sb.String(), pos: start})
		case '\'', '"':
			quote := ch
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if src[i] == '\\' && i+1 < n {
					next := src[i+1]
					switch next {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte(next)
					}
					i += 2
					continue
				}
				if src[i] == quote {
					// Support doubled quotes as escaped quotes inside string literals.
					if i+1 < n && src[i+1] == quote {
						sb.WriteByte(quote)
						i += 2
						continue
					}
					closed = true
					i++
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal starting at position %d", start)
			}
			tokens = append(tokens, formulaToken{kind: tokString, text: sb.String(), pos: start})
		default:
			if unicode.IsDigit(rune(ch)) || (ch == '.' && i+1 < n && unicode.IsDigit(rune(src[i+1]))) {
				start := i
				seenDot := false
				for i < n {
					c := src[i]
					if unicode.IsDigit(rune(c)) {
						i++
					} else if c == '.' && !seenDot {
						seenDot = true
						i++
					} else {
						break
					}
				}
				tokens = append(tokens, formulaToken{kind: tokNumber, text: src[start:i], pos: start})
			} else if unicode.IsLetter(rune(ch)) || ch == '_' {
				start := i
				for i < n {
					r := rune(src[i])
					if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
						i++
					} else {
						break
					}
				}
				tokens = append(tokens, formulaToken{kind: tokIdent, text: src[start:i], pos: start})
			} else {
				return nil, fmt.Errorf("unexpected character %q at position %d", ch, i)
			}
		}
	}

	tokens = append(tokens, formulaToken{kind: tokEOF, pos: n})
	return tokens, nil
}

type formulaExpr interface {
	eval(fields map[string]any) (any, error)
}

type literalExpr struct {
	val any
}

func (e literalExpr) eval(_ map[string]any) (any, error) {
	return e.val, nil
}

type fieldRefExpr struct {
	name string
}

func (e fieldRefExpr) eval(fields map[string]any) (any, error) {
	if fields == nil {
		return nil, nil
	}
	v, ok := fields[e.name]
	if !ok {
		return nil, nil
	}
	return v, nil
}

type unaryExpr struct {
	op   formulaTokenKind
	expr formulaExpr
}

func (e unaryExpr) eval(fields map[string]any) (any, error) {
	v, err := e.expr.eval(fields)
	if err != nil {
		return nil, err
	}
	num, ok := toNumber(v)
	if !ok {
		return 0.0, nil
	}
	if e.op == tokMinus {
		return -num, nil
	}
	return num, nil
}

type binaryExpr struct {
	op    formulaTokenKind
	left  formulaExpr
	right formulaExpr
}

func (e binaryExpr) eval(fields map[string]any) (any, error) {
	lv, err := e.left.eval(fields)
	if err != nil {
		return nil, err
	}
	rv, err := e.right.eval(fields)
	if err != nil {
		return nil, err
	}

	switch e.op {
	case tokAmp:
		return toString(lv) + toString(rv), nil
	case tokPlus:
		ln, lok := toNumber(lv)
		rn, rok := toNumber(rv)
		if lok && rok {
			return ln + rn, nil
		}
		return toString(lv) + toString(rv), nil
	case tokMinus:
		ln, _ := toNumber(lv)
		rn, _ := toNumber(rv)
		return ln - rn, nil
	case tokStar:
		ln, _ := toNumber(lv)
		rn, _ := toNumber(rv)
		return ln * rn, nil
	case tokSlash:
		ln, _ := toNumber(lv)
		rn, _ := toNumber(rv)
		if rn == 0 {
			return math.NaN(), nil
		}
		return ln / rn, nil
	case tokEq:
		return compareValues(lv, rv) == 0, nil
	case tokNeq:
		return compareValues(lv, rv) != 0, nil
	case tokLt:
		return compareValues(lv, rv) < 0, nil
	case tokLte:
		return compareValues(lv, rv) <= 0, nil
	case tokGt:
		return compareValues(lv, rv) > 0, nil
	case tokGte:
		return compareValues(lv, rv) >= 0, nil
	default:
		return nil, fmt.Errorf("unsupported binary operator")
	}
}

type callExpr struct {
	name string
	args []formulaExpr
}

func (e callExpr) eval(fields map[string]any) (any, error) {
	fn := strings.ToUpper(e.name)
	switch fn {
	case "TRUE":
		return true, nil
	case "FALSE":
		return false, nil
	case "BLANK":
		return "", nil
	case "NOT":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("NOT expects 1 argument, got %d", len(e.args))
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		return !isTruthy(v), nil
	case "AND":
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			if !isTruthy(v) {
				return false, nil
			}
		}
		return true, nil
	case "OR":
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			if isTruthy(v) {
				return true, nil
			}
		}
		return false, nil
	case "XOR":
		count := 0
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			if isTruthy(v) {
				count++
			}
		}
		return count%2 == 1, nil
	case "IF":
		if len(e.args) < 2 || len(e.args) > 3 {
			return nil, fmt.Errorf("IF expects 2 or 3 arguments, got %d", len(e.args))
		}
		cond, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		if isTruthy(cond) {
			return e.args[1].eval(fields)
		}
		if len(e.args) == 3 {
			return e.args[2].eval(fields)
		}
		return nil, nil
	case "FIND":
		if len(e.args) < 2 || len(e.args) > 3 {
			return nil, fmt.Errorf("FIND expects 2 or 3 arguments, got %d", len(e.args))
		}
		needleVal, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		hayVal, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		startPos := 1
		if len(e.args) == 3 {
			sv, err := e.args[2].eval(fields)
			if err != nil {
				return nil, err
			}
			if n, ok := toNumber(sv); ok && int(n) > 1 {
				startPos = int(n)
			}
		}
		needle := toString(needleVal)
		haystack := toString(hayVal)
		if startPos-1 > len(haystack) {
			return 0.0, nil
		}
		idx := strings.Index(haystack[startPos-1:], needle)
		if idx < 0 {
			return 0.0, nil
		}
		return float64(startPos + idx), nil
	case "SEARCH":
		if len(e.args) < 2 || len(e.args) > 3 {
			return nil, fmt.Errorf("SEARCH expects 2 or 3 arguments, got %d", len(e.args))
		}
		needleVal, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		hayVal, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		startPos := 1
		if len(e.args) == 3 {
			sv, err := e.args[2].eval(fields)
			if err != nil {
				return nil, err
			}
			if n, ok := toNumber(sv); ok && int(n) > 1 {
				startPos = int(n)
			}
		}
		needle := strings.ToLower(toString(needleVal))
		haystack := strings.ToLower(toString(hayVal))
		if startPos-1 > len(haystack) {
			return 0.0, nil
		}
		idx := strings.Index(haystack[startPos-1:], needle)
		if idx < 0 {
			return 0.0, nil
		}
		return float64(startPos + idx), nil
	case "LOWER":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("LOWER expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		return strings.ToLower(toString(v)), nil
	case "UPPER":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("UPPER expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		return strings.ToUpper(toString(v)), nil
	case "TRIM":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("TRIM expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		return strings.TrimSpace(toString(v)), nil
	case "LEN":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("LEN expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		return float64(len([]rune(toString(v)))), nil
	case "CONCATENATE":
		var sb strings.Builder
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			sb.WriteString(toString(v))
		}
		return sb.String(), nil
	case "LEFT":
		if len(e.args) != 2 {
			return nil, fmt.Errorf("LEFT expects 2 arguments")
		}
		sv, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		nv, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		runes := []rune(toString(sv))
		n, _ := toNumber(nv)
		k := int(n)
		if k <= 0 {
			return "", nil
		}
		if k > len(runes) {
			k = len(runes)
		}
		return string(runes[:k]), nil
	case "RIGHT":
		if len(e.args) != 2 {
			return nil, fmt.Errorf("RIGHT expects 2 arguments")
		}
		sv, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		nv, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		runes := []rune(toString(sv))
		n, _ := toNumber(nv)
		k := int(n)
		if k <= 0 {
			return "", nil
		}
		if k > len(runes) {
			k = len(runes)
		}
		return string(runes[len(runes)-k:]), nil
	case "SUBSTITUTE":
		if len(e.args) != 3 {
			return nil, fmt.Errorf("SUBSTITUTE expects 3 arguments")
		}
		sv, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		ov, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		nv, err := e.args[2].eval(fields)
		if err != nil {
			return nil, err
		}
		return strings.ReplaceAll(toString(sv), toString(ov), toString(nv)), nil
	case "REGEX_MATCH":
		if len(e.args) != 2 {
			return nil, fmt.Errorf("REGEX_MATCH expects 2 arguments")
		}
		sv, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		pv, err := e.args[1].eval(fields)
		if err != nil {
			return nil, err
		}
		re, err := regexp.Compile(toString(pv))
		if err != nil {
			return nil, fmt.Errorf("invalid regex in REGEX_MATCH: %w", err)
		}
		return re.MatchString(toString(sv)), nil
	case "VALUE":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("VALUE expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		n, _ := toNumber(v)
		return n, nil
	case "ABS":
		if len(e.args) != 1 {
			return nil, fmt.Errorf("ABS expects 1 argument")
		}
		v, err := e.args[0].eval(fields)
		if err != nil {
			return nil, err
		}
		n, _ := toNumber(v)
		return math.Abs(n), nil
	case "SUM":
		sum := 0.0
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			n, _ := toNumber(v)
			sum += n
		}
		return sum, nil
	case "MIN":
		if len(e.args) == 0 {
			return 0.0, nil
		}
		minVal := math.Inf(1)
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			n, _ := toNumber(v)
			if n < minVal {
				minVal = n
			}
		}
		return minVal, nil
	case "MAX":
		if len(e.args) == 0 {
			return 0.0, nil
		}
		maxVal := math.Inf(-1)
		for _, arg := range e.args {
			v, err := arg.eval(fields)
			if err != nil {
				return nil, err
			}
			n, _ := toNumber(v)
			if n > maxVal {
				maxVal = n
			}
		}
		return maxVal, nil
	default:
		return nil, fmt.Errorf("unknown function %q", e.name)
	}
}

type formulaParser struct {
	tokens []formulaToken
	pos    int
}

func parseFormula(src string) (formulaExpr, error) {
	tokens, err := tokenizeFormula(src)
	if err != nil {
		return nil, err
	}
	p := &formulaParser{tokens: tokens}
	expr, err := p.parseComparison()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q at position %d", p.peek().text, p.peek().pos)
	}
	return expr, nil
}

func (p *formulaParser) peek() formulaToken {
	if p.pos >= len(p.tokens) {
		return formulaToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *formulaParser) next() formulaToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *formulaParser) parseComparison() (formulaExpr, error) {
	left, err := p.parseConcat()
	if err != nil {
		return nil, err
	}
	for {
		k := p.peek().kind
		if k == tokEq || k == tokNeq || k == tokLt || k == tokLte || k == tokGt || k == tokGte {
			p.next()
			right, err := p.parseConcat()
			if err != nil {
				return nil, err
			}
			left = binaryExpr{op: k, left: left, right: right}
		} else {
			break
		}
	}
	return left, nil
}

func (p *formulaParser) parseConcat() (formulaExpr, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAmp {
		p.next()
		right, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: tokAmp, left: left, right: right}
	}
	return left, nil
}

func (p *formulaParser) parseAdditive() (formulaExpr, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokPlus || p.peek().kind == tokMinus {
		op := p.next().kind
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *formulaParser) parseMultiplicative() (formulaExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokStar || p.peek().kind == tokSlash {
		op := p.next().kind
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *formulaParser) parseUnary() (formulaExpr, error) {
	if p.peek().kind == tokMinus || p.peek().kind == tokPlus {
		op := p.next().kind
		expr, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return unaryExpr{op: op, expr: expr}, nil
	}
	return p.parsePrimary()
}

func (p *formulaParser) parsePrimary() (formulaExpr, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.next()
		expr, err := p.parseComparison()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')' at position %d", p.peek().pos)
		}
		p.next()
		return expr, nil
	case tokField:
		p.next()
		return fieldRefExpr{name: tok.text}, nil
	case tokString:
		p.next()
		return literalExpr{val: tok.text}, nil
	case tokNumber:
		p.next()
		f, err := strconv.ParseFloat(tok.text, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid number %q: %w", tok.text, err)
		}
		return literalExpr{val: f}, nil
	case tokIdent:
		p.next()
		if p.peek().kind == tokLParen {
			p.next() // consume '('
			var args []formulaExpr
			if p.peek().kind != tokRParen {
				for {
					arg, err := p.parseComparison()
					if err != nil {
						return nil, err
					}
					args = append(args, arg)
					if p.peek().kind == tokComma {
						p.next()
						continue
					}
					break
				}
			}
			if p.peek().kind != tokRParen {
				return nil, fmt.Errorf("expected ')' after arguments to %s at position %d", tok.text, p.peek().pos)
			}
			p.next()
			return callExpr{name: tok.text, args: args}, nil
		}
		switch strings.ToUpper(tok.text) {
		case "TRUE":
			return literalExpr{val: true}, nil
		case "FALSE":
			return literalExpr{val: false}, nil
		case "BLANK":
			return literalExpr{val: ""}, nil
		default:
			// Bare single-word field name without braces (Airtable permits {Status} or Status).
			return fieldRefExpr{name: tok.text}, nil
		}
	default:
		return nil, fmt.Errorf("unexpected token %q at position %d", tok.text, tok.pos)
	}
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return !math.IsNaN(x) && x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case []any:
		return len(x) > 0
	case []string:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return fmt.Sprint(x) != ""
	}
}

func toString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
		return "0"
	case float64:
		if x == math.Trunc(x) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			parts = append(parts, toString(item))
		}
		return strings.Join(parts, ", ")
	case []string:
		return strings.Join(x, ", ")
	default:
		return fmt.Sprint(x)
	}
}

func toNumber(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func compareValues(a, b any) int {
	// Treat nil and empty string equivalently for Airtable BLANK() comparisons.
	if a == nil && b == nil {
		return 0
	}
	if ab, aok := a.(bool); aok {
		if bb, bok := b.(bool); bok {
			switch {
			case ab == bb:
				return 0
			case !ab && bb:
				return -1
			default:
				return 1
			}
		}
	}
	// If either is numeric (not string), compare numerically if both convert.
	_, aIsStr := a.(string)
	_, bIsStr := b.(string)
	if !aIsStr || !bIsStr {
		an, aok := toNumber(a)
		bn, bok := toNumber(b)
		if aok && bok {
			switch {
			case an < bn:
				return -1
			case an > bn:
				return 1
			default:
				return 0
			}
		}
	}
	as := toString(a)
	bs := toString(b)
	switch {
	case as < bs:
		return -1
	case as > bs:
		return 1
	default:
		return 0
	}
}
