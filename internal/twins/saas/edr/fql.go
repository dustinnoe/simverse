package edr

import (
	"fmt"
	"strconv"
	"strings"
)

// fqlFieldResolver resolves a dotted FQL field name (e.g. "hostname", "device.hostname")
// into zero or more string values for a candidate entity.
type fqlFieldResolver func(field string) []string

// matchFQL evaluates a Falcon Query Language (FQL) expression against a field resolver.
// Supported syntax:
//   - Equality / wildcard: hostname:'ws01', hostname:'ws*', status:'contained', platform_name:'Windows'
//   - Negation: status:!'contained'
//   - Numeric comparisons: max_severity:>=70, max_severity:>50, max_severity:<80, max_severity:<=40
//   - List membership: platform_name:['Windows','Linux']
//   - Logical AND (+), Logical OR (,), and parenthesized grouping (...)
func matchFQL(expr string, resolve fqlFieldResolver) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	p := &fqlParser{input: expr}
	ok, err := p.parseOr(resolve)
	if err != nil {
		return false, err
	}
	p.skipSpaces()
	if p.pos < len(p.input) {
		return false, fmt.Errorf("unexpected token at position %d: %q", p.pos, p.input[p.pos:])
	}
	return ok, nil
}

// fqlMentionsField reports whether an FQL filter expression explicitly references fieldName.
func fqlMentionsField(expr, fieldName string) bool {
	lower := strings.ToLower(expr)
	target := strings.ToLower(fieldName) + ":"
	return strings.Contains(lower, target)
}

type fqlParser struct {
	input string
	pos   int
}

func (p *fqlParser) skipSpaces() {
	for p.pos < len(p.input) && (p.input[p.pos] == ' ' || p.input[p.pos] == '\t' || p.input[p.pos] == '\n' || p.input[p.pos] == '\r') {
		p.pos++
	}
}

func (p *fqlParser) parseOr(resolve fqlFieldResolver) (bool, error) {
	left, err := p.parseAnd(resolve)
	if err != nil {
		return false, err
	}
	for {
		p.skipSpaces()
		if p.pos < len(p.input) && p.input[p.pos] == ',' {
			p.pos++
			right, err := p.parseAnd(resolve)
			if err != nil {
				return false, err
			}
			left = left || right
		} else {
			break
		}
	}
	return left, nil
}

func (p *fqlParser) parseAnd(resolve fqlFieldResolver) (bool, error) {
	left, err := p.parseAtom(resolve)
	if err != nil {
		return false, err
	}
	for {
		p.skipSpaces()
		if p.pos < len(p.input) && p.input[p.pos] == '+' {
			p.pos++
			right, err := p.parseAtom(resolve)
			if err != nil {
				return false, err
			}
			left = left && right
		} else {
			break
		}
	}
	return left, nil
}

func (p *fqlParser) parseAtom(resolve fqlFieldResolver) (bool, error) {
	p.skipSpaces()
	if p.pos >= len(p.input) {
		return false, fmt.Errorf("unexpected end of filter expression")
	}
	if p.input[p.pos] == '(' {
		p.pos++
		val, err := p.parseOr(resolve)
		if err != nil {
			return false, err
		}
		p.skipSpaces()
		if p.pos >= len(p.input) || p.input[p.pos] != ')' {
			return false, fmt.Errorf("unclosed parenthesis in filter")
		}
		p.pos++
		return val, nil
	}
	return p.parsePredicate(resolve)
}

func (p *fqlParser) parsePredicate(resolve fqlFieldResolver) (bool, error) {
	p.skipSpaces()
	start := p.pos
	for p.pos < len(p.input) {
		ch := p.input[p.pos]
		if ch == ':' || ch == ' ' || ch == '\t' || ch == '+' || ch == ',' || ch == ')' {
			break
		}
		p.pos++
	}
	field := strings.TrimSpace(p.input[start:p.pos])
	if field == "" {
		return false, fmt.Errorf("expected field name at position %d", start)
	}
	p.skipSpaces()
	if p.pos >= len(p.input) || p.input[p.pos] != ':' {
		return false, fmt.Errorf("expected ':' after field %q", field)
	}
	p.pos++ // consume ':'
	p.skipSpaces()

	op := "="
	if p.pos < len(p.input) {
		switch {
		case strings.HasPrefix(p.input[p.pos:], ">="):
			op = ">="
			p.pos += 2
		case strings.HasPrefix(p.input[p.pos:], "<="):
			op = "<="
			p.pos += 2
		case p.input[p.pos] == '!':
			op = "!"
			p.pos++
		case p.input[p.pos] == '>':
			op = ">"
			p.pos++
		case p.input[p.pos] == '<':
			op = "<"
			p.pos++
		}
	}
	p.skipSpaces()

	// List value: ['a','b']
	if p.pos < len(p.input) && p.input[p.pos] == '[' {
		p.pos++
		var listVals []string
		for {
			p.skipSpaces()
			if p.pos < len(p.input) && p.input[p.pos] == ']' {
				p.pos++
				break
			}
			v, err := p.parseValue()
			if err != nil {
				return false, err
			}
			listVals = append(listVals, v)
			p.skipSpaces()
			if p.pos < len(p.input) && p.input[p.pos] == ',' {
				p.pos++
				continue
			}
			if p.pos < len(p.input) && p.input[p.pos] == ']' {
				p.pos++
				break
			}
			return false, fmt.Errorf("expected ',' or ']' in list value for %q", field)
		}
		fieldVals := resolve(strings.ToLower(field))
		matched := false
		for _, want := range listVals {
			if evalFieldOp(fieldVals, "=", want) {
				matched = true
				break
			}
		}
		if op == "!" {
			return !matched, nil
		}
		return matched, nil
	}

	want, err := p.parseValue()
	if err != nil {
		return false, err
	}
	fieldVals := resolve(strings.ToLower(field))
	return evalFieldOp(fieldVals, op, want), nil
}

func (p *fqlParser) parseValue() (string, error) {
	p.skipSpaces()
	if p.pos >= len(p.input) {
		return "", fmt.Errorf("expected value in filter expression")
	}
	ch := p.input[p.pos]
	if ch == '\'' || ch == '"' {
		quote := ch
		p.pos++
		var sb strings.Builder
		for p.pos < len(p.input) {
			c := p.input[p.pos]
			if c == '\\' && p.pos+1 < len(p.input) {
				p.pos++
				sb.WriteByte(p.input[p.pos])
				p.pos++
				continue
			}
			if c == quote {
				p.pos++
				return sb.String(), nil
			}
			sb.WriteByte(c)
			p.pos++
		}
		return "", fmt.Errorf("unterminated quoted string in filter")
	}
	start := p.pos
	for p.pos < len(p.input) {
		c := p.input[p.pos]
		if c == '+' || c == ',' || c == ')' || c == ']' || c == ' ' || c == '\t' {
			break
		}
		p.pos++
	}
	return p.input[start:p.pos], nil
}

func evalFieldOp(fieldVals []string, op, want string) bool {
	switch op {
	case "=":
		for _, fv := range fieldVals {
			if wildcardMatchFold(want, fv) {
				return true
			}
		}
		return false
	case "!":
		for _, fv := range fieldVals {
			if wildcardMatchFold(want, fv) {
				return false
			}
		}
		return true
	case ">", ">=", "<", "<=":
		wantNum, errWant := strconv.ParseFloat(want, 64)
		for _, fv := range fieldVals {
			if errWant == nil {
				if fvNum, errFV := strconv.ParseFloat(fv, 64); errFV == nil {
					switch op {
					case ">":
						if fvNum > wantNum {
							return true
						}
					case ">=":
						if fvNum >= wantNum {
							return true
						}
					case "<":
						if fvNum < wantNum {
							return true
						}
					case "<=":
						if fvNum <= wantNum {
							return true
						}
					}
					continue
				}
			}
			cmp := strings.Compare(strings.ToLower(fv), strings.ToLower(want))
			switch op {
			case ">":
				if cmp > 0 {
					return true
				}
			case ">=":
				if cmp >= 0 {
					return true
				}
			case "<":
				if cmp < 0 {
					return true
				}
			case "<=":
				if cmp <= 0 {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

// wildcardMatchFold matches pattern (supporting '*' wildcards) against s case-insensitively.
func wildcardMatchFold(pattern, s string) bool {
	p := strings.ToLower(pattern)
	t := strings.ToLower(s)
	if !strings.Contains(p, "*") {
		return p == t
	}
	parts := strings.Split(p, "*")
	if !strings.HasPrefix(t, parts[0]) {
		return false
	}
	t = t[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(t, parts[i])
		if idx < 0 {
			return false
		}
		t = t[idx+len(parts[i]):]
	}
	return strings.HasSuffix(t, parts[len(parts)-1])
}
