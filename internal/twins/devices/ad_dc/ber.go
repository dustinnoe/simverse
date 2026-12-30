package ad_dc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxBERElementBytes = 4 << 20 // 4 MiB safety cap

// ASN.1 tag classes.
const (
	berClassUniversal   byte = 0x00
	berClassApplication byte = 0x40
	berClassContext     byte = 0x80
	berClassPrivate     byte = 0xC0

	berFlagConstructed byte = 0x20
)

// Common Universal ASN.1 tags.
const (
	berTagBoolean         byte = 0x01
	berTagInteger         byte = 0x02
	berTagBitString       byte = 0x03
	berTagOctetString     byte = 0x04
	berTagNull            byte = 0x05
	berTagOID             byte = 0x06
	berTagEnumerated      byte = 0x0A
	berTagUTF8String      byte = 0x0C
	berTagGeneralizedTime byte = 0x18
	berTagGeneralString   byte = 0x1B
	berTagSequence        byte = 0x30
	berTagSet             byte = 0x31
)

// berElem represents a decoded ASN.1/BER TLV element.
type berElem struct {
	TagByte     byte
	Class       byte
	Constructed bool
	TagNumber   int
	Value       []byte
	Children    []*berElem
}

// readBERElement reads a single complete ASN.1/BER TLV element from r.
func readBERElement(r io.Reader) (*berElem, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	tagByte := first[0]
	class := tagByte & 0xC0
	constructed := (tagByte & berFlagConstructed) != 0
	tagNum := int(tagByte & 0x1F)

	if tagNum == 0x1F {
		tagNum = 0
		for i := 0; i < 4; i++ {
			var b [1]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return nil, err
			}
			tagNum = (tagNum << 7) | int(b[0]&0x7F)
			if b[0]&0x80 == 0 {
				break
			}
		}
	}

	var lenByte [1]byte
	if _, err := io.ReadFull(r, lenByte[:]); err != nil {
		return nil, err
	}
	var length int
	if lenByte[0]&0x80 == 0 {
		length = int(lenByte[0])
	} else {
		numOctets := int(lenByte[0] & 0x7F)
		if numOctets == 0 {
			return nil, errors.New("ber: indefinite length encoding is not supported")
		}
		if numOctets > 4 {
			return nil, fmt.Errorf("ber: length prefix too large (%d octets)", numOctets)
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:numOctets]); err != nil {
			return nil, err
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int(lenBuf[i])
		}
	}

	if length < 0 || length > maxBERElementBytes {
		return nil, fmt.Errorf("ber: element length %d exceeds limit", length)
	}

	val := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, val); err != nil {
			return nil, err
		}
	}

	elem := &berElem{
		TagByte:     tagByte,
		Class:       class,
		Constructed: constructed,
		TagNumber:   tagNum,
		Value:       val,
	}
	if constructed && len(val) > 0 {
		children, err := parseBERChildren(val)
		if err != nil {
			return nil, err
		}
		elem.Children = children
	}
	return elem, nil
}

func parseBERElement(buf []byte) (*berElem, error) {
	return readBERElement(bytes.NewReader(buf))
}

func parseBERChildren(buf []byte) ([]*berElem, error) {
	r := bytes.NewReader(buf)
	var out []*berElem
	for r.Len() > 0 {
		child, err := readBERElement(r)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
	}
	return out, nil
}

func (e *berElem) Int64() (int64, error) {
	if e == nil || len(e.Value) == 0 {
		return 0, errors.New("ber: empty integer")
	}
	if len(e.Value) > 8 {
		return 0, errors.New("ber: integer overflow")
	}
	var val int64
	if e.Value[0]&0x80 != 0 {
		val = -1
	}
	for _, b := range e.Value {
		val = (val << 8) | int64(b)
	}
	return val, nil
}

func (e *berElem) Bool() bool {
	return e != nil && len(e.Value) > 0 && e.Value[0] != 0
}

func (e *berElem) String() string {
	if e == nil {
		return ""
	}
	return string(e.Value)
}

func (e *berElem) findContext(tagNum int) *berElem {
	if e == nil {
		return nil
	}
	for _, c := range e.Children {
		if c.Class == berClassContext && c.TagNumber == tagNum {
			return c
		}
	}
	return nil
}

// Encoding helpers.

func encodeBERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp [8]byte
	i := len(tmp)
	for v := n; v > 0; v >>= 8 {
		i--
		tmp[i] = byte(v & 0xFF)
	}
	count := len(tmp) - i
	out := make([]byte, 1+count)
	out[0] = byte(0x80 | count)
	copy(out[1:], tmp[i:])
	return out
}

func encodeBERTLV(tag byte, value []byte) []byte {
	lenBytes := encodeBERLength(len(value))
	out := make([]byte, 0, 1+len(lenBytes)+len(value))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, value...)
	return out
}

func encodeBERConcat(tag byte, parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	body := make([]byte, 0, total)
	for _, p := range parts {
		body = append(body, p...)
	}
	return encodeBERTLV(tag, body)
}

func encodeBERIntBytes(v int64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var raw [8]byte
	for i := 7; i >= 0; i-- {
		raw[i] = byte(v & 0xFF)
		v >>= 8
	}
	start := 0
	if raw[0]&0x80 == 0 {
		for start < 7 && raw[start] == 0x00 && raw[start+1]&0x80 == 0 {
			start++
		}
	} else {
		for start < 7 && raw[start] == 0xFF && raw[start+1]&0x80 != 0 {
			start++
		}
	}
	return raw[start:]
}

func encodeBERInt(v int64) []byte {
	return encodeBERTLV(berTagInteger, encodeBERIntBytes(v))
}

func encodeBEREnum(v int64) []byte {
	return encodeBERTLV(berTagEnumerated, encodeBERIntBytes(v))
}

func encodeBERBool(v bool) []byte {
	if v {
		return encodeBERTLV(berTagBoolean, []byte{0xFF})
	}
	return encodeBERTLV(berTagBoolean, []byte{0x00})
}

func encodeBEROctetString(s string) []byte {
	return encodeBERTLV(berTagOctetString, []byte(s))
}

func encodeBEROctetBytes(b []byte) []byte {
	return encodeBERTLV(berTagOctetString, b)
}

func encodeBERGeneralString(s string) []byte {
	return encodeBERTLV(berTagGeneralString, []byte(s))
}

func encodeBERGeneralizedTime(s string) []byte {
	return encodeBERTLV(berTagGeneralizedTime, []byte(s))
}

func encodeBERSequence(parts ...[]byte) []byte {
	return encodeBERConcat(berTagSequence, parts...)
}

func encodeBERSet(parts ...[]byte) []byte {
	return encodeBERConcat(berTagSet, parts...)
}

func encodeBERContextConstructed(tagNum int, parts ...[]byte) []byte {
	return encodeBERConcat(berClassContext|berFlagConstructed|byte(tagNum&0x1F), parts...)
}

func encodeBERContextPrimitive(tagNum int, val []byte) []byte {
	return encodeBERTLV(berClassContext|byte(tagNum&0x1F), val)
}

func encodeBERAppConstructed(tagNum int, parts ...[]byte) []byte {
	return encodeBERConcat(berClassApplication|berFlagConstructed|byte(tagNum&0x1F), parts...)
}

func encodeBERAppPrimitive(tagNum int, val []byte) []byte {
	return encodeBERTLV(berClassApplication|byte(tagNum&0x1F), val)
}

// parentDN returns the immediate parent DN of dn (everything after the first unescaped comma).
func parentDN(dn string) string {
	idx := strings.IndexByte(dn, ',')
	if idx < 0 || idx+1 >= len(dn) {
		return ""
	}
	return strings.TrimSpace(dn[idx+1:])
}

// rdnValue extracts the value of the first RDN component (e.g., "CN=Jane Doe,OU=..." -> "Jane Doe").
func rdnValue(dn string) string {
	first := dn
	if idx := strings.IndexByte(dn, ','); idx >= 0 {
		first = dn[:idx]
	}
	if eq := strings.IndexByte(first, '='); eq >= 0 {
		return strings.TrimSpace(first[eq+1:])
	}
	return strings.TrimSpace(first)
}
