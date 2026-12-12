package store

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

var (
	uuidMu      sync.Mutex
	lastMillis  uint64
	lastCounter uint16
)

// NewUUIDv7 generates an RFC 9562 UUIDv7 string suitable for TEXT primary keys
// across both SQLite and PostgreSQL.
func NewUUIDv7() string {
	uuidMu.Lock()
	nowMs := uint64(time.Now().UTC().UnixMilli())
	if nowMs <= lastMillis {
		lastCounter++
		if lastCounter == 0 {
			lastMillis++
		}
		nowMs = lastMillis
	} else {
		lastMillis = nowMs
		lastCounter = 0
	}
	seq := lastCounter
	uuidMu.Unlock()

	var b [16]byte
	// 48-bit big-endian Unix timestamp in milliseconds
	b[0] = byte(nowMs >> 40)
	b[1] = byte(nowMs >> 32)
	b[2] = byte(nowMs >> 24)
	b[3] = byte(nowMs >> 16)
	b[4] = byte(nowMs >> 8)
	b[5] = byte(nowMs)

	// Random fill for remaining bytes
	_, _ = rand.Read(b[6:])

	// Set version 7 (0111) + monotonic 12-bit sub-millisecond counter
	b[6] = 0x70 | byte((seq>>8)&0x0f)
	b[7] = byte(seq & 0xff)

	// Set RFC 4122/9562 variant (10xx)
	b[8] = (b[8] & 0x3f) | 0x80

	_ = binary.BigEndian // keep binary import if needed later
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// NowUTC returns the current timestamp in RFC3339Nano UTC format.
func NowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}
