package sshserver

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const defaultPipeBufferSize = 256 * 1024

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

// memHalf is one unidirectional buffered byte stream between two memConn endpoints.
type memHalf struct {
	mu       sync.Mutex
	buf      []byte
	maxSize  int
	closed   bool
	readCh   chan struct{} // closed and replaced whenever data becomes readable, stream closes, or read deadline triggers
	writeCh  chan struct{} // closed and replaced whenever buffer space frees, stream closes, or write deadline triggers
	rDead    time.Time
	wDead    time.Time
	rTimer   *time.Timer
	wTimer   *time.Timer
}

func newMemHalf(maxSize int) *memHalf {
	return &memHalf{
		maxSize: maxSize,
		readCh:  make(chan struct{}),
		writeCh: make(chan struct{}),
	}
}

func (h *memHalf) notifyReadLocked() {
	close(h.readCh)
	h.readCh = make(chan struct{})
}

func (h *memHalf) notifyWriteLocked() {
	close(h.writeCh)
	h.writeCh = make(chan struct{})
}

func (h *memHalf) Read(p []byte) (int, error) {
	for {
		h.mu.Lock()
		if len(h.buf) > 0 {
			n := copy(p, h.buf)
			h.buf = h.buf[n:]
			if len(h.buf) == 0 {
				h.buf = h.buf[:0]
			}
			h.notifyWriteLocked()
			h.mu.Unlock()
			return n, nil
		}
		if h.closed {
			h.mu.Unlock()
			return 0, io.EOF
		}
		if !h.rDead.IsZero() && !time.Now().Before(h.rDead) {
			h.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		ch := h.readCh
		h.mu.Unlock()
		<-ch
	}
}

func (h *memHalf) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		if !h.wDead.IsZero() && !time.Now().Before(h.wDead) {
			h.mu.Unlock()
			return written, os.ErrDeadlineExceeded
		}
		avail := h.maxSize - len(h.buf)
		if avail > 0 {
			take := len(p)
			if take > avail {
				take = avail
			}
			h.buf = append(h.buf, p[:take]...)
			p = p[take:]
			written += take
			h.notifyReadLocked()
			h.mu.Unlock()
			continue
		}
		ch := h.writeCh
		h.mu.Unlock()
		<-ch
	}
	return written, nil
}

func (h *memHalf) Close() {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		if h.rTimer != nil {
			h.rTimer.Stop()
		}
		if h.wTimer != nil {
			h.wTimer.Stop()
		}
		h.notifyReadLocked()
		h.notifyWriteLocked()
	}
	h.mu.Unlock()
}

func (h *memHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rTimer != nil {
		h.rTimer.Stop()
		h.rTimer = nil
	}
	h.rDead = t
	if t.IsZero() {
		return
	}
	d := time.Until(t)
	if d <= 0 {
		h.notifyReadLocked()
		return
	}
	h.rTimer = time.AfterFunc(d, func() {
		h.mu.Lock()
		h.notifyReadLocked()
		h.mu.Unlock()
	})
}

func (h *memHalf) setWriteDeadline(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.wTimer != nil {
		h.wTimer.Stop()
		h.wTimer = nil
	}
	h.wDead = t
	if t.IsZero() {
		return
	}
	d := time.Until(t)
	if d <= 0 {
		h.notifyWriteLocked()
		return
	}
	h.wTimer = time.AfterFunc(d, func() {
		h.mu.Lock()
		h.notifyWriteLocked()
		h.mu.Unlock()
	})
}

type memConn struct {
	r      *memHalf
	w      *memHalf
	local  net.Addr
	remote net.Addr
}

func newBufferedPipe() (net.Conn, net.Conn) {
	aToB := newMemHalf(defaultPipeBufferSize)
	bToA := newMemHalf(defaultPipeBufferSize)
	c1 := &memConn{r: bToA, w: aToB, local: memAddr("in-memory-client"), remote: memAddr("in-memory-server")}
	c2 := &memConn{r: aToB, w: bToA, local: memAddr("in-memory-server"), remote: memAddr("in-memory-client")}
	return c1, c2
}

func (c *memConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *memConn) Close() error {
	c.w.Close()
	c.r.Close()
	return nil
}
func (c *memConn) LocalAddr() net.Addr  { return c.local }
func (c *memConn) RemoteAddr() net.Addr { return c.remote }
func (c *memConn) SetDeadline(t time.Time) error {
	c.r.setReadDeadline(t)
	c.w.setWriteDeadline(t)
	return nil
}
func (c *memConn) SetReadDeadline(t time.Time) error {
	c.r.setReadDeadline(t)
	return nil
}
func (c *memConn) SetWriteDeadline(t time.Time) error {
	c.w.setWriteDeadline(t)
	return nil
}

// DialPipe establishes an SSH client connection directly over an in-memory buffered pipe
// without opening any OS network sockets or listening ports.
func DialPipe(ctx context.Context, serve func(context.Context, net.Conn) error, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	clientConn, serverConn := newBufferedPipe()
	go func() {
		defer serverConn.Close()
		_ = serve(ctx, serverConn)
	}()
	cc, chans, reqs, err := ssh.NewClientConn(clientConn, "in-memory", cfg)
	if err != nil {
		_ = clientConn.Close()
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}
