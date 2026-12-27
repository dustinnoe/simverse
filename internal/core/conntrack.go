package core

import (
	"context"
	"net"
	"sync"
)

// deviceConnGroup tracks the lifecycle context and active L4 connections for a single DeviceTwin
// so unloading the twin immediately cancels in-flight operations and closes established sockets.
type deviceConnGroup struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func newDeviceConnGroup(parent context.Context) *deviceConnGroup {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	return &deviceConnGroup{
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[net.Conn]struct{}),
	}
}

func (g *deviceConnGroup) Context() context.Context {
	return g.ctx
}

// Track registers conn for forced teardown on CloseAll and returns a wrapped net.Conn
// that unregisters itself when closed. Returns (nil, false) if the group is already closed.
func (g *deviceConnGroup) Track(conn net.Conn) (net.Conn, bool) {
	if conn == nil {
		return nil, false
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		_ = conn.Close()
		return nil, false
	}
	tc := &trackedConn{Conn: conn, group: g}
	g.conns[tc] = struct{}{}
	g.mu.Unlock()
	return tc, true
}

func (g *deviceConnGroup) untrack(conn net.Conn) {
	g.mu.Lock()
	delete(g.conns, conn)
	g.mu.Unlock()
}

// CloseAll cancels the device context and forcefully closes every tracked connection.
func (g *deviceConnGroup) CloseAll() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	active := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		active = append(active, c)
	}
	clear(g.conns)
	g.mu.Unlock()

	g.cancel()
	for _, c := range active {
		if tc, ok := c.(*trackedConn); ok {
			if tcpConn, ok := tc.Conn.(*net.TCPConn); ok {
				_ = tcpConn.SetLinger(0)
			}
		}
		_ = c.Close()
	}
}

type trackedConn struct {
	net.Conn
	group *deviceConnGroup
	once  sync.Once
}

func (tc *trackedConn) Close() error {
	var err error
	tc.once.Do(func() {
		tc.group.untrack(tc)
		err = tc.Conn.Close()
	})
	return err
}
