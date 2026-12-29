package core

import (
	"container/heap"
	"net/netip"
	"sync"
	"time"
)

// flowTuple identifies a unidirectional packet flow so jittered link delays preserve
// per-flow packet ordering and never cause artificial TCP out-of-order retransmits.
type flowTuple struct {
	src   netip.Addr
	dst   netip.Addr
	proto uint8
	dir   uint8 // 0 = inbound (host -> netstack), 1 = outbound/reply (netstack -> host)
}

type scheduledPacket struct {
	releaseAt time.Time
	seq       uint64
	deliver   func()
}

type packetHeap []scheduledPacket

func (h packetHeap) Len() int { return len(h) }
func (h packetHeap) Less(i, j int) bool {
	if !h[i].releaseAt.Equal(h[j].releaseAt) {
		return h[i].releaseAt.Before(h[j].releaseAt)
	}
	return h[i].seq < h[j].seq
}
func (h packetHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *packetHeap) Push(x any)   { *h = append(*h, x.(scheduledPacket)) }
func (h *packetHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// packetScheduler delays packet delivery while strictly maintaining FIFO ordering per flow.
// When delay <= 0, packets bypass the scheduler completely for zero-overhead fast execution.
type packetScheduler struct {
	mu          sync.Mutex
	queue       packetHeap
	lastRelease map[flowTuple]time.Time
	seq         uint64
	started     bool
	closed      bool
	wakeup      chan struct{}
	stopCh      chan struct{}
	doneCh      chan struct{}
}

func newPacketScheduler() *packetScheduler {
	return &packetScheduler{
		lastRelease: make(map[flowTuple]time.Time),
		wakeup:      make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
}

// Schedule runs deliver after at least delay, ensuring no packet in the same flow overtakes
// an earlier packet. If delay <= 0, deliver runs synchronously on the caller's goroutine.
func (s *packetScheduler) Schedule(flow flowTuple, delay time.Duration, deliver func()) {
	if delay <= 0 {
		deliver()
		return
	}

	now := time.Now()
	releaseAt := now.Add(delay)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if prev, ok := s.lastRelease[flow]; ok && releaseAt.Before(prev) {
		releaseAt = prev
	}
	s.lastRelease[flow] = releaseAt
	if len(s.lastRelease) > 4096 {
		for k, ts := range s.lastRelease {
			if ts.Before(now) {
				delete(s.lastRelease, k)
			}
		}
	}

	s.seq++
	heap.Push(&s.queue, scheduledPacket{
		releaseAt: releaseAt,
		seq:       s.seq,
		deliver:   deliver,
	})
	if !s.started {
		s.started = true
		go s.run()
	}
	s.mu.Unlock()

	select {
	case s.wakeup <- struct{}{}:
	default:
	}
}

func (s *packetScheduler) run() {
	defer close(s.doneCh)
	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
	defer stopTimer()

	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if len(s.queue) == 0 {
			s.mu.Unlock()
			select {
			case <-s.wakeup:
				continue
			case <-s.stopCh:
				return
			}
		}

		now := time.Now()
		var ready []func()
		for len(s.queue) > 0 && !s.queue[0].releaseAt.After(now) {
			item := heap.Pop(&s.queue).(scheduledPacket)
			ready = append(ready, item.deliver)
		}

		var waitDur time.Duration
		if len(s.queue) > 0 {
			waitDur = time.Until(s.queue[0].releaseAt)
		}
		s.mu.Unlock()

		for _, fn := range ready {
			fn()
		}

		if len(ready) > 0 {
			continue
		}
		if waitDur <= 0 {
			continue
		}
		if timer == nil {
			timer = time.NewTimer(waitDur)
		} else {
			stopTimer()
			timer.Reset(waitDur)
		}

		select {
		case <-timer.C:
		case <-s.wakeup:
		case <-s.stopCh:
			return
		}
	}
}

// Close stops the background scheduler goroutine and drops any pending delayed packets.
func (s *packetScheduler) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	started := s.started
	s.queue = nil
	clear(s.lastRelease)
	close(s.stopCh)
	s.mu.Unlock()

	if started {
		<-s.doneCh
	}
}
