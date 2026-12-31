package replay

import (
	"container/heap"
	"errors"
	"maps"
	"math"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestNewMemoryStore refuses a capacity below 1, and makes no room for one before
// nonces come.
func TestNewMemoryStore(t *testing.T) {
	t.Parallel()
	for capacity, want := range map[int]error{0: ErrInvalidCapacity, -1: ErrInvalidCapacity, 1: nil, math.MaxInt: nil} {
		if store, err := NewMemoryStore(capacity); !errors.Is(err, want) || (store == nil) != (want != nil) {
			t.Errorf("NewMemoryStore(%d) = %v, %v, want %v", capacity, store, err, want)
		}
	}
}

// TestMemoryStoreAddKeepsLaterExpiry adds a nonce that another caller recorded,
// expiring later, after this one looked for it: the later expiry stays.
func TestMemoryStoreAddKeepsLaterExpiry(t *testing.T) {
	t.Parallel()
	m := newTestStore(t, smallCapacity)
	now := time.Unix(testUnix, 0)
	later := now.Add(time.Minute)
	for _, tc := range []struct {
		expires time.Time
		fresh   bool
	}{{later, true}, {later.Add(-time.Nanosecond), false}} {
		if fresh, err := m.add(testNonce, tc.expires, now); err != nil || fresh != tc.fresh {
			t.Fatalf("add(expiring %v) = %t, %v, want %t, nil", tc.expires, fresh, err, tc.fresh)
		}
	}
	if e := m.byNonce[testNonce]; e == nil || !e.expires.Equal(later) {
		t.Fatalf("the nonce is recorded as %v, want it to expire %v", e, later)
	}
}

// TestMemoryStoreAddDropsTwo drops two expired nonces in each call, so that a store
// full of them serves the first call after a silence as fast as any other, and drains.
func TestMemoryStoreAddDropsTwo(t *testing.T) {
	t.Parallel()
	m, now := newTestStore(t, churnCapacity), time.Unix(testUnix, 0)
	for i := range churnCapacity {
		if fresh, err := m.add("before "+strconv.Itoa(i), now, now.Add(-time.Second)); !fresh || err != nil {
			t.Fatalf("add %d before the silence = %t, %v, want true, nil", i, fresh, err)
		}
	}
	for live := 1; live <= churnCapacity; live++ {
		fresh, err := m.add("after "+strconv.Itoa(live), now.Add(time.Minute), now)
		if want := max(churnCapacity-2*live, 0) + live; !fresh || err != nil || len(m.byNonce) != want {
			t.Fatalf("add %d after the silence = %t, %v leaving %d nonces, want true, nil leaving %d", live, fresh, err,
				len(m.byNonce), want)
		}
	}
}

// TestMemoryStoreSeenModel compares a store that nonces fill, and then reach ever
// slower, with a map of their expiries, some of them past, and checks its heap after
// each. One nonce is empty, half are single bytes, and half differ past 64 bytes only.
func TestMemoryStoreSeenModel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m, model := newTestStore(t, churnCapacity), make(map[string]time.Time)
		src := rand.NewChaCha8([32]byte{1})
		var op [3]byte
		for i := range stressEntries {
			if _, err := src.Read(op[:]); err != nil {
				t.Fatalf("Read = %v, want random bytes", err)
			}
			time.Sleep(time.Duration(int(op[0]) * i / (32 * stressEntries)))
			now := time.Now()
			maps.DeleteFunc(model, func(_ string, expires time.Time) bool { return !expires.After(now) })
			nonce := (testKeyRaw + testKeyRaw)[:op[1]>>7*64] + string(op[1:1+min(op[1], 1)])
			expires := now.Add(time.Duration(op[2]%128) - 32)
			last, known := model[nonce]
			var want error
			if !known && len(model) == churnCapacity {
				want = ErrStoreFull
			} else if expires.After(last) {
				model[nonce] = expires
			}
			fresh, err := m.Seen(t.Context(), nonce, expires)
			if !errors.Is(err, want) || fresh != (!known && want == nil) {
				t.Fatalf("op %d nonce %q: Seen = %t, %v; want fresh %t, %v", i, nonce, fresh, err, !known, want)
			}
			checkHeap(t, &m.heap)
		}
	})
}

// checkHeap fails unless every entry knows its index and expires no earlier
// than its parent, and no slot past the last entry holds one.
func checkHeap(t *testing.T, h *expiryHeap) {
	t.Helper()
	for i, e := range h.entries {
		if e.index != i || (i > 0 && e.expires.Before(h.entries[(i-1)/2].expires)) {
			t.Fatalf("heap entry %d = index %d expiring %v, want index %d after its parent", i, e.index, e.expires, i)
		}
	}
	for _, e := range h.entries[len(h.entries):cap(h.entries)] {
		if e != nil {
			t.Fatalf("slot past the end of the heap = %v, want nil", e)
		}
	}
}

// readLockWait bounds the wait for a replay that a reader of the store must
// not hold up.
const readLockWait = 10 * time.Second

// TestMemoryStoreSeenReplayReadLock answers the replay of a live nonce while a
// reader holds the store: a replay flood takes no exclusive lock.
func TestMemoryStoreSeenReplayReadLock(t *testing.T) {
	t.Parallel()
	m := newTestStore(t, smallCapacity)
	expires := time.Now().Add(time.Hour)
	if fresh, err := m.Seen(t.Context(), testNonce, expires); !fresh || err != nil {
		t.Fatalf("first Seen = %t, %v, want true, nil", fresh, err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	type answer struct {
		err   error
		fresh bool
	}
	replayed := make(chan answer, 1)
	go func() {
		fresh, err := m.Seen(t.Context(), testNonce, expires)
		replayed <- answer{err: err, fresh: fresh}
	}()
	select {
	case got := <-replayed:
		if got.fresh || got.err != nil {
			t.Fatalf("Seen(replay) under a reader = %t, %v, want false, nil", got.fresh, got.err)
		}
	case <-time.After(readLockWait):
		t.Fatalf("Seen(replay) waited %v behind a reader, want it answered under the read lock", readLockWait)
	}
}

// TestMemoryStoreSeenConcurrent hands the same nonces to 8 goroutines at once, each
// call with a later expiry than the calls before it: every nonce is fresh once.
func TestMemoryStoreSeenConcurrent(t *testing.T) {
	t.Parallel()
	const nonces = 4096
	m, expires := newTestStore(t, nonces), time.Now().Add(time.Hour)
	var calls, fresh atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range nonces {
				ok, err := m.Seen(t.Context(), strconv.Itoa(i), expires.Add(time.Duration(calls.Add(1))))
				if err != nil {
					t.Errorf("Seen(%d) = %v, want nil", i, err)
				}
				if ok {
					fresh.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if fresh.Load() != nonces {
		t.Fatalf("%d of the answers for %d nonces = fresh, want one for each", fresh.Load(), nonces)
	}
}

// The capacities and sizes of the store tests, and the nonce they reuse.
const (
	smallCapacity = 4
	churnCapacity = 64
	stressEntries = 20000
	testNonce     = "n"
	// benchHeapEntries enter the heap in the order of a stride coprime with their
	// count, so the pushes are out of order.
	benchHeapEntries = 1 << 10
	heapStride       = 3
)

// stdHeap orders entries through container/heap, the reference of
// BenchmarkExpiryHeap; popped is the entry Pop removed last.
type stdHeap struct {
	expiryHeap

	popped *memoryEntry
}

func (h *stdHeap) Len() int { return len(h.entries) }

func (h *stdHeap) Less(i, j int) bool { return h.entries[i].expires.Before(h.entries[j].expires) }

func (h *stdHeap) Swap(i, j int) { h.swap(i, j) }

// Push appends x, an entry.
func (h *stdHeap) Push(x any) {
	if e, ok := x.(*memoryEntry); ok {
		e.index = len(h.entries)
		h.entries = append(h.entries, e)
	}
}

// Pop removes the last entry and keeps it in popped.
func (h *stdHeap) Pop() any {
	last := len(h.entries) - 1
	h.popped = h.entries[last]
	clear(h.entries[last:])
	h.entries = h.entries[:last]
	return h.popped
}

// BenchmarkExpiryHeap pushes entries out of expiry order and pops them all,
// through expiryHeap and through container/heap.
func BenchmarkExpiryHeap(b *testing.B) {
	base := time.Unix(testUnix, 0)
	entries := make([]*memoryEntry, benchHeapEntries)
	for i := range entries {
		entries[i] = &memoryEntry{expires: base.Add(time.Duration(i*heapStride%benchHeapEntries) * time.Second)}
	}
	var own expiryHeap
	var std stdHeap
	for _, bc := range []struct {
		name string
		push func(e *memoryEntry)
		pop  func() *memoryEntry
	}{
		{"expiryHeap", own.push, own.popMin},
		{"container/heap", func(e *memoryEntry) { heap.Push(&std, e) }, func() *memoryEntry {
			heap.Pop(&std)
			return std.popped
		}},
	} {
		// cycle reports whether the entries leave the heap in expiry order.
		cycle := func() bool {
			for _, e := range entries {
				bc.push(e)
			}
			var last time.Time
			sorted := true
			for range entries {
				e := bc.pop()
				sorted = sorted && !e.expires.Before(last)
				last = e.expires
			}
			return sorted
		}
		b.Run(bc.name, func(b *testing.B) {
			if !cycle() {
				b.Fatalf("%s pops out of expiry order, want the earliest entry first", bc.name)
			}
			b.ReportAllocs()
			for b.Loop() {
				cycle()
			}
		})
	}
}

func BenchmarkMemoryStoreSeen(b *testing.B) {
	m := newTestStore(b, 1<<16)
	nonces := make([]string, 1<<12)
	for i := range nonces {
		nonces[i] = strconv.Itoa(i)
	}
	i := 0
	seen := func() (bool, error) {
		i++
		return m.Seen(b.Context(), nonces[i%len(nonces)], time.Now())
	}
	if fresh, err := seen(); !fresh || err != nil {
		b.Fatalf("Seen = %v, %v, want a fresh nonce: each expires as it is recorded", fresh, err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := seen(); err != nil {
			b.Fatalf("Seen = %v, want nil", err)
		}
	}
}

// BenchmarkMemoryStoreSeenFreshParallel records, on every goroutine, nonces
// that expire as they are recorded.
func BenchmarkMemoryStoreSeenFreshParallel(b *testing.B) {
	m := newTestStore(b, 1<<16)
	nonces := make([]string, 1<<12)
	for i := range nonces {
		nonces[i] = strconv.Itoa(i)
	}
	if fresh, err := m.Seen(b.Context(), nonces[0], time.Now()); !fresh || err != nil {
		b.Fatalf("Seen = %v, %v, want a fresh nonce", fresh, err)
	}
	var next atomic.Int64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := m.Seen(b.Context(), nonces[next.Add(1)%int64(len(nonces))], time.Now()); err != nil {
				b.Errorf("Seen = %v, want nil", err)
				return
			}
		}
	})
}

// BenchmarkMemoryStoreSeenReplayedParallel replays one live nonce on every
// goroutine, each answered under the read lock.
func BenchmarkMemoryStoreSeenReplayedParallel(b *testing.B) {
	m := newTestStore(b, smallCapacity)
	live := time.Now().Add(time.Hour)
	if fresh, err := m.Seen(b.Context(), testNonce, live); !fresh || err != nil {
		b.Fatalf("Seen = %v, %v, want a fresh nonce", fresh, err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if fresh, err := m.Seen(b.Context(), testNonce, live); fresh || err != nil {
				b.Errorf("Seen(replay) = %v, %v, want false, nil", fresh, err)
				return
			}
		}
	})
}
