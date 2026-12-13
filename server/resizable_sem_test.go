package server

import (
	"context"
	"testing"
	"time"
)

// blocksBriefly reports whether acquire stays blocked for a short window (i.e. no
// slot is free). It cancels its own context so the probe goroutine never leaks.
func blocksBriefly(t *testing.T, s *resizableSem) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	return !s.acquire(ctx) // false acquire == blocked until the timeout cancelled it
}

func TestResizableSemAcquireRelease(t *testing.T) {
	s := newResizableSem(2)
	ctx := context.Background()
	if !s.acquire(ctx) || !s.acquire(ctx) {
		t.Fatal("first two acquires should succeed immediately at limit 2")
	}
	// A third acquire must block until a slot frees.
	done := make(chan bool, 1)
	go func() { done <- s.acquire(context.Background()) }()
	select {
	case <-done:
		t.Fatal("third acquire returned before a slot freed")
	case <-time.After(50 * time.Millisecond):
	}
	s.release()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("acquire after release reported no slot")
		}
	case <-time.After(time.Second):
		t.Fatal("acquire did not unblock after release")
	}
}

func TestResizableSemAcquireCancelled(t *testing.T) {
	s := newResizableSem(1)
	if !s.acquire(context.Background()) {
		t.Fatal("first acquire should succeed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.acquire(ctx) {
		t.Fatal("acquire on a cancelled ctx must report no slot (so the caller releases nothing)")
	}
}

func TestResizableSemGrowAdmitsWaiter(t *testing.T) {
	s := newResizableSem(1)
	if !s.acquire(context.Background()) {
		t.Fatal("first acquire should succeed")
	}
	got := make(chan bool, 1)
	go func() { got <- s.acquire(context.Background()) }()
	select {
	case <-got:
		t.Fatal("acquire returned before the limit grew")
	case <-time.After(50 * time.Millisecond):
	}
	s.setLimit(2) // frees a slot for the waiter
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("waiter not admitted after grow")
		}
	case <-time.After(time.Second):
		t.Fatal("grow did not admit the waiter")
	}
	if got := s.currentLimit(); got != 2 {
		t.Fatalf("currentLimit = %d, want 2", got)
	}
}

func TestResizableSemShrinkDrainsFreeTokens(t *testing.T) {
	s := newResizableSem(4) // 4 free, none held
	s.setLimit(2)
	ctx := context.Background()
	if !s.acquire(ctx) || !s.acquire(ctx) {
		t.Fatal("two acquires should succeed at the lowered limit 2")
	}
	if !blocksBriefly(t, s) {
		t.Fatal("a third acquire should block at limit 2")
	}
}

func TestResizableSemShrinkHeldSlotsBecomeDebt(t *testing.T) {
	s := newResizableSem(3)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if !s.acquire(ctx) {
			t.Fatalf("acquire %d should succeed", i)
		}
	}
	s.setLimit(1) // all three held → debt 2
	// The first two releases are swallowed to shrink the pool; the third returns a token.
	s.release()
	s.release()
	s.release()
	if !s.acquire(ctx) {
		t.Fatal("exactly one slot should be free after draining to limit 1")
	}
	if !blocksBriefly(t, s) {
		t.Fatal("no second slot should be free at limit 1")
	}
}

func TestResizableSemGrowCancelsPendingDebt(t *testing.T) {
	s := newResizableSem(6)
	ctx := context.Background()
	for i := 0; i < 6; i++ {
		if !s.acquire(ctx) {
			t.Fatalf("acquire %d should succeed", i)
		}
	}
	s.setLimit(3) // all held → debt 3
	s.setLimit(6) // cancels the debt before pushing tokens
	for i := 0; i < 6; i++ {
		s.release()
	}
	// With the debt cancelled, every release returned a token: all 6 slots are free.
	for i := 0; i < 6; i++ {
		if !s.acquire(ctx) {
			t.Fatalf("slot %d should be free after grow cancelled the debt", i)
		}
	}
	if !blocksBriefly(t, s) {
		t.Fatal("no seventh slot should exist at limit 6")
	}
}

func TestResizableSemPauseBlocksNewAcquire(t *testing.T) {
	s := newResizableSem(4) // 4 free slots
	s.pause()
	if !s.isPaused() {
		t.Fatal("isPaused should report true after pause")
	}
	if !blocksBriefly(t, s) {
		t.Fatal("acquire must block while paused even with free slots")
	}
	s.resume()
	if s.isPaused() {
		t.Fatal("isPaused should report false after resume")
	}
	if !s.acquire(context.Background()) {
		t.Fatal("acquire should succeed once resumed")
	}
}

func TestResizableSemResumeReleasesWaiter(t *testing.T) {
	s := newResizableSem(2)
	s.pause()
	got := make(chan bool, 1)
	go func() { got <- s.acquire(context.Background()) }()
	select {
	case <-got:
		t.Fatal("acquire returned while paused")
	case <-time.After(50 * time.Millisecond):
	}
	s.resume()
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("waiter not admitted after resume")
		}
	case <-time.After(time.Second):
		t.Fatal("resume did not release the waiter")
	}
}

// A slot freed WHILE paused must not admit a waiter already parked on a token:
// the hard guarantee that nothing starts until resume.
func TestResizableSemPauseHoldsTokenWaiter(t *testing.T) {
	s := newResizableSem(1)
	if !s.acquire(context.Background()) {
		t.Fatal("first acquire should succeed")
	}
	got := make(chan bool, 1)
	go func() { got <- s.acquire(context.Background()) }()
	time.Sleep(20 * time.Millisecond) // let the waiter park on the (empty) token channel
	s.pause()
	s.release() // frees a token, but paused: the waiter must stay blocked
	select {
	case <-got:
		t.Fatal("waiter admitted while paused despite a freed token")
	case <-time.After(60 * time.Millisecond):
	}
	s.resume()
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("waiter not admitted after resume")
		}
	case <-time.After(time.Second):
		t.Fatal("resume did not admit the waiter")
	}
}

func TestResizableSemPauseIdempotentAndCancel(t *testing.T) {
	s := newResizableSem(2)
	s.pause()
	s.pause() // idempotent: must not double-close or deadlock
	if !s.isPaused() {
		t.Fatal("still paused after double pause")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.acquire(ctx) {
		t.Fatal("acquire on a cancelled ctx while paused must report no slot")
	}
	s.resume()
	s.resume() // idempotent
	if s.isPaused() {
		t.Fatal("not paused after resume")
	}
}

// A freed slot goes to the highest-severity waiter, even one that queued later.
func TestResizableSemPriorityAdmitsHighestFirst(t *testing.T) {
	s := newResizableSem(1)
	if !s.acquire(context.Background()) {
		t.Fatal("initial acquire should take the only slot")
	}
	order := make(chan string, 2)
	start := func(label string, sev int) {
		go func() {
			if s.acquirePriority(context.Background(), sev) {
				order <- label
			}
		}()
	}
	start("low", severityRank("low"))
	time.Sleep(30 * time.Millisecond) // ensure the low-severity waiter enqueues first
	start("critical", severityRank("critical"))
	time.Sleep(30 * time.Millisecond) // ...then the critical one, later in arrival order

	s.release() // one slot frees: critical must jump the queue despite arriving last
	if got := <-order; got != "critical" {
		t.Fatalf("first admitted = %q, want critical (higher severity jumps the queue)", got)
	}
	s.release()
	if got := <-order; got != "low" {
		t.Fatalf("second admitted = %q, want low", got)
	}
}

// Waiters of equal severity are admitted in arrival order (FIFO tie-break).
func TestResizableSemPriorityFIFOWithinSeverity(t *testing.T) {
	s := newResizableSem(1)
	if !s.acquire(context.Background()) {
		t.Fatal("initial acquire should take the only slot")
	}
	order := make(chan string, 2)
	start := func(label string) {
		go func() {
			if s.acquirePriority(context.Background(), severityRank("high")) {
				order <- label
			}
		}()
	}
	start("first")
	time.Sleep(30 * time.Millisecond)
	start("second")
	time.Sleep(30 * time.Millisecond)

	s.release()
	if got := <-order; got != "first" {
		t.Fatalf("equal severity should admit FIFO; got %q first, want first", got)
	}
	s.release()
	if got := <-order; got != "second" {
		t.Fatalf("got %q second, want second", got)
	}
}

func TestSeverityRank(t *testing.T) {
	cases := map[string]int{
		"critical": 4, "high": 3, "medium": 2, "low": 1,
		"":  0, "info": 0, "unknown": 0,
		"CRITICAL": 4, " High ": 3, // case- and space-insensitive
	}
	for in, want := range cases {
		if got := severityRank(in); got != want {
			t.Errorf("severityRank(%q) = %d, want %d", in, got, want)
		}
	}
	if severityRank("critical") <= severityRank("high") || severityRank("low") <= severityRank("") {
		t.Fatal("severity ranks must be strictly ordered critical > high > medium > low > none")
	}
}

func TestResizableSemClampsToBounds(t *testing.T) {
	s := newResizableSem(10_000) // clamped to the ceiling at construction
	if got := s.currentLimit(); got != maxRetestConcurrency {
		t.Fatalf("construction limit = %d, want ceiling %d", got, maxRetestConcurrency)
	}
	s.setLimit(0) // floored to 1
	if got := s.currentLimit(); got != 1 {
		t.Fatalf("limit after setLimit(0) = %d, want 1", got)
	}
	s.setLimit(10_000) // clamped to the ceiling
	if got := s.currentLimit(); got != maxRetestConcurrency {
		t.Fatalf("limit after setLimit(10000) = %d, want ceiling %d", got, maxRetestConcurrency)
	}
}
