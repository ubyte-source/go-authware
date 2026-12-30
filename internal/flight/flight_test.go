package flight

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/retry"
)

// errCall is the failure of a shared call.
var errCall = errors.New("test: call failed")

type ctxKey struct{}

type result struct {
	value int
	err   error
}

// The values the calls return.
const (
	sharedValue = 7
	failedValue = 5
)

// unstarted returns a Func that fails t once a Group starts it.
func unstarted(t *testing.T) Func[int] {
	t.Helper()
	return func(context.Context) (int, error) {
		t.Error("Func started, want it refused or the call in flight joined")
		return 0, nil
	}
}

// share starts callers goroutines that each send to results what join returns.
func share(callers int, results chan<- result, join func() (int, error)) {
	for range callers {
		go func() {
			v, err := join()
			results <- result{value: v, err: err}
		}()
	}
}

// gathered returns as many results as the channel can hold.
func gathered(results <-chan result) []result {
	all := make([]result, 0, cap(results))
	for range cap(results) {
		all = append(all, <-results)
	}
	return all
}

// joinUnderPause joins the call of g in flight while a pause waits.
func joinUnderPause(t *testing.T, g *Group[int], fn Func[int]) (int, error) {
	t.Helper()
	var held retry.Backoff
	now := time.Now()
	held.Hold(now.Add(time.Nanosecond))
	v, _, err := g.Join(t.Context(), time.Minute, fn, now, &held)
	return v, err
}

// TestGroupJoinShares runs one call for callers that all find none in flight, and gives
// its value and its error to each and to those that Do, Wait or Join meanwhile: many
// idle pauses keep the first one busy under the lock while the others arrive.
func TestGroupJoinShares(t *testing.T) {
	t.Parallel()
	pauses := slices.Repeat([]*retry.Backoff{new(retry.Backoff)}, 1<<17)
	synctest.Test(t, func(t *testing.T) {
		for range 8 {
			var g Group[int]
			var calls atomic.Int32
			release, results := make(chan struct{}), make(chan result, 12)
			fn := func(context.Context) (int, error) {
				calls.Add(1)
				<-release
				return sharedValue, errCall
			}
			share(8, results, func() (int, error) {
				v, _, err := g.Join(t.Context(), time.Minute, fn, time.Time{}, pauses...)
				return v, err
			})
			synctest.Wait()
			share(1, results, func() (int, error) { return g.Do(t.Context(), time.Minute, fn) })
			share(1, results, func() (int, error) { return joinUnderPause(t, &g, fn) })
			share(2, results, func() (int, error) {
				v, _, err := g.Wait(t.Context())
				return v, err
			})
			synctest.Wait()
			close(release)
			got, want := gathered(results), result{value: sharedValue, err: errCall}
			if n := calls.Load(); n != 1 || !slices.Equal(got, slices.Repeat([]result{want}, cap(results))) {
				t.Fatalf("fn ran %d times and gave %+v, want one run that gives each %+v", n, got, want)
			}
		}
	})
}

// TestGroupJoinChecksThePausesInOrder runs once a call that holds a pause and fails at
// once: the callers it does not serve meet the pause, though idle pauses keep them busy
// between the check of that one and the start of a call.
func TestGroupJoinChecksThePausesInOrder(t *testing.T) {
	t.Parallel()
	for range 8 {
		var g Group[int]
		var calls atomic.Int32
		now, pauses := time.Now(), slices.Repeat([]*retry.Backoff{new(retry.Backoff)}, 1<<17)
		pauses[0] = new(retry.Backoff)
		fn := func(context.Context) (int, error) {
			calls.Add(1)
			pauses[0].Hold(now.Add(time.Minute))
			return 0, errCall
		}
		var callers sync.WaitGroup
		for range 8 {
			callers.Go(func() {
				if _, ok, err := g.Join(t.Context(), time.Minute, fn, now, pauses...); ok != errors.Is(err, errCall) {
					t.Errorf("Join = %t, %v, want errCall of the call or false", ok, err)
				}
			})
		}
		callers.Wait()
		if n := calls.Load(); n != 1 {
			t.Fatalf("fn ran %d times, want 1", n)
		}
	}
}

// reporter is a Reporter that calls itself.
type reporter func(ctx context.Context, err error)

func (r reporter) Report(ctx context.Context, err error) { r(ctx, err) }

// TestGroupFailures reports the error of a call, under its context, to a Reporter that
// calls the Group again, which starts another call: the callers of the first have the
// error once Report returns, and no call that succeeds is reported.
func TestGroupFailures(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		reports, handled := 0, 2*time.Second
		g.Failures = reporter(func(ctx context.Context, err error) {
			reports++
			if end, ok := ctx.Deadline(); !ok || time.Until(end) != time.Minute || !errors.Is(err, errCall) {
				t.Errorf("Report(until %v, %v), want the context of the call, a minute, and errCall", end, err)
			}
			another := func(context.Context) (int, error) { return sharedValue, nil }
			if v, err := g.Do(ctx, time.Minute, another); err != nil || v != sharedValue {
				t.Errorf("Do of Report = %d, %v, want 7 of another call", v, err)
			}
			time.Sleep(handled)
		})
		start := time.Now()
		v, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) { return failedValue, errCall })
		if v != failedValue || !errors.Is(err, errCall) || time.Since(start) != handled || reports != 1 {
			t.Fatalf("Do = %d, %v after %v and %d reports, want 5, errCall after 2s and one", v, err, time.Since(start),
				reports)
		}
	})
}

// TestGroupDoLeaderCancel cancels the only caller of a call, which gives up at once:
// the call runs on, past the deadline of that caller, and serves the next one.
func TestGroupDoLeaderCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[string]
		var calls atomic.Int32
		release := make(chan struct{})
		fn := func(ctx context.Context) (string, error) {
			calls.Add(1)
			<-release
			return "token", ctx.Err()
		}
		leaderCtx, cancelLeader := context.WithTimeout(t.Context(), time.Second)
		leader := make(chan error, 1)
		go func() {
			_, err := g.Do(leaderCtx, time.Minute, fn)
			leader <- err
		}()
		synctest.Wait()
		cancelLeader()
		synctest.Wait()
		select {
		case err := <-leader:
			if !errors.Is(err, ErrAbandoned) || !errors.Is(err, context.Canceled) {
				t.Fatalf("leader err = %v, want ErrAbandoned wrapping context.Canceled", err)
			}
		default:
			t.Fatal("canceled leader = still waiting, want context.Canceled at once")
		}
		next := make(chan string, 1)
		go func() {
			v, err := g.Do(t.Context(), time.Minute, fn)
			if err != nil {
				v = err.Error()
			}
			next <- v
		}()
		time.Sleep(time.Minute / 2)
		close(release)
		if v := <-next; v != "token" || calls.Load() != 1 {
			t.Fatalf("next caller got %q after %d calls, want token from the call the leader left running", v,
				calls.Load())
		}
	})
}

func TestGroupDoKeepsValues(t *testing.T) {
	t.Parallel()
	var g Group[any]
	ctx := context.WithValue(t.Context(), ctxKey{}, "tenant")
	v, err := g.Do(ctx, time.Minute, func(ctx context.Context) (any, error) {
		return ctx.Value(ctxKey{}), nil
	})
	if err != nil || v != "tenant" {
		t.Fatalf("Do = %v, %v, want the tenant of the context", v, err)
	}
}

func TestGroupDoTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Second / 2
		var g Group[int]
		start := time.Now()
		_, err := g.Do(t.Context(), timeout, func(ctx context.Context) (int, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed != timeout {
			t.Fatalf("call ran %v, want %v", elapsed, timeout)
		}
	})
}

// TestGroupJoinRefused refuses fn while the second of two pauses waits.
func TestGroupJoinRefused(t *testing.T) {
	t.Parallel()
	var g Group[int]
	var idle, failed retry.Backoff
	now := time.Now()
	failed.Hold(now.Add(time.Nanosecond))
	v, ok, err := g.Join(t.Context(), time.Minute, unstarted(t), now, &idle, &failed)
	if v != 0 || ok || err != nil {
		t.Fatalf("Join(refused) = %d, %t, %v, want 0, false, nil", v, ok, err)
	}
	v, err = g.Do(t.Context(), time.Minute, func(context.Context) (int, error) { return sharedValue, nil })
	if v != sharedValue || err != nil {
		t.Fatalf("Do after a refused Join = %d, %v, want 7, nil", v, err)
	}
}

// TestGroupJoinStarts starts fn when no pause waits: one never began, the other ended.
func TestGroupJoinStarts(t *testing.T) {
	t.Parallel()
	var g Group[int]
	var idle, ended retry.Backoff
	now := time.Now()
	ended.Hold(now)
	v, ok, err := g.Join(t.Context(), time.Minute, func(context.Context) (int, error) { return failedValue, errCall },
		now, &idle, &ended)
	if v != failedValue || !ok || !errors.Is(err, errCall) {
		t.Fatalf("Join(started) = %d, %t, %v, want 5, true, errCall", v, ok, err)
	}
}

// TestGroupEnter gives the call in flight to a caller that found none before it took
// the lock, whether a pause waits or not, and starts no other.
func TestGroupEnter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		var claimed retry.Backoff
		now, release := time.Now(), make(chan struct{})
		claimed.Hold(now.Add(time.Nanosecond))
		first := g.enter(t.Context(), time.Minute, func(context.Context) (int, error) {
			<-release
			return sharedValue, nil
		}, time.Time{}, nil)
		for _, pauses := range [][]*retry.Backoff{nil, {&claimed}} {
			if again := g.enter(t.Context(), time.Minute, unstarted(t), now, pauses); again != first {
				t.Errorf("enter during a call, %d pauses waiting = %p, want that call, %p", len(pauses), again, first)
			}
		}
		close(release)
		<-first.done
	})
}

// TestGroupRunClearsFirst watches calls end: from then on the group has none in flight,
// so that a caller that a call wakes starts another when it asks again.
func TestGroupRunClearsFirst(t *testing.T) {
	t.Parallel()
	for range 100 {
		var g Group[int]
		c := g.enter(t.Context(), time.Minute, func(context.Context) (int, error) { return sharedValue, nil },
			time.Time{}, nil)
		var caller sync.WaitGroup
		caller.Go(func() { <-c.done })
		for ended := false; !ended; {
			select {
			case <-c.done:
				ended = true
			default:
			}
		}
		if g.current.Load() != nil {
			t.Fatal("call that ended is still in flight, want the group cleared before its callers wake")
		}
		caller.Wait()
	}
}

// TestGroupJoinLockFree joins a call in flight while the lock that starts calls is
// held and a pause waits: joining takes no lock and checks no pause.
func TestGroupJoinLockFree(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		release := make(chan struct{})
		go func() {
			_, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				return 3, nil
			})
			if err != nil {
				t.Errorf("Do = %v, want nil", err)
			}
		}()
		synctest.Wait()
		if g.current.Load() == nil {
			t.Fatal("Do left no call in flight, want the blocked one")
		}
		var failed retry.Backoff
		now := time.Now()
		failed.Hold(now.Add(time.Nanosecond))
		g.mu.Lock()
		joined := make(chan result, 2)
		go func() {
			v, ok, err := g.Join(t.Context(), time.Minute, unstarted(t), now, &failed)
			if !ok {
				t.Error("Join ok = false, want the call in flight joined")
			}
			joined <- result{value: v, err: err}
		}()
		go func() {
			v, _, err := g.Wait(t.Context())
			joined <- result{value: v, err: err}
		}()
		synctest.Wait()
		close(release)
		for range 2 {
			if r := <-joined; r.value != 3 || r.err != nil {
				t.Errorf("joined = %d, %v, want 3, nil with the lock held", r.value, r.err)
			}
		}
		g.mu.Unlock()
	})
}

func TestGroupWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		if v, ok, err := g.Wait(t.Context()); v != 0 || ok || err != nil {
			t.Fatalf("Wait with no call = %d, %t, %v, want 0, false, nil", v, ok, err)
		}
		release := make(chan struct{})
		go func() {
			_, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				return 9, errCall
			})
			if !errors.Is(err, errCall) {
				t.Errorf("Do = %v, want errCall", err)
			}
		}()
		synctest.Wait()
		go func() {
			synctest.Wait()
			close(release)
		}()
		if v, ok, err := g.Wait(t.Context()); v != 9 || !ok || !errors.Is(err, errCall) {
			t.Fatalf("Wait during a call = %d, %t, %v, want 9, true, errCall", v, ok, err)
		}
		synctest.Wait()
		if _, ok, err := g.Wait(t.Context()); ok || err != nil {
			t.Fatalf("Wait after the call = %t, %v, want no call in flight", ok, err)
		}
	})
}

// TestGroupWaitCanceledCaller gives up while waiting for a call in flight: Wait
// reports the abandonment and the call completes for its own caller.
func TestGroupWaitCanceledCaller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		release := make(chan struct{})
		leader := make(chan error, 1)
		go func() {
			_, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				return sharedValue, nil
			})
			leader <- err
		}()
		synctest.Wait()
		waiting, stop := context.WithCancel(t.Context())
		go func() {
			synctest.Wait()
			stop()
		}()
		v, ok, err := g.Wait(waiting)
		if v != 0 || !ok || !errors.Is(err, ErrAbandoned) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Wait given up = %d, %t, %v; want 0, true and ErrAbandoned wrapping context.Canceled", v, ok, err)
		}
		if g.current.Load() == nil {
			t.Error("Wait given up left no call in flight, want the one it waited for")
		}
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("Do = %v, want nil: the waiter that gave up leaves the call running", err)
		}
	})
}

// TestGroupJoinCanceledCaller gives up before any call, as Do does, and while
// waiting for one: each time Join reports the abandonment without starting fn.
func TestGroupJoinCanceledCaller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		canceled, cancel := context.WithCancelCause(t.Context())
		cancel(errCall)
		_, err := g.Do(canceled, time.Minute, unstarted(t))
		if !errors.Is(err, ErrAbandoned) || !errors.Is(err, context.Canceled) ||
			err.Error() != "shared call abandoned: context canceled" {
			t.Fatalf("Do before the call = %v, want ErrAbandoned wrapping context.Canceled", err)
		}
		if _, ok, err := g.Join(canceled, time.Minute, unstarted(t), time.Time{}); !ok ||
			!errors.Is(err, ErrAbandoned) {
			t.Fatalf("Join before the call = %t, %v; want true and ErrAbandoned", ok, err)
		}
		release := make(chan struct{})
		leader := make(chan error, 1)
		go func() {
			_, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				return 1, nil
			})
			leader <- err
		}()
		synctest.Wait()
		waiting, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if _, ok, err := g.Join(waiting, time.Minute, unstarted(t), time.Time{}); !ok ||
			!errors.Is(err, ErrAbandoned) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Join during the call = %t, %v; want true and ErrAbandoned wrapping DeadlineExceeded", ok, err)
		}
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("Do = %v, want nil: the joiner that gave up leaves the call running", err)
		}
	})
}
