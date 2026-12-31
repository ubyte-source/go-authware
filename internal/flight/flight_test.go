package flight

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/retry"
)

var (
	// errCall is the failure of a shared call, which wraps those of a context.
	errCall = fmt.Errorf("test: call failed: %w, %w", context.Canceled, context.DeadlineExceeded)
	errIdle = errors.New("test: no call in flight")
)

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

// goroutine returns the name that a stack trace gives the goroutine of its caller.
func goroutine() string {
	trace := make([]byte, 64)
	name, _, _ := strings.Cut(string(trace[:runtime.Stack(trace, false)]), " [")
	return name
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

// shareJoined is share for a Join or a Wait: errIdle stands for no call in flight.
func shareJoined(callers int, results chan<- result, join func() (int, bool, error)) {
	share(callers, results, func() (int, error) {
		v, ok, err := join()
		if !ok {
			return v, errIdle
		}
		return v, err
	})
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
func joinUnderPause(t *testing.T, g *Group[int], fn Func[int]) (v int, ok bool, err error) {
	t.Helper()
	var held retry.Backoff
	now := time.Now()
	held.Hold(now.Add(time.Nanosecond))
	return g.Join(t.Context(), time.Minute, fn, now, &held)
}

// TestGroupJoinShares runs one call for callers that all find none in flight, and gives
// its value and its error to each and to those that Do, Wait or Join meanwhile: many
// pauses, unset or over, keep the first one busy under the lock as the others arrive.
func TestGroupJoinShares(t *testing.T) {
	t.Parallel()
	var ended retry.Backoff
	ended.Hold(time.Time{})
	pauses := slices.Repeat([]*retry.Backoff{new(retry.Backoff), &ended}, 1<<16)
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
			shareJoined(8, results, func() (int, bool, error) {
				return g.Join(t.Context(), time.Minute, fn, time.Time{}, pauses...)
			})
			synctest.Wait()
			share(1, results, func() (int, error) { return g.Do(t.Context(), time.Minute, fn) })
			shareJoined(1, results, func() (int, bool, error) { return joinUnderPause(t, &g, fn) })
			shareJoined(2, results, func() (int, bool, error) { return g.Wait(t.Context()) })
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

// TestCall gives the caller of a call that fails its error while failed, which gets it
// too on the goroutine of the call, waits for that caller; one that succeeds never
// reaches failed.
func TestCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		returned, reported, ran := make(chan struct{}), []error(nil), []string{goroutine()}
		failed := func(err error) {
			<-returned
			reported, ran = append(reported, err), append(ran, goroutine())
		}
		v, err := Call(func() (int, error) {
			ran = append(ran, goroutine())
			return failedValue, errCall
		}, failed)
		shared, none := Call(func() (int, error) { return sharedValue, nil }, failed)
		close(returned)
		synctest.Wait()
		if v != failedValue || !errors.Is(err, errCall) || shared != sharedValue || none != nil ||
			!slices.Equal(reported, []error{errCall}) {
			t.Fatalf("Call = %d, %v, then %d, %v, with %v reported; want 5 and errCall, 7 and nil, errCall once",
				v, err, shared, none, reported)
		}
		if ran[1] == ran[0] || ran[2] != ran[1] {
			t.Fatalf("caller, call and failed ran on %q, want the last two on one goroutine of their own", ran)
		}
	})
}

// TestCallFailsWithItsGoroutine ends the goroutine of a call that never returns: its
// caller and failed get the same failure.
func TestCallFailsWithItsGoroutine(t *testing.T) {
	t.Parallel()
	reported := make(chan error, 1)
	v, err := Call(func() (int, error) {
		runtime.Goexit()
		return sharedValue, nil
	}, func(err error) { reported <- err })
	if got := <-reported; v != 0 || !errors.Is(err, errEnded) || !errors.Is(got, errEnded) ||
		err.Error() != "shared call ended without a result" {
		t.Fatalf("Call = %d, %v with %v reported, want errEnded twice, saying so", v, err, got)
	}
}

// TestGroupDoFailsWithItsGoroutine ends the goroutine of a call that never returns: all
// its callers get the failure, and the next call runs.
func TestGroupDoFailsWithItsGoroutine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[int]
		release, results := make(chan struct{}), make(chan result, 3)
		share(cap(results), results, func() (int, error) {
			return g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				runtime.Goexit()
				return sharedValue, nil
			})
		})
		synctest.Wait()
		close(release)
		got, want := gathered(results), slices.Repeat([]result{{err: errEnded}}, cap(results))
		v, err := g.Do(t.Context(), time.Minute, func(context.Context) (int, error) { return sharedValue, nil })
		if !slices.Equal(got, want) || v != sharedValue || err != nil {
			t.Fatalf("Do = %+v, then %d, %v; want errEnded for each caller, then 7", got, v, err)
		}
	})
}

// TestGroupDoLeaderCancel cancels the only caller of a call, which gives up at once:
// the call runs on with the values of its context, past its deadline, and serves the
// next caller; the context of the call ends with it.
func TestGroupDoLeaderCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g Group[any]
		var calls atomic.Int32
		release, given := make(chan struct{}), make(chan context.Context, 1)
		fn := func(ctx context.Context) (any, error) {
			calls.Add(1)
			<-release
			given <- ctx
			return ctx.Value(ctxKey{}), ctx.Err()
		}
		leaderCtx, cancelLeader := context.WithTimeout(context.WithValue(t.Context(), ctxKey{}, "token"), time.Second)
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
		next := make(chan any, 1)
		go func() {
			v, err := g.Do(t.Context(), time.Minute, fn)
			if err != nil {
				v = err
			}
			next <- v
		}()
		time.Sleep(time.Minute / 2)
		close(release)
		if v := <-next; v != "token" || calls.Load() != 1 {
			t.Fatalf("next caller got %v after %d calls, want token from the call the leader left running", v,
				calls.Load())
		}
		ended := <-given
		<-ended.Done()
		if err := ended.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("context of an ended call = %v, want it canceled with the call", err)
		}
	})
}

// TestGroupDoTimeout ends the context of fn after the timeout, zero included, and waits
// on for what fn returns: the timeout is not one of the caller.
func TestGroupDoTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, timeout := range []time.Duration{0, time.Second / 2} {
			var g Group[time.Duration]
			start := time.Now()
			ran, err := g.Do(t.Context(), timeout, func(ctx context.Context) (time.Duration, error) {
				<-ctx.Done()
				elapsed := time.Since(start)
				time.Sleep(time.Second)
				return elapsed, ctx.Err()
			})
			if ran != timeout || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrAbandoned) {
				t.Fatalf("context of fn ended after %v, Do = %v; want DeadlineExceeded alone after %v", ran, err,
					timeout)
			}
		}
	})
}

// TestGroupJoinRefused refuses fn while the second of two pauses waits; Wait finds no
// call then, nor after one that failed, and Do starts another.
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
	for _, want := range []error{errCall, nil} {
		if v, ok, err = g.Wait(t.Context()); v != 0 || ok || err != nil {
			t.Fatalf("Wait with no call = %d, %t, %v, want 0, false, nil", v, ok, err)
		}
		v, err = g.Do(t.Context(), time.Minute, func(context.Context) (int, error) { return sharedValue, want })
		if v != sharedValue || !errors.Is(err, want) {
			t.Fatalf("Do with no call in flight = %d, %v, want 7, %v", v, err, want)
		}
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

// TestGroupDoQueued queues two callers for the lock until it goes from hand to hand:
// the one that starts a call runs on after the end of that call and has its result.
func TestGroupDoQueued(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	var g Group[int]
	results := make(chan result, 2)
	g.mu.Lock()
	share(2, results, func() (int, error) {
		return g.Do(t.Context(), time.Minute, func(context.Context) (int, error) { return sharedValue, errCall })
	})
	// A caller that waited over a millisecond and finds the lock taken again is given it.
	for start := time.Now(); time.Since(start) < 2*time.Millisecond; {
		runtime.Gosched()
	}
	g.mu.Unlock()
	g.mu.Lock()
	runtime.Gosched()
	g.mu.Unlock()
	if got, want := gathered(results), (result{value: sharedValue, err: errCall}); got[0] != want || got[1] != want {
		t.Fatalf("callers that queued got %+v, want %+v each", got, want)
	}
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
		release, results := make(chan struct{}), make(chan result, 3)
		share(1, results, func() (int, error) {
			return g.Do(t.Context(), time.Minute, func(context.Context) (int, error) {
				<-release
				return sharedValue, nil
			})
		})
		synctest.Wait()
		if g.current.Load() == nil {
			t.Fatal("Do left no call in flight, want the blocked one")
		}
		var failed retry.Backoff
		now := time.Now()
		failed.Hold(now.Add(time.Nanosecond))
		g.mu.Lock()
		shareJoined(1, results, func() (int, bool, error) {
			return g.Join(t.Context(), time.Minute, unstarted(t), now, &failed)
		})
		shareJoined(1, results, func() (int, bool, error) { return g.Wait(t.Context()) })
		synctest.Wait()
		close(release)
		for _, r := range gathered(results) {
			if r.value != sharedValue || r.err != nil {
				t.Errorf("shared call = %d, %v, want %d, nil with the lock held", r.value, r.err, sharedValue)
			}
		}
		g.mu.Unlock()
	})
}

// TestGroupWaitCanceledCaller gives up while waiting for a call in flight: Wait and
// Join report the abandonment and the call completes for its own caller.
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
		g.current.Load().val = failedValue // as of a call that has yet to wake its callers
		for name, wait := range map[string]func(ctx context.Context) (int, bool, error){
			"Wait": g.Wait,
			"Join": func(ctx context.Context) (int, bool, error) {
				return g.Join(ctx, time.Minute, unstarted(t), time.Time{})
			},
		} {
			waiting, stop := context.WithTimeout(t.Context(), time.Second)
			v, ok, err := wait(waiting)
			stop()
			if v != 0 || !ok || !errors.Is(err, ErrAbandoned) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s given up = %d, %t, %v; want 0, true and ErrAbandoned wrapping DeadlineExceeded", name, v,
					ok, err)
			}
			if g.current.Load() == nil {
				t.Errorf("%s given up left no call in flight, want the one it waited for", name)
			}
		}
		close(release)
		if err := <-leader; err != nil {
			t.Fatalf("Do = %v, want nil: the callers that gave up leave the call running", err)
		}
	})
}

// TestGroupJoinCanceledCaller gives up before any call, as Do does: Join reports the
// abandonment without starting fn.
func TestGroupJoinCanceledCaller(t *testing.T) {
	t.Parallel()
	var g Group[int]
	canceled, cancel := context.WithCancelCause(t.Context())
	cancel(errCall)
	_, err := g.Do(canceled, time.Minute, unstarted(t))
	if !errors.Is(err, ErrAbandoned) || !errors.Is(err, context.Canceled) ||
		err.Error() != "shared call abandoned: context canceled" {
		t.Fatalf("Do before the call = %v, want ErrAbandoned wrapping context.Canceled", err)
	}
	if _, ok, err := g.Join(canceled, time.Minute, unstarted(t), time.Time{}); !ok || !errors.Is(err, ErrAbandoned) {
		t.Fatalf("Join before the call = %t, %v; want true and ErrAbandoned", ok, err)
	}
}
