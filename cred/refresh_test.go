package cred

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// The calls that share an exchange, a refresh token and the one its rotation yields.
const (
	concurrentCalls = 8
	firstRT         = "rt-0"
	rotatedRT       = " Rt-1, of another length and longer than the 64 bytes that a cut might keep="
)

// rotatingServer issues rt-(n+1) for rt-n and fails on any reuse.
func rotatingServer(t *testing.T) *recording {
	t.Helper()
	var mu sync.Mutex
	used := map[string]bool{}
	next := 1
	return newRecording(t, func(c captured) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		rt := c.form.Get("refresh_token")
		if used[rt] || rt != "rt-"+strconv.Itoa(next-1) {
			t.Errorf("refresh token = %q, want rt-%d, each presented once", rt, next-1)
			return http.StatusBadRequest, `{"error":"invalid_grant"}`
		}
		used[rt] = true
		n := strconv.Itoa(next)
		next++
		return http.StatusOK, `{"access_token":"at-` + n + `","refresh_token":"rt-` + n + `","expires_in":60}`
	})
}

// fakeStore counts the loads of initial, records saved tokens and can fail Save.
type fakeStore struct {
	initial string
	saveErr error
	saved   chan string
	loads   atomic.Int32
}

func (s *fakeStore) Load(context.Context) (secret.Value, error) {
	s.loads.Add(1)
	return secret.New(s.initial), nil
}

func (s *fakeStore) Save(_ context.Context, v secret.Value) error {
	s.saved <- v.Reveal()
	return s.saveErr
}

func newRefresh(t *testing.T, client *http.Client, tokenURL string, st RefreshTokenStore) TokenSource {
	t.Helper()
	src, err := NewRefreshToken(&ClientConfig{
		HTTPClient: client, TokenURL: tokenURL, ClientID: testClientID,
	}, st)
	if err != nil {
		t.Fatalf("NewRefreshToken = %v, want a source", err)
	}
	return src
}

// drained closes saved and returns what it held.
func drained(saved chan string) []string {
	close(saved)
	var out []string
	for s := range saved {
		out = append(out, s)
	}
	return out
}

// TestNewRefreshTokenNil reports a nil config and a nil store at once.
func TestNewRefreshTokenNil(t *testing.T) {
	if _, err := NewRefreshToken(nil, NewMemoryRefreshStore(secret.New("rt"))); !errors.Is(err, ErrInvalidConfig) ||
		err.Error() != "cred: invalid config: nil config" {
		t.Fatalf("NewRefreshToken(nil) = %v, want ErrInvalidConfig: nil config", err)
	}
	_, err := NewRefreshToken(nil, nil)
	const nilBoth = "cred: invalid config: nil config\ncred: invalid config: nil refresh token store"
	if !errors.Is(err, errNilConfig) || !errors.Is(err, errNilStore) || err.Error() != nilBoth {
		t.Fatalf("NewRefreshToken(nil, nil) = %v, want every problem at once: %q", err, nilBoth)
	}
}

func TestNewRefreshToken(t *testing.T) {
	_, err := NewRefreshToken(&ClientConfig{TokenURL: idpEndpoint, Timeout: -1}, nil)
	const want = "cred: invalid config: missing client ID\ncred: invalid config: timeout is negative\n" +
		"cred: invalid config: nil refresh token store"
	if !eachInvalid(err) || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if _, err := NewRefreshToken(&ClientConfig{TokenURL: idpEndpoint, ClientID: "c"}, nil); !errors.Is(err,
		ErrInvalidConfig) {
		t.Fatalf("NewRefreshToken(nil store) = %v, want ErrInvalidConfig", err)
	}
	for timeout, want := range map[time.Duration]time.Duration{0: wantTimeout, customTimeout: customTimeout} {
		cfg := &ClientConfig{TokenURL: idpEndpoint, ClientID: "c", Timeout: timeout}
		src, err := NewRefreshToken(cfg, NewMemoryRefreshStore(secret.Value{}))
		if err != nil {
			t.Fatalf("NewRefreshToken = %v, want a source", err)
		}
		rt, ok := src.(*refreshToken)
		if !ok {
			t.Fatalf("source = %T, want *refreshToken", src)
		}
		if rt.timeout != want || rt.endpoint.client.Timeout != want {
			t.Errorf("Timeout %v: flight %v, client %v, want %v", timeout, rt.timeout, rt.endpoint.client.Timeout, want)
		}
	}
}

// TestNewRefreshTokenScopes posts the grant, the refresh token as it is, the client and
// its scopes, and yields the token of the answer with its type and its expiry.
func TestNewRefreshTokenScopes(t *testing.T) {
	rec := newRecording(t, answer(http.StatusOK, okToken))
	for i, scope := range []string{"a", "b a"} {
		cfg := &ClientConfig{TokenURL: rec.srv.URL, ClientID: testClientID, Scopes: strings.Fields(scope)}
		src, err := NewRefreshToken(cfg, NewMemoryRefreshStore(secret.New(rotatedRT)))
		if err != nil {
			t.Fatalf("NewRefreshToken = %v, want a source", err)
		}
		if tok := nextToken(t, src); tok.Value.Reveal() != wantAccess || tok.Type != "Bearer" || tok.Expires.IsZero() {
			t.Errorf("Token = %q %v, want the value, the type and the expiry of the answer", tok.Value.Reveal(), tok)
		}
		want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rotatedRT}, "client_id": {testClientID},
			"scope": {scope}}
		if got := rec.requests()[i].form; !reflect.DeepEqual(got, want) {
			t.Errorf("form = %v, want %v", got, want)
		}
	}
}

// TestNewMemoryRefreshStore loads, saves twice and loads again on four goroutines: only
// the store orders them for the race detector, as a sleep does not.
func TestNewMemoryRefreshStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryRefreshStore(secret.New("a"))
		loads := func(want string) {
			if v, err := st.Load(t.Context()); err != nil || v.Reveal() != want {
				t.Errorf("Load = %q, %v, want %s", v.Reveal(), err, want)
			}
		}
		saves := func(token string) {
			if err := st.Save(t.Context(), secret.New(token)); err != nil {
				t.Errorf("Save(%s) = %v, want nil", token, err)
			}
		}
		go loads("a")
		time.Sleep(time.Nanosecond)
		go saves("b")
		time.Sleep(time.Nanosecond)
		go saves("c")
		time.Sleep(time.Nanosecond)
		loads("c")
		loads("c")
	})
}

// TestRefreshTokenTokenEmptyStore starts from a store that holds no refresh
// token: the source loads it again until one is saved.
func TestRefreshTokenTokenEmptyStore(t *testing.T) {
	st := NewMemoryRefreshStore(secret.Value{})
	if v, err := st.Load(t.Context()); err != nil || !v.IsZero() {
		t.Fatalf("Load of an empty store = %q, %v, want no token and nil", v.Reveal(), err)
	}
	src := newRefresh(t, nil, rotatingServer(t).srv.URL, st)
	for range 2 {
		if tok, err := src.Token(t.Context()); tok != nil || !errors.Is(err, ErrNoRefreshToken) ||
			!strings.HasSuffix(err.Error(), "cred: no refresh token") {
			t.Fatalf("Token(empty store) = %v, %v, want ErrNoRefreshToken", tok, err)
		}
	}
	if err := st.Save(t.Context(), secret.New(firstRT)); err != nil {
		t.Fatalf("Save = %v, want nil", err)
	}
	if got := mustToken(t, src); got != "at-1" {
		t.Fatalf("Token after a refresh token is saved = %s, want at-1", got)
	}
}

// markStore holds a refresh token, which it loads under a marked context, and beside an
// error under another, counts the saves made under a marked one and fails the first.
type markStore struct {
	marked atomic.Int32
}

func (*markStore) Load(ctx context.Context) (secret.Value, error) {
	if !isMarked(ctx) {
		return secret.New(firstRT), errStore
	}
	return secret.New(firstRT), nil
}

func (s *markStore) Save(ctx context.Context, _ secret.Value) error {
	if isMarked(ctx) && s.marked.Add(1) == 1 {
		return errStore
	}
	return nil
}

// TestRefreshTokenTokenPassesTheContext loads and exchanges under the context Token
// gets, and saves under it a rotation, which the store misses, that rotation again and
// the next one, once although it is sent twice; a Load that fails is made again.
func TestRefreshTokenTokenPassesTheContext(t *testing.T) {
	var exchanges atomic.Int32
	idp := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		n := int(exchanges.Load())
		if isMarked(r.Context()) && r.FormValue(oauthwire.ParamRefreshToken) == "rt-"+strconv.Itoa(n) {
			n = int(exchanges.Add(1))
		}
		body := `{"access_token":"at","refresh_token":"rt-` + strconv.Itoa(min(n, 2)) + `"}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
			Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	st := &markStore{}
	src := newRefresh(t, &http.Client{Transport: idp}, idpEndpoint, st)
	if _, err := src.Token(t.Context()); !errors.Is(err, errStore) ||
		err.Error() != "cred: load refresh token: "+errStore.Error() {
		t.Fatalf("Token under another context = %v, want the errStore of Load alone", err)
	}
	for _, want := range []error{ErrRotationNotSaved, nil, nil} {
		if _, err := src.Token(markedContext(t)); !errors.Is(err, want) {
			t.Fatalf("Token = %v, want %v: the store misses the first save under the context", err, want)
		}
	}
	if exchanges.Load() != 3 || st.marked.Load() != 3 {
		t.Fatalf("%d marked exchanges of the last rotation and %d marked saves, want 3 and 3", exchanges.Load(),
			st.marked.Load())
	}
}

func TestRefreshTokenTokenConcurrent(t *testing.T) {
	st := &fakeStore{initial: firstRT, saved: make(chan string, 64)}
	rec := rotatingServer(t)
	src := newRefresh(t, nil, rec.srv.URL, st)
	var wg sync.WaitGroup
	for range concurrentCalls {
		wg.Go(func() {
			if _, err := src.Token(t.Context()); err != nil {
				t.Errorf("Token = %v, want a token", err)
			}
		})
	}
	wg.Wait()
	saved := drained(st.saved)
	if len(saved) != len(rec.requests()) || saved[len(saved)-1] != "rt-"+strconv.Itoa(len(saved)) {
		t.Fatalf("saved = %v for %d exchanges, want one save per exchange, the last its rotation", saved,
			len(rec.requests()))
	}
}

// blockingStore holds Load until its context ends and refuses Save.
type blockingStore struct{}

func (blockingStore) Load(ctx context.Context) (secret.Value, error) {
	<-ctx.Done()
	return secret.Value{}, fmt.Errorf("blocking store: %w", ctx.Err())
}

func (blockingStore) Save(context.Context, secret.Value) error {
	return errStore
}

func TestRefreshTokenTokenTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &ClientConfig{HTTPClient: &http.Client{Timeout: time.Nanosecond}, TokenURL: idpEndpoint,
			ClientID: testClientID, Timeout: customTimeout}
		src, err := NewRefreshToken(cfg, blockingStore{})
		if err != nil {
			t.Fatalf("NewRefreshToken = %v, want a source", err)
		}
		start := time.Now()
		if _, err := src.Token(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if waited := time.Since(start); waited != customTimeout {
			t.Fatalf("waited %v, want %v", waited, customTimeout)
		}
	})
}

func TestRefreshTokenTokenCallerCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var exchanges atomic.Int32
		idp := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := exchanges.Add(1)
			if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") != "rt-"+strconv.Itoa(int(n-1)) {
				t.Errorf("exchange %d presented %q, %v, want rt-%d", n, r.PostForm.Get("refresh_token"), err, n-1)
			}
			if n == 1 {
				<-release
			}
			i := strconv.Itoa(int(n))
			body := `{"access_token":"at-` + i + `","refresh_token":"rt-` + i + `"}`
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
				Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})
		st := &fakeStore{initial: firstRT, saved: make(chan string, 3)}
		cfg := &ClientConfig{
			HTTPClient: &http.Client{Transport: idp}, TokenURL: idpEndpoint, ClientID: testClientID,
		}
		src, err := NewRefreshToken(cfg, st)
		if err != nil {
			t.Fatalf("NewRefreshToken = %v, want a source", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		abandoned := make(chan error, 1)
		go func() {
			_, err := src.Token(ctx)
			abandoned <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-abandoned; !errors.Is(err, context.Canceled) ||
			err.Error() != "cred: refresh token: shared call abandoned: context canceled" {
			t.Fatalf("abandoned call err = %v, want context.Canceled named by cred", err)
		}
		close(release)
		synctest.Wait()
		if second, third := mustToken(t, src), mustToken(t, src); second != "at-2" || third != "at-3" {
			t.Fatalf("next exchanges = %s and %s, want at-2 and at-3", second, third)
		}
		if saved := drained(st.saved); strings.Join(saved, " ") != "rt-1 rt-2 rt-3" {
			t.Fatalf("saved %v, want the abandoned rotation rt-1, then rt-2 and rt-3", saved)
		}
	})
}

// TestRefreshTokenTokenInvalidAccess refuses an answer for one member, before or after
// the rotated refresh token, which is saved all the same, the store read once.
func TestRefreshTokenTokenInvalidAccess(t *testing.T) {
	const rotation = `"refresh_token":"` + rotatedRT + `"`
	for _, body := range []string{
		`{"access_token":"a\u0001b",` + rotation + `}`, `{"expires_in":0,` + rotation + `,"access_token":"at"}`,
		`{` + rotation + `,"access_token":"at","token_type":1}`, `{` + rotation + `}`,
	} {
		st := &fakeStore{initial: firstRT, saved: make(chan string, 2)}
		rec := newRecording(t, answer(http.StatusOK, body))
		src := newRefresh(t, nil, rec.srv.URL, st)
		for range 2 {
			tok, err := src.Token(t.Context())
			if tok != nil || !errors.Is(err, ErrInvalidTokenResponse) || !strings.HasPrefix(err.Error(),
				"cred: refresh token: ") {
				t.Fatalf("Token() of %s = %v, %v, want ErrInvalidTokenResponse named after the grant", body, tok, err)
			}
		}
		if saved := drained(st.saved); !slices.Equal(saved, []string{rotatedRT}) || st.loads.Load() != 1 {
			t.Fatalf("saved %v of %s after %d loads, want the rotation kept and 1 load", saved, body, st.loads.Load())
		}
	}
}

// TestRefreshTokenTokenSaveFails fails the first two saves of a rotation: it stays in
// memory and is saved again before an exchange presents it, once for good whether that
// exchange fails, rotates nothing or repeats it, and none reads the store again.
func TestRefreshTokenTokenSaveFails(t *testing.T) {
	const rotated = `{"access_token":"at","refresh_token":"rt-1"}`
	for name, late := range map[string]func(captured) (int, string){
		"fails": answer(http.StatusServiceUnavailable, "down"), "rotates nothing": answer(http.StatusOK, okToken),
		"repeats it": answer(http.StatusOK, rotated),
	} {
		st := &fakeStore{initial: firstRT, saved: make(chan string, 8), saveErr: errStore}
		answers := []func(captured) (int, string){answer(http.StatusOK, rotated), late, answer(http.StatusOK, okToken)}
		var exchanges atomic.Int32
		idp := newRecording(t, func(c captured) (int, string) {
			return answers[min(int(exchanges.Add(1)), len(answers))-1](c)
		})
		src := newRefresh(t, nil, idp.srv.URL, st)
		for range 2 {
			tok, err := src.Token(t.Context())
			if tok != nil || !errors.Is(err, ErrRotationNotSaved) || !errors.Is(err, errStore) ||
				err.Error() != "cred: rotated refresh token not saved: test: store failed" {
				t.Fatalf("Token() = %v, %v, want no token and ErrRotationNotSaved wrapping errStore", tok, err)
			}
		}
		st.saveErr = nil
		if tok, err := src.Token(t.Context()); (tok == nil) != (name == "fails") {
			t.Fatalf("Token() whose exchange %s = %v, %v, want a token unless it fails", name, tok, err)
		}
		mustToken(t, src)
		mustToken(t, src)
		reqs := idp.requests()
		presented := make([]string, len(reqs))
		for i, c := range reqs {
			presented[i] = c.form.Get(oauthwire.ParamRefreshToken)
		}
		got := fmt.Sprintf("%d load, saves %s, exchanges of %s", st.loads.Load(), strings.Join(drained(st.saved), ","),
			strings.Join(presented, ","))
		if want := "1 load, saves rt-1,rt-1,rt-1, exchanges of rt-0,rt-1,rt-1,rt-1"; got != want {
			t.Errorf("%s: %s; want %s: no exchange while Save fails, no Save once it succeeded", name, got, want)
		}
	}
}

// TestRefreshTokenTokenRejected presents the token of the store, read once, each time,
// and names the grant in the refusal of the server.
func TestRefreshTokenTokenRejected(t *testing.T) {
	st := &fakeStore{initial: firstRT, saved: make(chan string, 1)}
	rec := newRecording(t, answer(http.StatusBadRequest, `{"error":"invalid_grant"}`))
	src := newRefresh(t, nil, rec.srv.URL, st)
	for range 2 {
		_, err := src.Token(t.Context())
		var oe *OAuth2Error
		if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Transient() ||
			!strings.HasPrefix(err.Error(), "cred: refresh token: ") {
			t.Fatalf("Token = %v, want a permanent invalid_grant named after the grant", err)
		}
	}
	if st.loads.Load() != 1 || len(st.saved) != 0 {
		t.Fatalf("%d loads and %d saves, want 1 and none", st.loads.Load(), len(st.saved))
	}
}
