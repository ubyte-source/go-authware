package cred

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// errTransport is the failure of a base transport.
var errTransport = errors.New("test: transport failed")

const bearerSeq2 = "Bearer " + seq2

// recorder answers the status that reject maps a token to and 204 otherwise, and
// keeps the Authorization, the body, "nil" for none, and the answer of every request.
type recorder struct {
	reject     map[string]int
	auths      []string
	sentBodies []string
	answers    []*closeTracker
	mu         sync.Mutex
}

func (rec *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	auth, body := r.Header.Get(authorization), "nil"
	if r.Body != nil {
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, fmt.Errorf("read request body: %w", err)
		}
		if err := r.Body.Close(); err != nil {
			return nil, fmt.Errorf("close request body: %w", err)
		}
		body = string(sent)
	}
	status, ok := rec.reject[auth]
	if !ok {
		status = http.StatusNoContent
	}
	respBody := &closeTracker{Reader: strings.NewReader("")}
	rec.mu.Lock()
	rec.auths = append(rec.auths, auth)
	rec.sentBodies = append(rec.sentBodies, body)
	rec.answers = append(rec.answers, respBody)
	rec.mu.Unlock()
	return &http.Response{StatusCode: status, Body: respBody, Request: r}, nil
}

// Literals of the transport tests: what a token round trip allocates, the
// requests denied in a row, the token fetches once the pause ends, the bytes
// drained from a refused answer, a token length and a filler.
const (
	tokenTripAllocs   = 6
	deniedRequests    = 5
	fetchesAfterPause = 3
	drainBytes        = 4 << 10
	tokenLen          = 64
	fillByte          = "x"
	wantAnswer        = "RoundTrip = %v, want an answer"
)

// lastAuth answers 204 and keeps the Authorization of the last request.
type lastAuth struct {
	auth string
	mu   sync.Mutex
}

func (l *lastAuth) RoundTrip(r *http.Request) (*http.Response, error) {
	l.mu.Lock()
	l.auth = r.Header.Get(authorization)
	l.mu.Unlock()
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
}

// TestNewTransportToken signs a clone of the request with the copy of a token taken
// when the transport is built, whose header value is rendered once.
func TestNewTransportToken(t *testing.T) {
	tok := &Token{Value: secret.New(strings.Repeat("a", tokenLen))}
	want := "Bearer " + tok.Value.Reveal()
	base := &lastAuth{}
	rt := NewTransport(base, tok)
	tok.Type, tok.Value = dpop, secret.New(testPayload)
	r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
	assertAllocs(t, tokenTripAllocs, func() {
		resp, err := rt.RoundTrip(r)
		if err != nil {
			t.Fatalf(wantAnswer, err)
		}
		closeResponse(t, resp)
	})
	if own := r.Header.Get(authorization); base.auth != want || own != "" {
		t.Fatalf("RoundTrip after an edit of the token sent %.20q, want %.20q; the request itself holds %.20q, want "+
			"none", base.auth, want, own)
	}
}

// TestNewTransportRenewingAllocs signs with the token a cache shares, whose
// header value is rendered once.
func TestNewTransportRenewingAllocs(t *testing.T) {
	tok := &Token{Value: secret.New(strings.Repeat("a", tokenLen)), Expires: time.Now().Add(time.Hour)}
	cached, err := NewCachedSource(TokenSourceFunc(func(context.Context) (*Token, error) { return tok, nil }))
	if err != nil {
		t.Fatalf(wantCache, err)
	}
	base := &lastAuth{}
	rt := NewTransport(base, AsSigner(cached))
	r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
	assertAllocs(t, tokenTripAllocs, func() {
		resp, err := rt.RoundTrip(r)
		if err != nil {
			t.Fatalf(wantAnswer, err)
		}
		closeResponse(t, resp)
	})
	if want := "Bearer " + tok.Value.Reveal(); base.auth != want {
		t.Fatalf("RoundTrip sent %.20q, want %.20q", base.auth, want)
	}
}

// TestNewTransportConcurrent sends one request from several goroutines at once through
// a transport of a token and one that renews the token of a cache.
func TestNewTransportConcurrent(t *testing.T) {
	cached, _ := newCache(t, time.Hour)
	for want, s := range map[string]Signer{
		"Bearer " + testPayload: &Token{Value: secret.New(testPayload)}, "Bearer " + seq1: AsSigner(cached),
	} {
		base := &lastAuth{}
		rt, r := NewTransport(base, s), newReq(t, http.MethodGet, testAPIURL, http.NoBody)
		atOnce(func() {
			resp, err := rt.RoundTrip(r)
			if err != nil {
				t.Errorf(wantAnswer, err)
				return
			}
			closeResponse(t, resp)
		})
		if base.auth != want {
			t.Errorf("RoundTrip sent %q, want %q", base.auth, want)
		}
	}
}

func TestNewTransportNilBase(t *testing.T) {
	if rt, ok := NewTransport(nil, AsSigner(&sequence{})).(*signedTransport); !ok || rt.base != http.DefaultTransport {
		t.Fatalf("NewTransport(nil) = %+v, want base http.DefaultTransport", rt)
	}
}

func TestNewTransportSignError(t *testing.T) {
	renewing := func() Signer {
		failing := &sequence{}
		failing.fail(errSource)
		cached, err := NewCachedSource(failing)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		return AsSigner(cached)
	}
	for kind, signer := range map[string]func() Signer{
		"plain": func() Signer {
			return SignerFunc(func(context.Context,
				*http.Request) error {
				return errSource
			})
		},
		"renewing": renewing,
	} {
		body := &closeTracker{Reader: strings.NewReader(fillByte)}
		for _, r := range []*http.Request{
			newReq(t, http.MethodPost, testAPIURL, body),
			newReq(t, http.MethodGet, strings.TrimSuffix(testAPIURL, "/"), nil),
		} {
			rec := &recorder{}
			resp, err := NewTransport(rec, signer()).RoundTrip(r)
			if resp != nil {
				closeResponse(t, resp)
			}
			if !errors.Is(err, ErrCredential) || !errors.Is(err, errSource) || len(rec.auths) != 0 {
				t.Fatalf("%s %s: err = %v after %d sends, want ErrCredential wrapping errSource and none",
					kind, r.Method, err, len(rec.auths))
			}
		}
		if !body.closed.Load() {
			t.Fatalf("%s: request body closed = false, want true", kind)
		}
	}
}

// outline returns what r sends besides its headers and its body.
func outline(r *http.Request) string {
	return fmt.Sprint(r.Method, " ", r.URL, " ", r.Host, " ", r.ContentLength, " ", r.Trailer, " ", r.Close, " ",
		r.GetBody != nil)
}

// TestNewTransportSendsWhatIsSigned gives the signer the request of the caller whole,
// and sends the host, the body and its length as the signer leaves them, with the
// trailer that the caller fills while the body is read.
func TestNewTransportSendsWhatIsSigned(t *testing.T) {
	const signedHost, signedBody, sum = "signed.example", "signed " + testPayload, "X-Sum"
	r := newReq(t, "Post", testAPIURL, strings.NewReader(testPayload))
	r.Host, r.Close, r.Trailer = "caller.example", true, http.Header{sum: nil}
	given := outline(r)
	signer := SignerFunc(func(_ context.Context, r *http.Request) error {
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != testPayload || outline(r) != given {
			t.Errorf("request to sign = %s with %q, %v; want %s with %q", outline(r), body, err, given, testPayload)
		}
		r.Host, r.GetBody, r.ContentLength = signedHost, nil, int64(len(signedBody))
		r.Body = io.NopCloser(strings.NewReader(signedBody))
		return nil
	})
	rec := &recorder{}
	base := roundTripFunc(func(sent *http.Request) (*http.Response, error) {
		r.Trailer.Set(sum, "1")
		if sent.Host != signedHost || sent.ContentLength != int64(len(signedBody)) || sent.GetBody != nil ||
			sent.Trailer.Get(sum) != "1" {
			t.Errorf("sent %d bytes to %s, body again %t, trailer %v; want %d to %s, once, with the sum of the caller",
				sent.ContentLength, sent.Host, sent.GetBody != nil, sent.Trailer, len(signedBody), signedHost)
		}
		return rec.RoundTrip(sent)
	})
	resp, err := NewTransport(base, signer).RoundTrip(r)
	if err != nil {
		t.Fatalf(wantAnswer, err)
	}
	closeResponse(t, resp)
	if !slices.Equal(rec.sentBodies, []string{signedBody}) {
		t.Errorf("sent bodies %q, want %q alone", rec.sentBodies, signedBody)
	}
}

func TestNewTransportRetriesUnauthorized(t *testing.T) {
	c, src := newCache(t, 0)
	rec := &recorder{reject: map[string]int{bearerSeq1: http.StatusUnauthorized}}
	r := newReq(t, http.MethodPost, testAPIURL, strings.NewReader("payload"))
	r.Header.Set(authorization, "old")
	resp, err := NewTransport(rec, AsSigner(c)).RoundTrip(r)
	if err != nil {
		t.Fatalf(wantAnswer, err)
	}
	closeResponse(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if fmt.Sprint(rec.auths) != "[Bearer t1 Bearer t2]" || fmt.Sprint(rec.sentBodies) != "[payload payload]" ||
		len(r.Header) != 1 || r.Header.Get(authorization) != "old" {
		t.Fatalf("sent %v with bodies %v, the caller's request with %v; want both tokens, each with the payload, and "+
			"that one as it was", rec.auths, rec.sentBodies, r.Header)
	}
	if src.calls.Load() != 2 {
		t.Fatalf("source calls = %d, want 2", src.calls.Load())
	}
	if !rec.answers[0].closed.Load() {
		t.Fatal("401 answer body closed = false, want true")
	}
}

// TestNewTransportRetryFails returns the failure of the second send as it is.
func TestNewTransportRetryFails(t *testing.T) {
	c, _ := newCache(t, 0)
	rec := &recorder{reject: map[string]int{bearerSeq1: http.StatusUnauthorized}}
	resp, err := NewTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(authorization) == bearerSeq1 {
			return rec.RoundTrip(r)
		}
		return nil, errTransport
	}), AsSigner(c)).RoundTrip(newReq(t, http.MethodGet, testAPIURL, http.NoBody))
	if resp != nil {
		closeResponse(t, resp)
	}
	if resp != nil || !errors.Is(err, errTransport) || errors.Is(err, ErrCredential) {
		t.Fatalf("RoundTrip = %v, %v; want the transport error alone", resp, err)
	}
}

// TestNewTransportRetryEndsWithTheContext returns the 401 when the request ends before
// the source yields another token.
func TestNewTransportRetryEndsWithTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		defer close(release)
		c, err := NewCachedSource(TokenSourceFunc(func(context.Context) (*Token, error) {
			if calls.Add(1) > 1 {
				<-release
			}
			return &Token{Value: secret.New(seq1)}, nil
		}))
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start, rec := time.Now(), &recorder{reject: map[string]int{bearerSeq1: http.StatusUnauthorized}}
		r := newReq(t, http.MethodGet, testAPIURL, nil).WithContext(ctx)
		resp := roundTrip(t, NewTransport(rec, AsSigner(c)), r)
		if elapsed := time.Since(start); resp.StatusCode != http.StatusUnauthorized || elapsed != time.Second {
			t.Errorf("RoundTrip = %d after %v, want the 401 after 1s", resp.StatusCode, elapsed)
		}
		closeResponse(t, resp)
	})
}

// invalidations is a sequence that records the tokens it is asked to drop.
type invalidations struct {
	sequence

	mu    sync.Mutex
	stale []string
}

func (s *invalidations) Invalidate(stale *Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stale = append(s.stale, stale.Value.Reveal())
}

// TestNewTransportInvalidatesEachRejectedToken asks an Invalidator other than
// a CachedSource to drop the token of every first send a 401 answers, with no
// pause between two of them; a request without a body is sent again without one.
func TestNewTransportInvalidatesEachRejectedToken(t *testing.T) {
	src := &invalidations{}
	const denied, sends = http.StatusUnauthorized, 4
	rec := &recorder{reject: map[string]int{bearerSeq1: denied, bearerSeq2: denied, "Bearer t3": denied,
		"Bearer t4": denied}}
	rt := NewTransport(rec, AsSigner(src))
	for range 2 {
		resp := roundTrip(t, rt, newReq(t, http.MethodGet, testAPIURL, nil))
		if last := rec.answers[len(rec.answers)-1]; resp.StatusCode != denied || last.closed.Load() {
			t.Fatalf("status = %d, answer closed %t; want an open 401", resp.StatusCode, last.closed.Load())
		}
		closeResponse(t, resp)
	}
	if want := []string{seq1, seq3}; !slices.Equal(src.stale, want) ||
		!slices.Equal(rec.sentBodies, slices.Repeat([]string{"nil"}, sends)) {
		t.Fatalf("invalidated %q after the bodies %q, want %q after 4 nil ones: package cred: \"the first 401 "+
			"answer to a request invalidates the token it carried\"", src.stale, rec.sentBodies, want)
	}
}

// TestNewTransportSignsUnderTheContext signs, or asks a source for the token, and sends
// under the context of the request a clone whose URL is its own.
func TestNewTransportSignsUnderTheContext(t *testing.T) {
	var under bool
	for kind, signer := range map[string]Signer{
		"signer": SignerFunc(func(given context.Context, r *http.Request) error {
			under, r.URL.RawQuery = endsWithMark(given), "signed"
			return nil
		}),
		"source": AsSigner(TokenSourceFunc(func(given context.Context) (*Token, error) {
			under = endsWithMark(given)
			return &Token{Value: secret.New(testPayload)}, nil
		})),
	} {
		base := &markedTransport{}
		under = false
		r := newReq(t, http.MethodGet, testAPIURL, http.NoBody).WithContext(markedContext(t))
		resp, err := NewTransport(base, signer).RoundTrip(r)
		if err != nil || !under || base.marked.Load() != 1 || r.URL.String() != testAPIURL {
			t.Fatalf("%s: RoundTrip = %v, signed under the context %t, %d marked sends, for %s; want nil, true, 1 and "+
				"the URL as it was", kind, err, under, base.marked.Load(), r.URL)
		}
		closeResponse(t, resp)
	}
}

// bareTransport refuses with 401 a request that carries customHeader, and counts those
// without a body under a marked context.
type bareTransport struct {
	marked atomic.Int32
}

func (b *bareTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if isMarked(r.Context()) && r.Body == http.NoBody {
		b.marked.Add(1)
	}
	status := http.StatusNoContent
	if r.Header.Get(customHeader) != "" {
		status = http.StatusUnauthorized
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// TestNewTransportRetriesUnderTheContext fetches both tokens and sends both requests
// of a retry after a 401 under the context of the request, and with its body; the
// second carries no header of the first token.
func TestNewTransportRetriesUnderTheContext(t *testing.T) {
	var fetches atomic.Int32
	c, err := NewCachedSource(TokenSourceFunc(func(ctx context.Context) (*Token, error) {
		if !isMarked(ctx) {
			return nil, errSource
		}
		if fetches.Add(1) == 1 {
			return &Token{Value: secret.New(seq1), Header: customHeader}, nil
		}
		return &Token{Value: secret.New(seq1)}, nil
	}))
	if err != nil {
		t.Fatalf(wantCache, err)
	}
	base := &bareTransport{}
	r := newReq(t, http.MethodGet, testAPIURL, http.NoBody).WithContext(markedContext(t))
	resp, err := NewTransport(base, AsSigner(c)).RoundTrip(r)
	if err != nil {
		t.Fatalf("RoundTrip after a 401 = %v, want an answer", err)
	}
	if resp.StatusCode != http.StatusNoContent || fetches.Load() != 2 || base.marked.Load() != 2 {
		t.Fatalf("RoundTrip after a 401 = %d, %d marked fetches and %d marked sends; want 204, 2 and 2",
			resp.StatusCode, fetches.Load(), base.marked.Load())
	}
	closeResponse(t, resp)
}

func TestNewTransportNoRetry(t *testing.T) {
	get := func() *http.Request { return newReq(t, http.MethodGet, testAPIURL, nil) }
	unreplayable := func() *http.Request {
		r := newReq(t, http.MethodPost, testAPIURL, strings.NewReader(fillByte))
		r.GetBody = nil
		return r
	}
	failingRewind := func(body io.ReadCloser) func() *http.Request {
		return func() *http.Request {
			r := newReq(t, http.MethodPost, testAPIURL, strings.NewReader(fillByte))
			r.GetBody = func() (io.ReadCloser, error) { return body, io.ErrUnexpectedEOF }
			return r
		}
	}
	tests := []struct {
		name    string
		req     func() *http.Request
		status  int
		next    string
		fetches int64
		cached  bool
	}{
		{"no invalidator", get, http.StatusUnauthorized, bearerSeq2, 1, false},
		{"unreplayable body", unreplayable, http.StatusUnauthorized, bearerSeq2, 1, true},
		{"GetBody fails", failingRewind(nil), http.StatusUnauthorized, bearerSeq2, 2, true},
		{"GetBody fails with a body", failingRewind(http.NoBody), http.StatusUnauthorized, bearerSeq2, 2, true},
		{"forbidden", get, http.StatusForbidden, bearerSeq1, 1, true},
		{"server error", get, http.StatusInternalServerError, bearerSeq1, 1, true},
	}
	for _, tt := range tests {
		src := &sequence{}
		signer := AsSigner(src)
		if tt.cached {
			c, err := NewCachedSource(src)
			if err != nil {
				t.Fatalf(wantCache, err)
			}
			signer = AsSigner(c)
		}
		rec := &recorder{reject: map[string]int{bearerSeq1: tt.status}}
		rt := NewTransport(rec, signer)
		resp := roundTrip(t, rt, tt.req())
		if rec.answers[0].closed.Load() {
			t.Errorf("%s: answer closed = true, want the answer open for the caller", tt.name)
		}
		closeResponse(t, resp)
		if resp.StatusCode != tt.status || len(rec.auths) != 1 || src.calls.Load() != tt.fetches {
			t.Errorf("%s: status %d after %d attempts and %d token fetches, want %d after 1 and %d",
				tt.name, resp.StatusCode, len(rec.auths), src.calls.Load(), tt.status, tt.fetches)
		}
		if got := sentAuth(t, rt, rec, tt.req()); got != tt.next {
			t.Errorf("%s: next request carried %q, want %q", tt.name, got, tt.next)
		}
	}
}

// sentAuth sends r through rt, which ends in rec, and returns the
// Authorization it carried.
func sentAuth(t *testing.T, rt http.RoundTripper, rec *recorder, r *http.Request) string {
	t.Helper()
	resp, err := rt.RoundTrip(r)
	if err != nil {
		t.Fatalf(wantAnswer, err)
	}
	closeResponse(t, resp)
	return rec.auths[len(rec.auths)-1]
}

// roundTrip sends r through rt and fails the test on an error.
func roundTrip(t *testing.T, rt http.RoundTripper, r *http.Request) *http.Response {
	t.Helper()
	resp, err := rt.RoundTrip(r)
	if err != nil {
		t.Fatalf(wantAnswer, err)
	}
	return resp
}

func TestNewTransportReusesConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(authorization) == bearerSeq1 {
			writeJSON(t, w, http.StatusUnauthorized, `{"error":"invalid_token","error_description":"expired"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	c, _ := newCache(t, 0)
	rt := NewTransport(srv.Client().Transport, AsSigner(c))
	resp := roundTrip(t, rt, newReq(t, http.MethodGet, srv.URL, http.NoBody))
	closeResponse(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("401 retry opened %d connections, want 1", n)
	}
}

// signers returns a plain and a renewing signer over fresh sequences.
func signers(t *testing.T) map[string]Signer {
	t.Helper()
	c, _ := newCache(t, 0)
	return map[string]Signer{"plain": AsSigner(&sequence{}), "renewing": AsSigner(c)}
}

// failingCloser is an empty body that fails to close.
type failingCloser struct{}

func (failingCloser) Read([]byte) (int, error) { return 0, io.EOF }

func (failingCloser) Close() error { return errStore }

// refusedHop sends through transport a request that follows a redirect and carries
// body, requires no answer and returns the error.
func refusedHop(t *testing.T, transport http.RoundTripper, body io.ReadCloser) error {
	t.Helper()
	hop := newReq(t, http.MethodGet, testAPIURL, body)
	hop.Response = &http.Response{Body: http.NoBody}
	resp, err := transport.RoundTrip(hop)
	if resp != nil {
		closeResponse(t, resp)
		t.Errorf("RoundTrip of a redirect answers %d, want no answer", resp.StatusCode)
	}
	return err
}

// TestNewTransportRefusesRedirect requires a request that follows a redirect to be
// refused before a token is taken: its body is closed, a failed close joins the
// error, and nothing reaches the base transport.
func TestNewTransportRefusesRedirect(t *testing.T) {
	plain := &sequence{}
	cached, renewed := newCache(t, 0)
	for kind, tc := range map[string]struct {
		signer Signer
		source *sequence
	}{"plain": {AsSigner(plain), plain}, "renewing": {AsSigner(cached), renewed}} {
		rec := &recorder{}
		transport := NewTransport(rec, tc.signer)
		body := &closeTracker{Reader: strings.NewReader(testPayload)}
		for _, hop := range []struct {
			body  io.ReadCloser
			cause error
			want  string
		}{
			{nil, ErrRedirect, "cred: redirect refused"},
			{body, ErrRedirect, "cred: redirect refused"},
			{failingCloser{}, errStore, "cred: redirect refused\ncred: close request body: test: store failed"},
		} {
			if err := refusedHop(t, transport, hop.body); !errors.Is(err, ErrRedirect) || !errors.Is(err, hop.cause) ||
				err.Error() != hop.want {
				t.Errorf("%s: RoundTrip of a redirect with body %T = %v, want ErrRedirect: %s", kind, hop.body, err,
					hop.want)
			}
		}
		if sent, taken := len(rec.auths), tc.source.calls.Load(); sent != 0 || taken != 0 || !body.closed.Load() {
			t.Errorf("%s: %d requests sent, %d tokens taken, body closed %v for refused redirects; want 0, 0, true",
				kind, sent, taken, body.closed.Load())
		}
	}
}

// TestNewTransportBaseError returns the failure of the base transport as it is, the
// request of the caller unsigned.
func TestNewTransportBaseError(t *testing.T) {
	failing := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errTransport })
	for kind, signer := range signers(t) {
		r := newReq(t, http.MethodGet, testAPIURL, nil)
		resp, err := NewTransport(failing, signer).RoundTrip(r)
		if resp != nil {
			closeResponse(t, resp)
		}
		if resp != nil || !errors.Is(err, errTransport) || errors.Is(err, ErrCredential) || len(r.Header) != 0 {
			t.Errorf("%s: RoundTrip = %v, %v with %v; want the transport error, no header", kind, resp, err, r.Header)
		}
	}
}

// post sends testPayload to target through client and returns the status of the
// answer, 0 without one, and the error.
func post(t *testing.T, client *http.Client, target string) (int, error) {
	t.Helper()
	resp, err := client.Do(newReq(t, http.MethodPost, target, strings.NewReader(testPayload)))
	if err != nil {
		return 0, fmt.Errorf("post: %w", err)
	}
	closeResponse(t, resp)
	return resp.StatusCode, nil
}

// TestNewTransportRedirectClient posts a body through a client that follows redirects,
// which gets ErrRedirect, and through one that follows none, which gets the redirect:
// no request reaches the redirect's target, on the origin or on another.
func TestNewTransportRedirectClient(t *testing.T) {
	var reached atomic.Int32
	var target atomic.Pointer[string]
	hop := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/end" {
			reached.Add(1)
			return
		}
		http.Redirect(w, r, *target.Load(), http.StatusTemporaryRedirect)
	}
	a, b := serve(t, hop), serve(t, hop)
	for name, to := range map[string]string{"within the origin": "/end", "to another origin": b.URL + "/end"} {
		target.Store(&to)
		for kind, signer := range signers(t) {
			client := &http.Client{Transport: NewTransport(nil, signer)}
			if status, err := post(t, client, a.URL); status != 0 || !errors.Is(err, ErrRedirect) {
				t.Errorf("%s %s: Do = status %d, %v, want ErrRedirect and no answer", kind, name, status, err)
			}
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			if status, err := post(t, client, a.URL); status != http.StatusTemporaryRedirect || err != nil {
				t.Errorf("%s %s: Do of a client that follows no redirect = status %d, %v, want %d",
					kind, name, status, err, http.StatusTemporaryRedirect)
			}
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d requests reached the target of a redirect, want none", n)
	}
}

// TestNewTransportUnauthorizedPaced answers every request 401: within one
// pause only the first 401 fetches another token, so 5 requests cost 2
// fetches, and a later request retries once more.
func TestNewTransportUnauthorizedPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &sequence{}
		c, err := NewCachedSource(src)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		const denied = http.StatusUnauthorized
		rec := &recorder{reject: map[string]int{bearerSeq1: denied, bearerSeq2: denied, "Bearer t3": denied}}
		rt := NewTransport(rec, AsSigner(c))
		for range deniedRequests {
			resp := roundTrip(t, rt, newReq(t, http.MethodGet, testAPIURL, nil))
			closeResponse(t, resp)
			if resp.StatusCode != denied {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			time.Sleep(time.Second)
		}
		if src.calls.Load() != 2 || len(rec.auths) != deniedRequests+1 {
			t.Fatalf("%d token fetches and %d sends, want 2 and 6: one retry within the pause", src.calls.Load(),
				len(rec.auths))
		}
		time.Sleep(pause)
		resp := roundTrip(t, rt, newReq(t, http.MethodGet, testAPIURL, nil))
		closeResponse(t, resp)
		if resp.StatusCode != denied || src.calls.Load() != fetchesAfterPause ||
			fmt.Sprint(rec.auths[deniedRequests+1:]) != "[Bearer t2 Bearer t3]" {
			t.Fatalf("after the pause: %d after %d fetches, sent %v; want 401 after 3 and a retry with t3",
				resp.StatusCode, src.calls.Load(), rec.auths[deniedRequests+1:])
		}
	})
}

// TestNewTransportRefreshFails fails the fetch that follows a 401: the 401 is
// returned unread, without an error, as http.RoundTripper requires, and the cache
// backs off without the refused token, which has not expired.
func TestNewTransportRefreshFails(t *testing.T) {
	c, src := newCache(t, time.Hour)
	rec := &recorder{reject: map[string]int{bearerSeq1: http.StatusUnauthorized}}
	failAfter := func(r *http.Request) (*http.Response, error) {
		resp, err := rec.RoundTrip(r)
		src.fail(errSource)
		return resp, err
	}
	r := newReq(t, http.MethodPost, testAPIURL, strings.NewReader(fillByte))
	r.GetBody = func() (io.ReadCloser, error) {
		t.Error("GetBody called, want no copy of the body")
		return nil, errStore
	}
	resp, err := NewTransport(roundTripFunc(failAfter), AsSigner(c)).RoundTrip(r)
	if err != nil || resp == nil || resp.Body != rec.answers[0] || rec.answers[0].closed.Load() || len(rec.auths) != 1 {
		t.Fatalf("RoundTrip = %v, %v after %d sends; want the open 401 and no error: \"RoundTrip must return "+
			"err == nil if it obtained a response\"", resp, err, len(rec.auths))
	}
	closeResponse(t, resp)
	if _, err := c.Token(t.Context()); !errors.Is(err, errRefreshBackoff) || !errors.Is(err, errSource) {
		t.Fatalf("Token after the failed fetch = %v, want errRefreshBackoff wrapping errSource", err)
	}
}

// secondCloseFails is a body whose second Close fails, as an os.File's does.
type secondCloseFails struct {
	io.Reader

	closes atomic.Int32
}

func (b *secondCloseFails) Close() error {
	if b.closes.Add(1) > 1 {
		return errStore
	}
	return nil
}

// TestNewTransportSignerConsumesBody signs an oversized body without GetBody:
// the signer reads and closes it, so the error carries no second close.
func TestNewTransportSignerConsumesBody(t *testing.T) {
	signer, err := NewSigV4(&SigV4Config{AccessKey: "a", SecretKey: secret.New("k"), Region: "r", Service: "s"})
	if err != nil {
		t.Fatalf("NewSigV4 = %v, want a signer", err)
	}
	body := &secondCloseFails{Reader: strings.NewReader(strings.Repeat(fillByte, mib+1))}
	r := newReq(t, http.MethodPost, testAPIURL, body)
	r.GetBody, r.ContentLength = nil, -1
	resp, err := NewTransport(&recorder{}, signer).RoundTrip(r)
	if resp != nil {
		closeResponse(t, resp)
	}
	if resp != nil || !errors.Is(err, ErrCredential) || !errors.Is(err, ErrBodyTooLarge) || errors.Is(err, errStore) ||
		body.closes.Load() != 1 {
		t.Fatalf("RoundTrip = %v, %v after %d closes; want ErrCredential wrapping ErrBodyTooLarge alone after 1",
			resp, err, body.closes.Load())
	}
}

// TestDrain reads 4 KiB of a body and closes it, and takes a nil one for no body.
func TestDrain(t *testing.T) {
	drain(nil)
	for size, left := range map[int]int{0: 0, drainBytes + 1: 1} {
		r := strings.NewReader(strings.Repeat(fillByte, size))
		body := &closeTracker{Reader: r}
		drain(body)
		if r.Len() != left || !body.closed.Load() {
			t.Errorf("%d bytes: %d left unread, closed %v, want %d and true", size, r.Len(), body.closed.Load(), left)
		}
	}
}

func ExampleNewTransport() {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		fmt.Println(r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	src := TokenSourceFunc(func(context.Context) (*Token, error) {
		return &Token{Value: secret.New("abc")}, nil
	})
	client := &http.Client{Transport: NewTransport(nil, AsSigner(src))}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := resp.Body.Close(); err != nil {
		fmt.Println(err)
	}
	// Output: Bearer abc
}

// requireAuth answers 204 to requests whose Authorization is auth, and fails
// the others with errTransport.
func requireAuth(auth string) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(authorization) != auth {
			return nil, errTransport
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	})
}

func BenchmarkNewTransport(b *testing.B) {
	// A JWT access token is typically 1 to 2 KiB long.
	tok := &Token{Value: secret.New(strings.Repeat("a", longToken)), Expires: time.Now().Add(time.Hour)}
	cached, err := NewCachedSource(TokenSourceFunc(func(context.Context) (*Token, error) { return tok, nil }))
	if err != nil {
		b.Fatalf(wantCache, err)
	}
	for _, bc := range []struct {
		name   string
		signer Signer
	}{
		{"plain", tok},
		{"renewing", AsSigner(cached)},
	} {
		b.Run(bc.name, func(b *testing.B) {
			benchTransport(b, NewTransport(requireAuth("Bearer "+tok.Value.Reveal()), bc.signer))
		})
	}
}

// benchTransport times concurrent GETs through rt, which fails a request
// that does not carry the expected token, after checking one.
func benchTransport(b *testing.B, rt http.RoundTripper) {
	b.Helper()
	r := newReq(b, http.MethodGet, testAPIURL, http.NoBody)
	if err := tripClosed(rt, r); err != nil {
		b.Fatalf("RoundTrip = %v, want 204 for Bearer and the 1.5 KiB token", err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := tripClosed(rt, r); err != nil {
				b.Errorf(wantAnswer, err)
				return
			}
		}
	})
}

// tripClosed sends r through rt and closes the answer.
func tripClosed(rt http.RoundTripper, r *http.Request) error {
	resp, err := rt.RoundTrip(r)
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return fmt.Errorf("close answer: %w", err)
	}
	return nil
}
