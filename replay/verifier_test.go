package replay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// The capacity of the small store of a test, the documented default window, 5m, in
// seconds, and the body limit of signing and verifying, 1 MiB.
const (
	storeCapacity = 16
	windowSeconds = 300
	mib           = 1 << 20
)

// errStoreDown is a nonce store failure whose text must not reach clients, and whose
// causes, of the store's own calls, do not mean that the client gave up.
var errStoreDown = fmt.Errorf("dial tcp 10.0.0.5:6379: %w, %w", context.Canceled, context.DeadlineExceeded)

// stubStore answers Seen with fixed results and counts the calls.
type stubStore struct {
	calls atomic.Int64
	err   error
	fresh bool
}

func (s *stubStore) Seen(context.Context, string, time.Time) (bool, error) {
	s.calls.Add(1)
	return s.fresh, s.err
}

// ctxKey keys the value that marks the context a test passes.
type ctxKey struct{}

// ctxStore finds every nonce fresh and records the mark on the context of its
// last call and the nonce.
type ctxStore struct {
	got   any
	nonce string
}

func (s *ctxStore) Seen(ctx context.Context, nonce string, _ time.Time) (bool, error) {
	s.got, s.nonce = ctx.Value(ctxKey{}), nonce
	return true, nil
}

// The forms of a timestamp, a nonce and a signature.
var (
	canonicalDecimal = regexp.MustCompile(`^(0|[1-9]\d*)$`)
	lowerHex32       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	lowerHex64       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// The documented forms of the envelope: a decimal timestamp and a signature of 64 hex
// digits.
const (
	decimal      = 10
	sigHexDigits = 64
)

// referenceEnvelope applies the header rules of Verify independently of
// the production code and returns the values in envelopeNames order.
func referenceEnvelope(h http.Header) ([envelopeHeaders]string, error) {
	var values [envelopeHeaders]string
	for _, name := range envelopeNames() {
		if len(h.Values(name)) == 0 {
			return [envelopeHeaders]string{}, ErrMissingHeaders
		}
	}
	for i, name := range envelopeNames() {
		if len(h.Values(name)) != 1 {
			return [envelopeHeaders]string{}, ErrMalformedHeaders
		}
		values[i] = h.Get(name)
	}
	unix, ok := new(big.Int).SetString(values[0], decimal)
	if !canonicalDecimal.MatchString(values[0]) || !ok || !unix.IsInt64() ||
		!lowerHex32.MatchString(values[1]) || !lowerHex64.MatchString(values[2]) {
		return [envelopeHeaders]string{}, ErrMalformedHeaders
	}
	return values, nil
}

// referenceVerify decides the outcome of a first Verify at now with the
// default window, independently of the production code.
func referenceVerify(now time.Time, r *http.Request, body []byte) error {
	values, err := referenceEnvelope(r.Header)
	if err != nil {
		return err
	}
	ts, nonce, sig := values[0], values[1], values[2]
	unix, _ := new(big.Int).SetString(ts, decimal)
	skew := new(big.Int).Sub(big.NewInt(now.Unix()), unix)
	if skew.CmpAbs(big.NewInt(windowSeconds)) > 0 {
		return ErrTimestampSkew
	}
	if len(body) > mib {
		return ErrInvalidBody
	}
	if referenceSignature(r, body, ts, nonce) != sig {
		return ErrInvalidSignature
	}
	return nil
}

// resign gives r, which a Signer signed over body, the timestamp unix and the
// reference signature of it.
func resign(r *http.Request, body []byte, unix int64) {
	ts := strconv.FormatInt(unix, decimal)
	r.Header.Set(HeaderTimestamp, ts)
	r.Header.Set(HeaderSignature, referenceSignature(r, body, ts, r.Header.Get(HeaderNonce)))
}

// flipByte xors the byte of s at pos (modulo its length) with x.
func flipByte(s string, pos uint16, x byte) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	b[int(pos)%len(b)] ^= x
	return string(b)
}

// The parts of a signed request that mutateRequest changes, by fuzzed field.
const (
	keepRequest = iota
	flipMethod
	flipHost
	flipPath
	flipQuery
	flipBody
	flipTimestamp
	flipNonce
	flipSignature
	setEnvelope
	dropEnvelope
	repeatEnvelope
	setTarget
	requestMutations
)

// mutateRequest changes one part of a signed request as the fuzzer selects
// and returns the body to send.
func mutateRequest(r *http.Request, body []byte, field uint8, pos uint16, flip byte, raw string) []byte {
	switch field % requestMutations {
	case flipMethod:
		r.Method = flipByte(r.Method, pos, flip)
	case flipHost:
		r.Host = flipByte(r.Host, pos, flip)
	case flipPath:
		r.URL.Path = flipByte(r.URL.Path, pos, flip)
	case flipQuery:
		r.URL.RawQuery = flipByte(r.URL.RawQuery, pos, flip)
	case flipBody:
		body = []byte(flipByte(string(body), pos, flip))
	case setTarget:
		if u, err := url.ParseRequestURI(raw); err == nil {
			r.URL = u
		}
	default:
		mutateEnvelope(r.Header, field%requestMutations, pos, flip, raw)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body
}

// mutateEnvelope is mutateRequest for the headers of the signature.
func mutateEnvelope(h http.Header, field uint8, pos uint16, flip byte, raw string) {
	names := envelopeNames()
	name := names[int(pos)%len(names)]
	switch field {
	case flipTimestamp, flipNonce, flipSignature:
		name = names[field-flipTimestamp]
		h.Set(name, flipByte(h.Get(name), pos, flip))
	case setEnvelope:
		h.Set(name, raw)
	case dropEnvelope:
		h.Del(name)
	case repeatEnvelope:
		h.Add(name, raw)
	}
}

// methods lists the request methods that net/http names.
func methods() []string {
	return []string{
		http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
		http.MethodConnect, http.MethodOptions, http.MethodTrace,
	}
}

// tweakHex changes digit i of the hex string s to another hex digit.
func tweakHex(s string, i int) string {
	d := byte('0')
	if s[i] == '0' {
		d = '1'
	}
	return s[:i] + string(d) + s[i+1:]
}

func TestNewVerifier(t *testing.T) {
	t.Parallel()
	store, err := NewMemoryStore(1)
	if err != nil {
		t.Fatalf("NewMemoryStore = %v, want a store", err)
	}
	if v, err := NewVerifier(testKey(), nil); v != nil || !errors.Is(err, errNilStore) {
		t.Fatalf("nil store: NewVerifier = %v, %v, want nil, errNilStore", v, err)
	}
	if v, err := NewVerifier(secret.New(testKeyRaw[1:]), store); v != nil || !errors.Is(err, ErrShortKey) {
		t.Fatalf("short key: NewVerifier = %v, %v, want nil, ErrShortKey", v, err)
	}
	if v, err := NewVerifier(testKey(), store, WithWindow(2*time.Hour)); v != nil || !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("bad window: NewVerifier = %v, %v, want nil, ErrInvalidOption", v, err)
	}
	if v, err := NewVerifier(testKey(), store, nil); err != nil || v.window != windowSeconds*time.Second {
		t.Fatalf("nil option: NewVerifier = %v, %v, want a verifier of the default window", v, err)
	}
}

// tamperCases returns one edit per signed input of a request, each breaking
// its signature.
func tamperCases() map[string]func(r *http.Request) {
	otherNonce := strings.Repeat("ab", nonceSize)
	cases := map[string]func(r *http.Request){
		"method": func(r *http.Request) { r.Method = http.MethodDelete },
		"host":   func(r *http.Request) { r.Host = "evil.example" },
		"port":   func(r *http.Request) { r.Host = "api.example:444" },
		"path":   func(r *http.Request) { r.URL.Path = "/admin" },
		"escape": func(r *http.Request) { r.URL.RawPath = "/items%2Fx" },
		"query":  func(r *http.Request) { r.URL.RawQuery = "id=2&all=true" },
		"body":   func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{"id":2}`)) },
		"nobody": func(r *http.Request) { r.Body = http.NoBody },
		"ts+1":   func(r *http.Request) { r.Header.Set(HeaderTimestamp, strconv.Itoa(testUnix+1)) },
		"ts-1":   func(r *http.Request) { r.Header.Set(HeaderTimestamp, strconv.Itoa(testUnix-1)) },
		"nonce":  func(r *http.Request) { r.Header.Set(HeaderNonce, otherNonce) },
	}
	for i := range sigHexDigits {
		cases["sig"+strconv.Itoa(i)] = func(r *http.Request) {
			r.Header.Set(HeaderSignature, tweakHex(r.Header.Get(HeaderSignature), i))
		}
	}
	return cases
}

func TestVerifierVerifyTamper(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, v := newTestSigner(t), newTestVerifier(t)
		for name, tamper := range tamperCases() {
			r := signedRequest(t, s, http.MethodPost, "https://api.example/items/x?id=1", `{"id":1}`)
			tamper(r)
			const want = "replay: request rejected: invalid signature"
			if err := v.Verify(t.Context(), r); !errors.Is(err, ErrInvalidSignature) || err.Error() != want {
				t.Errorf("%s: err = %v, want %s", name, err, want)
			}
		}
	})
}

// TestVerifierVerifyStoreAfterMAC asks the store of no refused request, and then of the
// genuine one whose nonce a forgery carried.
func TestVerifierVerifyStoreAfterMAC(t *testing.T) {
	t.Parallel()
	s := newTestSigner(t)
	store := &stubStore{fresh: true}
	v, err := NewVerifier(testKey(), store)
	if err != nil {
		t.Fatalf(wantVerifier, err)
	}
	genuine := signedRequest(t, s, http.MethodPost, testURL, "")
	bad := genuine.Clone(t.Context())
	bad.Header.Set(HeaderSignature, tweakHex(bad.Header.Get(HeaderSignature), 0))
	stale := signedRequest(t, s, http.MethodGet, testURL, "")
	stale.Header.Set(HeaderTimestamp, "1")
	bare := newRequest(t, http.MethodGet, testURL, "")
	stale.Body, bare.Body = errBody{}, errBody{}
	for name, tc := range map[string]struct {
		req     *http.Request
		wantErr error
	}{
		"bad signature":   {bad, ErrInvalidSignature},
		"stale timestamp": {stale, ErrTimestampSkew},
		"no headers":      {bare, ErrMissingHeaders},
	} {
		if err = v.Verify(t.Context(), tc.req); !errors.Is(err, tc.wantErr) || store.calls.Load() != 0 {
			t.Fatalf("%s: err = %v, store calls %d; want %v, 0", name, err, store.calls.Load(), tc.wantErr)
		}
	}
	if err = v.Verify(t.Context(), genuine); err != nil {
		t.Fatalf("Verify(genuine) = %v, want nil", err)
	}
	if store.calls.Load() != 1 {
		t.Fatalf("store calls = %d, want 1", store.calls.Load())
	}
}

// TestVerifierVerifyStoreErrors returns the failure of the store, asked once, and no
// rejection, whatever the store says of the nonce beside it, to a caller that gave up.
func TestVerifierVerifyStoreErrors(t *testing.T) {
	t.Parallel()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, fresh := range []bool{false, true} {
		store := &stubStore{err: errBoom, fresh: fresh}
		v, err := NewVerifier(testKey(), store)
		if err != nil {
			t.Fatalf(wantVerifier, err)
		}
		err = v.Verify(canceled, signedRequest(t, newTestSigner(t), http.MethodGet, testURL, ""))
		if n := store.calls.Load(); err == nil || !errors.Is(err, errBoom) || errors.Is(err, ErrRejected) || n != 1 ||
			err.Error() != "replay: nonce store: "+errBoom.Error() {
			t.Fatalf("store error beside fresh %t: err = %v after %d calls, want the store error after 1, no rejection",
				fresh, err, n)
		}
	}
}

// TestVerifierVerifyKeepsTheRequest signs a request twice, then verifies it: all of it
// stays but the three headers, new at each signing, and the Body, which reads the same.
func TestVerifierVerifyKeepsTheRequest(t *testing.T) {
	t.Parallel()
	s, v := newTestSigner(t), newTestVerifier(t)
	r := newRequest(t, http.MethodGet, "https://api.example", oneByte)
	r.Method, r.Host, r.ContentLength, r.TransferEncoding = "", "API.Example", -1, []string{"chunked"}
	r.Trailer = http.Header{"X-Sum": nil}
	rest := func() *http.Request {
		c := r.Clone(t.Context())
		for _, name := range envelopeNames() {
			c.Header.Del(name)
		}
		c.Body, c.GetBody = nil, nil
		return c
	}
	before, nonces := rest(), map[string]bool{}
	for i, step := range []func(context.Context, *http.Request) error{s.Sign, s.Sign, v.Verify} {
		err := step(t.Context(), r)
		if after := rest(); err != nil || r.GetBody == nil || !reflect.DeepEqual(after, before) {
			t.Fatalf("step %d = %v and leaves %+v, want nil and %+v", i, err, after, before)
		}
		for _, name := range envelopeNames() {
			if got := r.Header.Values(name); len(got) != 1 {
				t.Fatalf("step %d leaves %s = %q, want one value", i, name, got)
			}
		}
		nonces[r.Header.Get(HeaderNonce)] = true
	}
	if len(nonces) != 2 {
		t.Fatalf("nonces of two signings = %v, want two", nonces)
	}
}

// TestVerifierVerifyRetention refuses a request signed more than a window ahead, and
// keeps the nonce of one signed a window ahead up to its last admitted nanosecond,
// T+2w+1s-1ns: at T+2w+1s a fresh request takes its place in a store of one.
func TestVerifierVerifyRetention(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const w = 10 * time.Second
		s := newTestSigner(t)
		v, err := NewVerifier(testKey(), newTestStore(t, 1), WithWindow(w))
		if err != nil {
			t.Fatalf(wantVerifier, err)
		}
		r := signedRequest(t, s, http.MethodGet, testURL, "")
		for _, ahead := range []int64{int64(w/time.Second) + 1, 1 << 55} {
			resign(r, nil, testUnix+ahead)
			if err = v.Verify(t.Context(), r); !errors.Is(err, ErrTimestampSkew) {
				t.Fatalf("Verify(clock ahead by %ds) = %v, want ErrTimestampSkew", ahead, err)
			}
		}
		resign(r, nil, testUnix+int64(w/time.Second))
		if err = v.Verify(t.Context(), r); err != nil {
			t.Fatalf("Verify(clock ahead by the window) = %v, want nil", err)
		}
		time.Sleep(2*w + time.Second - time.Nanosecond)
		if err = v.Verify(t.Context(), r); !errors.Is(err, ErrNonceReplayed) {
			t.Fatalf("replay at T+2w+1s-1ns: err = %v, want ErrNonceReplayed", err)
		}
		time.Sleep(time.Nanosecond)
		if err = v.Verify(t.Context(), r); !errors.Is(err, ErrTimestampSkew) {
			t.Fatalf("replay at T+2w+1s: err = %v, want ErrTimestampSkew", err)
		}
		if err = v.Verify(t.Context(), signedRequest(t, s, http.MethodGet, testURL, "")); err != nil {
			t.Fatalf("README: \"twice the window plus one second, the longest a nonce stays live\": fresh "+
				"request at T+2w+1s with a store of one: Verify = %v, want nil", err)
		}
	})
}

// slowStore is a NonceStore that answers after a second.
type slowStore struct{ NonceStore }

func (s slowStore) Seen(ctx context.Context, nonce string, expires time.Time) (bool, error) {
	time.Sleep(time.Second)
	fresh, err := s.NonceStore.Seen(ctx, nonce, expires)
	if err != nil {
		return false, fmt.Errorf("slow store: %w", err)
	}
	return fresh, nil
}

// TestVerifierVerifyLateReplay replays a verified request half a second before its
// nonce's record expires, its body or the answer of the store coming half a second
// after: the window, checked again, refuses it.
func TestVerifierVerifyLateReplay(t *testing.T) {
	t.Parallel()
	const w = time.Minute
	late := io.MultiReader(stall(func() { time.Sleep(time.Second) }), strings.NewReader(oneByte))
	for name, tc := range map[string]struct {
		store NonceStore
		body  io.Reader
	}{
		"body":  {newTestStore(t, 1), late},
		"store": {slowStore{newTestStore(t, 1)}, strings.NewReader(oneByte)},
	} {
		synctest.Test(t, func(t *testing.T) {
			v, err := NewVerifier(testKey(), tc.store, WithWindow(w))
			if err != nil {
				t.Fatalf(wantVerifier, err)
			}
			r, first := signedRequest(t, newTestSigner(t), http.MethodPost, testURL, oneByte), time.Now()
			if err = v.Verify(t.Context(), r); err != nil {
				t.Fatalf("Verify = %v, want nil", err)
			}
			time.Sleep(time.Until(first.Add(w + time.Second/2)))
			r.Body = io.NopCloser(tc.body)
			if err = v.Verify(t.Context(), r); !errors.Is(err, ErrTimestampSkew) {
				t.Errorf("Verify godoc: \"records the nonce and checks the window again\"; ErrTimestampSkew "+
					"godoc: \"reports a timestamp outside the window\": replay whose %s comes after its nonce's "+
					"record expires: Verify = %v, want ErrTimestampSkew", name, err)
			}
		})
	}
}

// TestCameWithBody decides which requests to verify have a body as the package comment
// states: none with a nil Body or http.NoBody, nor a server request whose ContentLength
// is 0.
func TestCameWithBody(t *testing.T) {
	t.Parallel()
	server := func(body io.Reader) *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/p", body)
	}
	for _, tc := range []struct {
		name string
		r    *http.Request
		want bool
	}{
		{"client, nil Body", &http.Request{}, false},
		{"client, http.NoBody", &http.Request{Body: http.NoBody}, false},
		{"client, Body of unknown length", &http.Request{Body: io.NopCloser(strings.NewReader(oneByte))}, true},
		{"server, ContentLength 0", server(strings.NewReader("")), false},
		{"server, unknown length", server(iotest.OneByteReader(strings.NewReader(oneByte))), true},
	} {
		if got := cameWithBody(tc.r); got != tc.want {
			t.Errorf("%s (RequestURI %q, ContentLength %d): cameWithBody = %t, want %t", tc.name, tc.r.RequestURI,
				tc.r.ContentLength, got, tc.want)
		}
	}
}

func TestReadEnvelope(t *testing.T) {
	t.Parallel()
	ts, nonce, sig := strconv.Itoa(testUnix), strings.Repeat("0a", nonceSize), strings.Repeat("f1", sha256.Size)
	valid := func() http.Header {
		return http.Header{HeaderTimestamp: {ts}, HeaderNonce: {nonce}, HeaderSignature: {sig}}
	}
	env, err := readEnvelope(valid())
	if err != nil || env != (envelope{nonce: nonce, signature: sig, unix: testUnix}) {
		t.Fatalf("readEnvelope = %+v, %v, want the three values", env, err)
	}
	cases := map[string]struct {
		edit    func(h http.Header)
		wantErr error
	}{
		"no timestamp": {func(h http.Header) { h.Del(HeaderTimestamp) }, ErrMissingHeaders},
		"no nonce":     {func(h http.Header) { h.Del(HeaderNonce) }, ErrMissingHeaders},
		"no signature": {func(h http.Header) {
			h.Add(HeaderNonce, nonce)
			h.Del(HeaderSignature)
		}, ErrMissingHeaders},
		"empty list":      {func(h http.Header) { h[HeaderNonce] = []string{} }, ErrMissingHeaders},
		"two timestamps":  {func(h http.Header) { h.Add(HeaderTimestamp, ts) }, ErrMalformedHeaders},
		"two nonces":      {func(h http.Header) { h.Add(HeaderNonce, nonce) }, ErrMalformedHeaders},
		"two signatures":  {func(h http.Header) { h.Add(HeaderSignature, sig) }, ErrMalformedHeaders},
		"empty timestamp": {func(h http.Header) { h.Set(HeaderTimestamp, "") }, ErrMalformedHeaders},
		"short nonce":     {func(h http.Header) { h.Set(HeaderNonce, nonce[2:]) }, ErrMalformedHeaders},
		"long nonce":      {func(h http.Header) { h.Set(HeaderNonce, nonce+"00") }, ErrMalformedHeaders},
		"short signature": {func(h http.Header) { h.Set(HeaderSignature, sig[1:]) }, ErrMalformedHeaders},
	}
	for name, tc := range cases {
		h := valid()
		tc.edit(h)
		if _, err := readEnvelope(h); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.wantErr)
		}
	}
	for c := range 1 << 8 {
		b := string([]byte{byte(c)})
		for header, value := range map[string]string{
			HeaderTimestamp: b + ts, HeaderNonce: b + nonce[1:], HeaderSignature: sig[1:] + b,
		} {
			h := valid()
			h.Set(header, value)
			_, want := referenceEnvelope(h)
			if _, err := readEnvelope(h); !errors.Is(err, want) {
				t.Errorf("%s %q: err = %v, want %v", header, value, err, want)
			}
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]int64{
		"0": 0, "2": 2, strconv.Itoa(testUnix): testUnix, "9223372036854775807": math.MaxInt64,
	} {
		if got, ok := parseTimestamp(s); !ok || got != want {
			t.Errorf("parseTimestamp(%q) = %d, %t, want %d, true", s, got, ok, want)
		}
	}
	for _, s := range []string{
		"", "+1", "-1", "-0", "00", "01700000000", " 1", "1 ", "1e3", "0x10", "1_0",
		"9223372036854775808", "-9223372036854775808",
	} {
		if got, ok := parseTimestamp(s); ok || got != 0 {
			t.Errorf("parseTimestamp(%q) = %d, %t, want 0, false", s, got, ok)
		}
	}
}

func TestBodyDigest(t *testing.T) {
	t.Parallel()
	s, v := newTestSigner(t), newTestVerifier(t)
	atLimit := strings.Repeat("a", mib)
	r := signedRequest(t, s, http.MethodPost, testURL, atLimit)
	if err := v.Verify(t.Context(), r); err != nil {
		t.Fatalf("Verify(body at the limit) = %v, want nil", err)
	}
	if restored, err := io.ReadAll(r.Body); err != nil || string(restored) != atLimit {
		t.Fatalf("restored body of %d bytes, %v, want the %d bytes read", len(restored), err, len(atLimit))
	}
	for body, want := range map[io.ReadCloser]error{
		io.NopCloser(strings.NewReader(atLimit + "a")): errBodyOverLimit, errBody{}: errBoom,
	} {
		r.Body = body
		if err := v.Verify(t.Context(), r); !errors.Is(err, ErrInvalidBody) || !errors.Is(err, want) || r.Body != body {
			t.Errorf("Verify = %v and leaves the body %T, want ErrInvalidBody wrapping %v and the %T it had", err,
				r.Body, want, body)
		}
	}
}

// echoBody is the body echoX expects.
const echoBody = "x"

// echoX is a handler that expects the body echoBody, answers ok and records
// that it ran.
func echoX(t *testing.T, called *bool) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*called = true
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != echoBody {
			t.Errorf("handler body = %q, %v, want %s", b, err, echoBody)
		}
		if _, err := io.WriteString(w, "ok"); err != nil {
			t.Errorf("WriteString = %v, want nil", err)
		}
	})
}

func TestVerifierMiddleware(t *testing.T) {
	t.Parallel()
	s := newTestSigner(t)
	sign := func(edit func(r *http.Request)) *http.Request {
		r := signedRequest(t, s, http.MethodPost, testURL, echoBody)
		edit(r)
		return r
	}
	memory := func() NonceStore { return newTestStore(t, storeCapacity) }
	type row struct {
		name   string
		store  NonceStore
		req    *http.Request
		status int
	}
	bare := methods()
	missing := make([]row, len(bare))
	for i, method := range bare {
		missing[i] = row{"missing", memory(), newRequest(t, method, testURL, ""), http.StatusUnauthorized}
	}
	cases := slices.Concat(missing, []row{
		{"valid", memory(), sign(func(r *http.Request) { r.ContentLength = -1 }), http.StatusOK},
		{"malformed", memory(), sign(func(r *http.Request) { r.Header.Set(HeaderNonce, "x") }),
			http.StatusUnauthorized},
		{"skew", memory(), sign(func(r *http.Request) { r.Header.Set(HeaderTimestamp, "1") }), http.StatusUnauthorized},
		{"body", memory(), sign(func(r *http.Request) { r.Body = errBody{} }), http.StatusUnauthorized},
		{"signature", memory(), sign(func(r *http.Request) { r.Method = http.MethodPut }), http.StatusUnauthorized},
		{"replayed", &stubStore{}, sign(func(*http.Request) {}), http.StatusUnauthorized},
		{"full", &stubStore{err: ErrStoreFull}, sign(func(*http.Request) {}), http.StatusServiceUnavailable},
		{"store", &stubStore{err: errStoreDown}, sign(func(*http.Request) {}), http.StatusServiceUnavailable},
	})
	answers := map[int]struct{ body, challenge, retry string }{
		http.StatusOK:                 {"ok", "", ""},
		http.StatusUnauthorized:       {"unauthorized\n", "X-Auth-Signature", ""},
		http.StatusServiceUnavailable: {"service unavailable\n", "", "1"},
	}
	for _, tc := range cases {
		v, err := NewVerifier(testKey(), tc.store)
		if err != nil {
			t.Fatalf(wantVerifier, err)
		}
		called := false
		h := v.Middleware(echoX(t, &called))
		rec, body := httptest.NewRecorder(), tc.req.Body
		h.ServeHTTP(rec, tc.req)
		if tc.req.Body != body {
			t.Errorf("%s: Middleware replaced the Body of the caller's request, want it kept", tc.name)
		}
		want := answers[tc.status]
		if rec.Code != tc.status || rec.Body.String() != want.body || called != (tc.status == http.StatusOK) ||
			rec.Header().Get("WWW-Authenticate") != want.challenge || rec.Header().Get("Retry-After") != want.retry {
			t.Errorf("%s: %d %q, WWW-Authenticate %q, Retry-After %q, next called %t; want %d %q, %q, %q, %t",
				tc.name, rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate"),
				rec.Header().Get("Retry-After"), called, tc.status, want.body, want.challenge, want.retry,
				tc.status == http.StatusOK)
		}
	}
}

// bodilessServerRequest returns a signed server request without a body whose Body,
// as the one an HTTP/2 server gives, is not http.NoBody.
func bodilessServerRequest(t *testing.T, s *Signer) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testURL, strings.NewReader(""))
	r.Header = signedRequest(t, s, http.MethodGet, testURL, "").Header
	return r
}

// delivery is what a handler behind Middleware received.
type delivery struct {
	outer, served *http.Request
	body          string
}

// middlewareServer starts a TLS server, HTTP/2 when h2, that passes each request
// through the Middleware of a verifier and reports what next got.
func middlewareServer(t *testing.T, h2 bool) (*httptest.Server, *Signer, <-chan delivery) {
	t.Helper()
	s, v := newTestSigner(t), newTestVerifier(t)
	got := make(chan delivery, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, outer *http.Request) {
		v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, served *http.Request) {
			b, err := io.ReadAll(served.Body)
			if err != nil {
				t.Errorf("ReadAll = %v, want nil", err)
			}
			got <- delivery{outer: outer, served: served, body: string(b)}
		})).ServeHTTP(w, outer)
	}))
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, s, got
}

// statusOf returns the status srv answers r with, over the protocol it enables.
func statusOf(t *testing.T, srv *httptest.Server, r *http.Request) int {
	t.Helper()
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatalf("Do = %v, want an answer", err)
	}
	if err = resp.Body.Close(); err != nil || (resp.ProtoMajor == 2) != srv.EnableHTTP2 {
		t.Fatalf("HTTP/2 %t: %s, close %v; want the protocol asked", srv.EnableHTTP2, resp.Proto, err)
	}
	return resp.StatusCode
}

// TestVerifierMiddlewareServerRequests sends signed requests through HTTP/1.1 and
// HTTP/2 servers: next gets a bodiless request itself, whatever Body the server gives
// it, but not again, and a copy of a request with a body, carrying the body.
func TestVerifierMiddlewareServerRequests(t *testing.T) {
	t.Parallel()
	for _, h2 := range []bool{false, true} {
		srv, s, got := middlewareServer(t, h2)
		for _, body := range []string{oneByte, `{"id":7}`, ""} {
			r := signedRequest(t, s, http.MethodPost, srv.URL+"/a%2Fb/../c?x=%2F+%20", body)
			if status := statusOf(t, srv, r); status != http.StatusOK {
				t.Fatalf("HTTP/2 %t: request of the body %q = %d, want 200", h2, body, status)
			}
			if d := <-got; (d.served == d.outer) != (body == "") || d.body != body {
				t.Errorf("Middleware godoc: \"passes next each request v verifies, a copy with the body restored "+
					"when it has one\": HTTP/2 %t, body %q: next got the request itself %t (Body %T, length %d) "+
					"and the body %q; want itself only without a body", h2, body, d.served == d.outer,
					d.outer.Body, d.outer.ContentLength, d.body)
			}
		}
		again := signedRequest(t, s, http.MethodPost, srv.URL, "")
		statuses := []int{statusOf(t, srv, again), statusOf(t, srv, again)}
		if !slices.Equal(statuses, []int{http.StatusOK, http.StatusUnauthorized}) {
			t.Fatalf("HTTP/2 %t: one signed request sent twice = %v, want [200 401]", h2, statuses)
		}
	}
}

// TestVerifierMiddlewareTrailer passes next the trailer that net/http, when no header
// announced it, sets on the request it serves once its body ends.
func TestVerifierMiddlewareTrailer(t *testing.T) {
	t.Parallel()
	r := signedRequest(t, newTestSigner(t), http.MethodPost, testURL, oneByte)
	trailer := http.Header{"X-Sum": {oneByte}}
	r.Body = io.NopCloser(io.MultiReader(r.Body, stall(func() { r.Trailer = trailer })))
	var got http.Header
	newTestVerifier(t).Middleware(http.HandlerFunc(func(_ http.ResponseWriter, served *http.Request) {
		got = served.Trailer
	})).ServeHTTP(httptest.NewRecorder(), r)
	if got.Get("X-Sum") != oneByte {
		t.Fatalf("next got the trailer %v, want %v", got, trailer)
	}
}

// TestVerifierVerifyPassesTheContext hands the store the nonce and the context Verify
// gets, and Middleware the context of the request.
func TestVerifierVerifyPassesTheContext(t *testing.T) {
	t.Parallel()
	store := &ctxStore{}
	v, err := NewVerifier(testKey(), store)
	if err != nil {
		t.Fatalf(wantVerifier, err)
	}
	s := newTestSigner(t)
	ctx := context.WithValue(t.Context(), ctxKey{}, "verify")
	if err := v.Verify(ctx, signedRequest(t, s, http.MethodGet, testURL, "")); err != nil || store.got != "verify" {
		t.Fatalf("Verify = %v with the store given the mark %v, want the caller's context", err, store.got)
	}
	r := signedRequest(t, s, http.MethodGet, testURL, "")
	r = r.WithContext(context.WithValue(t.Context(), ctxKey{}, "middleware"))
	v.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
	if store.got != "middleware" || store.nonce != r.Header.Get(HeaderNonce) {
		t.Fatalf("Middleware gave the store the mark %v and the nonce %s, want those of the request %v", store.got,
			store.nonce, r.Header)
	}
}

func ExampleNewVerifier() {
	const capacity = 8192
	key := secret.New("an example key of at least 32 bytes")
	store, err := NewMemoryStore(capacity)
	if err != nil {
		fmt.Println(err)
		return
	}
	verifier, err := NewVerifier(key, store, WithWindow(time.Minute))
	if err != nil {
		fmt.Println(err)
		return
	}
	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", http.NoBody))
	fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate"), strings.TrimSpace(rec.Body.String()))
	// Output: 401 X-Auth-Signature unauthorized
}

// signUnderLimit signs r, which has the body given, as the reference does, and reports
// false when Sign refuses a body over 1 MiB as it must.
func signUnderLimit(t *testing.T, r *http.Request, body []byte) bool {
	t.Helper()
	err := newTestSigner(t).Sign(t.Context(), r)
	if len(body) > mib {
		if !errors.Is(err, errBodyTooLarge) {
			t.Fatalf("Sign of %d bytes = %v, want errBodyTooLarge", len(body), err)
		}
		return false
	}
	want := referenceSignature(r, body, strconv.Itoa(testUnix), r.Header.Get(HeaderNonce))
	if got := r.Header.Get(HeaderSignature); err != nil || got != want {
		t.Fatalf("Sign = %v and the signature %s, want nil and %s as the reference", err, got, want)
	}
	return true
}

// Seeds of FuzzVerifierVerify: a skew, a position and the bit that flips the
// case of an ASCII letter.
const (
	seedSkew = 7
	seedPos  = 3
	caseBit  = 0x20
)

// overLimitNonce is the nonce FuzzVerifierVerify gives a request whose body Sign
// refuses, so that Verify meets that body behind a valid envelope.
const overLimitNonce = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"

// sentAsIs reports whether a server reads host as it is, written by net/http behind a
// letter, so that net/http cuts no IPv6 zone and writes an empty host too.
func sentAsIs(host string) bool {
	behind := "a" + host
	sent, ok := wireHost(behind)
	return ok && sent == behind
}

// signsHost reports whether host reaches a verifier: Sign must refuse with
// ErrInvalidHost, setting no header, each host that is not sentAsIs.
func signsHost(t *testing.T, host string) bool {
	t.Helper()
	if sentAsIs(host) {
		return true
	}
	r := &http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Path: "/"}}
	if err := newTestSigner(t).Sign(t.Context(), r); !errors.Is(err, ErrInvalidHost) || r.Header != nil {
		t.Fatalf("Sign(host %q) = %v, header %v; want ErrInvalidHost and none: net/http alters it", host, err,
			r.Header)
	}
	return false
}

func FuzzVerifierVerify(f *testing.F) {
	addVerifierSeeds(f)
	f.Fuzz(func(t *testing.T, method, host, path, query string, body []byte, skew int32,
		field uint8, pos uint16, flip byte, raw string,
	) {
		if !signsHost(t, host) {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			r := &http.Request{
				Method: method, Host: host, URL: &url.URL{Path: path, RawQuery: query},
				Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)),
			}
			if !signUnderLimit(t, r, body) {
				r.Header.Set(HeaderNonce, overLimitNonce)
			}
			resign(r, body, testUnix+int64(skew))
			body = mutateRequest(r, body, field, pos, flip, raw)
			want := referenceVerify(time.Now(), r, body)
			v := newTestVerifier(t)
			got := v.Verify(t.Context(), r)
			if !errors.Is(got, want) {
				t.Fatalf("Verify = %v, want %v as the reference", got, want)
			}
			if again := v.Verify(t.Context(), r); got == nil && !errors.Is(again, ErrNonceReplayed) {
				t.Fatalf("second Verify = %v, want ErrNonceReplayed", again)
			}
			left, err := io.ReadAll(r.Body)
			if !errors.Is(got, ErrInvalidBody) && (err != nil || !bytes.Equal(left, body)) {
				t.Fatalf("body after Verify = %q, %v, want %q", left, err, body)
			}
		})
	})
}

// addVerifierSeeds adds to FuzzVerifierVerify valid, long and skewed requests, a body
// over the limit, each mutation, the edge envelope values, the signed target behind two
// schemes and two hosts that Sign refuses: net/http sends one empty and cuts the other.
func addVerifierSeeds(f *testing.F) {
	f.Helper()
	long := strings.Repeat("l", sigHexDigits)
	f.Add(http.MethodGet, "api.example", "/v1/items", "a=", []byte(nil),
		int32(0), uint8(0), uint16(0), byte(0), "")
	f.Add(http.MethodGet, long+"=", "/"+long, " \x01\xff"+long+"/", []byte(nil),
		int32(0), uint8(0), uint16(0), byte(0), "")
	f.Add(http.MethodPost, "API.example:8443", "/a b", "x=%2F", []byte(`{"a":1}`),
		int32(-windowSeconds), uint8(0), uint16(0), byte(0), "")
	f.Add(http.MethodPut, "h", "/p", "", []byte("body"),
		int32(windowSeconds+1), uint8(0), uint16(0), byte(0), "")
	f.Add(http.MethodPut, "h", "/p", "", bytes.Repeat([]byte("b"), mib+1),
		int32(0), uint8(0), uint16(0), byte(0), "")
	for field := range uint8(requestMutations) {
		f.Add(methods()[int(field)%len(methods())], "api.example", "/p", "q", []byte("b"), int32(seedSkew), field,
			uint16(seedPos), byte(caseBit), "+1700000007")
	}
	for _, raw := range []string{
		"01700000000", "-1", "9223372036854775808", strings.Repeat("A", 2*nonceSize), strings.Repeat("0", sigHexDigits),
	} {
		f.Add("", "", "", "", []byte(nil), int32(0), uint8(setEnvelope), uint16(0), byte(0), raw)
	}
	f.Add(http.MethodGet, "api.example", "/p", "q", []byte(nil), int32(0), uint8(setTarget), uint16(0), byte(0),
		"a:b:/p?q")
	for _, host := range []string{" ", "[%.\u06a6.]"} {
		f.Add("0", host, "0", "0", []byte("0"), int32(seedSkew), uint8(0), uint16(seedPos), byte(caseBit), "0")
	}
}

func BenchmarkVerifierVerify(b *testing.B) {
	s := newTestSigner(b)
	store := &stubStore{fresh: true}
	v, err := NewVerifier(testKey(), store)
	if err != nil {
		b.Fatalf(wantVerifier, err)
	}
	for _, bc := range []struct{ name, body string }{{"no body", ""}, {"4 KiB body", body4KiB()}} {
		r := signedRequest(b, s, http.MethodPost, "https://api.example/v1/items?page=2", bc.body)
		b.Run(bc.name, func(b *testing.B) {
			if err := v.Verify(b.Context(), r); err != nil {
				b.Fatalf("Verify = %v, want nil", err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := v.Verify(b.Context(), r); err != nil {
					b.Fatalf("Verify = %v, want nil", err)
				}
			}
		})
	}
	if store.calls.Load() == 0 {
		b.Fatal("Verify recorded no nonce, want every verified nonce recorded")
	}
}

// BenchmarkVerifierVerifyReplayedParallel verifies one recorded request on
// every goroutine, all sharing the Verifier's MAC pool and memory store.
func BenchmarkVerifierVerifyReplayedParallel(b *testing.B) {
	v := newTestVerifier(b)
	r := signedRequest(b, newTestSigner(b), http.MethodGet, "https://api.example/v1/items?page=2", "")
	if err := v.Verify(b.Context(), r); err != nil {
		b.Fatalf("Verify = %v, want nil", err)
	}
	if err := v.Verify(b.Context(), r); !errors.Is(err, ErrNonceReplayed) {
		b.Fatalf("Verify(replay) = %v, want ErrNonceReplayed", err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := v.Verify(b.Context(), r); !errors.Is(err, ErrNonceReplayed) {
				b.Errorf("Verify(replay) = %v, want ErrNonceReplayed", err)
				return
			}
		}
	})
}

// freshPair returns a signer and a verifier of testKey on the real clock,
// the verifier recording into a store that finds every nonce fresh.
func freshPair(tb testing.TB) (*Signer, *Verifier) {
	tb.Helper()
	v, err := NewVerifier(testKey(), &stubStore{fresh: true})
	if err != nil {
		tb.Fatalf(wantVerifier, err)
	}
	return newTestSigner(tb), v
}

// rewindable gives r a body of data and returns the function that rewinds it, so
// that every run of an allocation test reads the same body.
func rewindable(r *http.Request, data []byte) func() {
	rd := bytes.NewReader(data)
	rc := io.NopCloser(rd)
	return func() {
		rd.Reset(data)
		r.Body = rc
	}
}

// verifyBodyAllocs counts what Verify allocates for a body, the bytes read and the
// reader and closer that restore them; a bodiless request takes none.
const verifyBodyAllocs = 3

// TestVerifierVerifyAllocs verifies signed requests, with and without a body, the
// bodiless server request and a forged one included, with the MAC state from the pool.
func TestVerifierVerifyAllocs(t *testing.T) {
	s, v := freshPair(t)
	body, forged := body4KiB(), signedRequest(t, s, http.MethodGet, testURL, "")
	withBody := signedRequest(t, s, http.MethodPost, testURL, body)
	forged.Method = http.MethodDelete
	for _, tc := range []struct {
		r      *http.Request
		rewind func()
		allocs float64
		want   error
	}{
		{signedRequest(t, s, http.MethodGet, testURL, ""), func() {}, 0, nil},
		{bodilessServerRequest(t, s), func() {}, 0, nil},
		{forged, func() {}, 0, ErrInvalidSignature},
		{withBody, rewindable(withBody, []byte(body)), verifyBodyAllocs, nil},
	} {
		assertAllocs(t, tc.allocs, func() {
			tc.rewind()
			if err := v.Verify(t.Context(), tc.r); !errors.Is(err, tc.want) {
				t.Fatalf("Verify(%s request) = %v, want %v", tc.r.Method, err, tc.want)
			}
		})
	}
}

// TestVerifierMiddlewareAllocs admits signed requests: bodiless ones, client and
// server, served themselves without an allocation, and one with a body with its
// copy of the request on top of the allocations of Verify.
func TestVerifierMiddlewareAllocs(t *testing.T) {
	s, v := freshPair(t)
	admitted := false
	h := v.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { admitted = true }))
	w := httptest.NewRecorder()
	body := body4KiB()
	withBody := signedRequest(t, s, http.MethodPost, testURL, body)
	for _, tc := range []struct {
		r      *http.Request
		rewind func()
		allocs float64
	}{
		{signedRequest(t, s, http.MethodGet, testURL, ""), func() {}, 0},
		{bodilessServerRequest(t, s), func() {}, 0},
		{withBody, rewindable(withBody, []byte(body)), verifyBodyAllocs + 1},
	} {
		assertAllocs(t, tc.allocs, func() {
			tc.rewind()
			admitted = false
			h.ServeHTTP(w, tc.r)
			if !admitted {
				t.Fatalf("Middleware(%s request) = %d, want the request admitted", tc.r.Method, w.Code)
			}
		})
	}
}

func BenchmarkVerifierMiddleware(b *testing.B) {
	s, v := freshPair(b)
	r := signedRequest(b, s, http.MethodGet, testURL, "")
	var admitted atomic.Int64
	h := v.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { admitted.Add(1) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if admitted.Load() != 1 {
		b.Fatalf("Middleware = %d, want the request admitted", w.Code)
	}
	b.Run("no body", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			h.ServeHTTP(w, r)
		}
	})
	b.Run("no body parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			pw := httptest.NewRecorder()
			for pb.Next() {
				h.ServeHTTP(pw, r)
			}
		})
	})
}
