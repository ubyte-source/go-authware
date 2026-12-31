package replay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/cred"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// Literals of the signer tests: the requests signed at once and a body.
const (
	signings    = 1000
	testPayload = "payload"
)

// TestNewSigner refuses a key under 32 bytes, and signs with all of a longer one.
func TestNewSigner(t *testing.T) {
	t.Parallel()
	const short = "replay: invalid config: key shorter than 32 bytes"
	for _, key := range []secret.Value{secret.New(testKeyRaw[1:]), {}} {
		if s, err := NewSigner(key); s != nil || !errors.Is(err, ErrShortKey) || err.Error() != short {
			t.Fatalf("NewSigner(%d-byte key) = %v, %v, want nil, %s", key.Len(), s, err, short)
		}
	}
	for _, tc := range []struct {
		signing, verifying string
		want               error
	}{
		{testKeyRaw, testKeyRaw, nil},
		{testKeyRaw + "=", testKeyRaw, ErrInvalidSignature},
		{hex.EncodeToString([]byte(testKeyRaw)), testKeyRaw, ErrInvalidSignature},
		{testKeyRaw + testKeyRaw + "=", testKeyRaw + testKeyRaw, ErrInvalidSignature},
	} {
		s, err := NewSigner(secret.New(tc.signing))
		if err != nil {
			t.Fatalf("NewSigner(%d-byte key) = %v, want a signer", len(tc.signing), err)
		}
		v, err := NewVerifier(secret.New(tc.verifying), newTestStore(t, 1))
		if err != nil {
			t.Fatalf(wantVerifier, err)
		}
		if err = v.Verify(t.Context(), signedRequest(t, s, http.MethodGet, testURL, "")); !errors.Is(err, tc.want) {
			t.Fatalf("Verify under %d bytes of a %d-byte key = %v, want %v", len(tc.verifying), len(tc.signing), err,
				tc.want)
		}
	}
}

// TestSignerSignMatchesTheReference signs as the reference does, with the second in
// which the body ends, here by a nanosecond, as the timestamp, and keeps the host.
func TestSignerSignMatchesTheReference(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ method, target, body string }{
		{http.MethodPost, "https://api.example./v1/./items?b=2&a=1", ""},
		{http.MethodPut, "http://[fe80::1%25en%2531]:8080/p", oneByte},
		{http.MethodGet, "https://API.Example:443/a%20b/c/?x=%2F", `{"a":1}`},
	} {
		synctest.Test(t, func(t *testing.T) {
			r := newRequest(t, tc.method, tc.target, "")
			late := stall(func() { time.Sleep(2*time.Second - time.Nanosecond) })
			r.Body = io.NopCloser(io.MultiReader(late, strings.NewReader(tc.body)))
			if err := newTestSigner(t).Sign(t.Context(), r); err != nil {
				t.Fatalf("Sign = %v, want nil", err)
			}
			names, ts := envelopeNames(), strconv.Itoa(testUnix+1)
			want := referenceSignature(r, []byte(tc.body), ts, r.Header.Get(names[1]))
			if r.Header.Get(names[0]) != ts || r.Header.Get(names[2]) != want || r.Host != r.URL.Host {
				t.Errorf("%s %s: headers %v and host %s, want the timestamp %s, the signature %s and the host kept",
					tc.method, tc.target, r.Header, r.Host, ts, want)
			}
		})
	}
}

// TestSignerSignNonce signs each request with the next 16 bytes of crypto/rand, in
// lowercase hex, as its nonce.
func TestSignerSignNonce(t *testing.T) {
	source := rand.Reader
	t.Cleanup(func() { rand.Reader = source })
	var drawn bytes.Buffer
	rand.Reader = io.TeeReader(source, &drawn)
	s := newTestSigner(t)
	for range 2 {
		got := signedRequest(t, s, http.MethodGet, testURL, "").Header.Get(HeaderNonce)
		if want := hex.EncodeToString(drawn.Next(nonceSize)); got != want || drawn.Len() != 0 {
			t.Fatalf("nonce = %q with %d bytes more drawn, want %q, the 16 bytes that crypto/rand gives", got,
				drawn.Len(), want)
		}
	}
}

// TestSignerSignConcurrent signs at once requests that differ in path and body: each
// passes the middleware of one verifier.
func TestSignerSignConcurrent(t *testing.T) {
	t.Parallel()
	s := newTestSigner(t)
	h := newTestVerifier(t).Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	var wg sync.WaitGroup
	for i := range signings {
		n := strconv.Itoa(i)
		r := newRequest(t, http.MethodPost, testURL+n, n)
		wg.Go(func() {
			err, w := s.Sign(t.Context(), r), httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if err != nil || w.Code != http.StatusNoContent {
				t.Errorf("Sign of request %s = %v, then %d, want nil and 204", n, err, w.Code)
			}
		})
	}
	wg.Wait()
}

// TestSignerSignHeaderSlices adds a value to each signed header in turn:
// every header keeps its own values.
func TestSignerSignHeaderSlices(t *testing.T) {
	t.Parallel()
	r := signedRequest(t, newTestSigner(t), http.MethodGet, testURL, "")
	signed := r.Header.Clone()
	names := []string{HeaderTimestamp, HeaderNonce, HeaderSignature}
	for _, name := range names {
		r.Header.Add(name, oneByte)
	}
	for _, name := range names {
		if got, want := r.Header.Values(name), signed.Get(name); len(got) != 2 || got[0] != want || got[1] != oneByte {
			t.Errorf("%s after an Add to each header = %q, want [%s x]", name, got, want)
		}
	}
}

// TestSignerSignRefusesAHostNetHTTPAlters pins that Sign refuses, before it changes the
// request, a host, or else a URL host, that net/http would send empty or in punycode,
// even where it cuts that with the zone, and an Opaque authority that is not ASCII.
func TestSignerSignRefusesAHostNetHTTPAlters(t *testing.T) {
	t.Parallel()
	const valid = "h.example"
	s := newTestSigner(t)
	signed := signedRequest(t, s, http.MethodGet, testURL, "").Header
	refuses := func(r *http.Request) {
		t.Helper()
		r.Header, r.Body = signed.Clone(), errBody{}
		if err := s.Sign(t.Context(), r); !errors.Is(err, ErrInvalidHost) || !reflect.DeepEqual(r.Header, signed) {
			t.Errorf("Sign(host %q, URL %v) = %v, header %v; want ErrInvalidHost and the header %v", r.Host, r.URL, err,
				r.Header, signed)
		}
	}
	for _, host := range []string{
		"b\u00fccher.example", " ", "[fe80::1%a b]", "[fe80::1%en.\u00e9.]:80", "h.example:\u00e9",
	} {
		refuses(&http.Request{Host: host, URL: &url.URL{Host: valid}})
		refuses(&http.Request{URL: &url.URL{Host: host}})
	}
	refuses(&http.Request{Host: valid, URL: &url.URL{Scheme: "https", Opaque: "//b\u00fccher.example/"}})
}

// onWire returns the request a server reads from what net/http writes for r, which it
// may refuse to write or to read.
func onWire(r *http.Request) (*http.Request, error) {
	var wire bytes.Buffer
	if err := r.Write(&wire); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	got, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return got, nil
}

// plainHost matches a host that the Host header check of net/http admits.
var plainHost = regexp.MustCompile(`^[\w!$%&'()*+,:;=.~\[\]-]*$`)

// FuzzAsRead signs a request whose URL holds opaque in Opaque, which leaves the request
// as it is, sends it through net/http's wire form and verifies what a server reads of
// it, if any. Sign refuses none but for a host in opaque that net/http does not admit.
func FuzzAsRead(f *testing.F) {
	for _, opaque := range []string{
		"//api.example/a%2Fb", "//Other.example:80", "/a%2Fb", "/a|b^c", "//api.example/a|b?c|d", "/a#b", "b:/c", "%",
		"b://b\u00fccher.example/c",
	} {
		f.Add(opaque, "a=1", false)
		f.Add(opaque, "a=1", true)
	}
	f.Fuzz(func(t *testing.T, opaque, query string, fronted bool) {
		host := map[bool]string{true: "front.example"}[fronted]
		r := newRequest(t, http.MethodGet, testURL, "")
		r.URL.Opaque, r.URL.RawQuery, r.Host = opaque, query, host
		before := *r.URL
		if err := newTestSigner(t).Sign(t.Context(), r); err != nil {
			u, unread := url.ParseRequestURI(r.URL.RequestURI())
			if !errors.Is(err, ErrInvalidHost) || unread != nil || plainHost.MatchString(u.Host) {
				t.Fatalf("Sign(Opaque %q) = %v, want nil or, for a host net/http does not admit, ErrInvalidHost",
					opaque, err)
			}
			return
		}
		if *r.URL != before || r.Host != host {
			t.Fatalf("Sign leaves URL %+v and host %q, want them as given, %+v and %q", r.URL, r.Host, before, host)
		}
		got, err := onWire(r)
		if err != nil {
			return
		}
		if err := newTestVerifier(t).Verify(t.Context(), got); err != nil {
			t.Fatalf("signed Opaque %q, received %q for %q: Verify = %v, want nil", opaque, got.URL, got.Host, err)
		}
	})
}

// TestSignerSignOpaque signs a POST without a header map, with a body without GetBody
// and an Opaque URL that ends in "?": a server reads all of it, and it verifies.
func TestSignerSignOpaque(t *testing.T) {
	t.Parallel()
	r := newRequest(t, http.MethodPost, testURL, "")
	r.URL.Opaque, r.Header = "/a?", nil
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(testPayload)), int64(len(testPayload))
	if err := newTestSigner(t).Sign(t.Context(), r); err != nil {
		t.Fatalf("Sign = %v, want nil", err)
	}
	got, err := onWire(r)
	if err != nil {
		t.Fatalf("request on the wire = %v, want one", err)
	}
	if err = newTestVerifier(t).Verify(t.Context(), got); err != nil {
		t.Errorf("Verify = %v, want nil", err)
	}
	if b, err := io.ReadAll(got.Body); err != nil || string(b) != testPayload {
		t.Errorf("body read = %q, %v, want %s", b, err, testPayload)
	}
}

// TestSignerSignBuffersBody signs a body without GetBody, which Sign swaps for a copy,
// here the one that a proxy gives a request it forwards, and one with GetBody, which it
// leaves, calling GetBody once: each is then read whole, and GetBody gives it again.
func TestSignerSignBuffersBody(t *testing.T) {
	t.Parallel()
	s, v := newTestSigner(t), newTestVerifier(t)
	buffered, rewound := newRequest(t, http.MethodPut, testURL, ""), newRequest(t, http.MethodPut, testURL, testPayload)
	buffered.Body, buffered.RequestURI = io.NopCloser(strings.NewReader(testPayload)), "/"
	getBody, calls := rewound.GetBody, 0
	rewound.GetBody = func() (io.ReadCloser, error) {
		calls++
		return getBody()
	}
	for name, r := range map[string]*http.Request{"buffered": buffered, "GetBody": rewound} {
		body, keep := r.Body, r.GetBody != nil
		if err := s.Sign(t.Context(), r); err != nil || r.ContentLength != int64(len(testPayload)) {
			t.Fatalf("%s: Sign = %v, ContentLength %d, want nil, %d", name, err, r.ContentLength, len(testPayload))
		}
		if kept := r.Body == body; kept != keep {
			t.Errorf("%s: Sign kept the body %t, want %t", name, kept, keep)
		}
		if b, err := io.ReadAll(r.Body); err != nil || string(b) != testPayload {
			t.Fatalf("%s: body after Sign = %q, %v, want %s", name, b, err, testPayload)
		}
		rc, err := r.GetBody()
		if err != nil {
			t.Fatalf("%s: GetBody = %v, want a copy", name, err)
		}
		r.Body = rc
		if err = v.Verify(t.Context(), r); err != nil {
			t.Fatalf("%s: Verify(copy of GetBody) = %v, want nil", name, err)
		}
	}
	if calls != 2 {
		t.Errorf("calls of the caller's GetBody = %d, want 2: one by Sign, one by this test", calls)
	}
}

// TestSignerSignBodyErrors fails on a body that fails to read, leaving http.NoBody in
// its place, and on a GetBody copy that does, leaving the body; neither gets a header.
func TestSignerSignBodyErrors(t *testing.T) {
	t.Parallel()
	s := newTestSigner(t)
	unreadable, badRewind := newRequest(t, http.MethodPut, testURL, ""), newRequest(t, http.MethodPut, testURL, oneByte)
	unreadable.Body = errBody{}
	badRewind.GetBody = func() (io.ReadCloser, error) { return errBody{}, nil }
	for r, want := range map[*http.Request]io.ReadCloser{unreadable: http.NoBody, badRewind: badRewind.Body} {
		if err := s.Sign(t.Context(), r); !errors.Is(err, ErrInvalidBody) || !errors.Is(err, errBoom) ||
			r.Body != want || fmt.Sprint(r.Header) != fmt.Sprint(unsignedHeader()) {
			t.Errorf("Sign, GetBody %t = %v, headers %v, body %T; want ErrInvalidBody wrapping errBoom, no signed "+
				"header and the body %T", r.GetBody != nil, err, r.Header, r.Body, want)
		}
	}
}

func ExampleNewSigner() {
	mux := http.NewServeMux()
	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	const capacity, window = 8192, 5 * time.Minute
	key := secret.New("an example key of at least 32 bytes")

	store, err := NewMemoryStore(capacity)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := NewVerifier(key, store, WithWindow(window))
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/api/", verifier.Middleware(apiHandler))

	signer, err := NewSigner(key)
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: cred.NewTransport(nil, signer)}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/api/orders?id=7", strings.NewReader(`{"qty":1}`))
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err = resp.Body.Close(); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(resp.StatusCode)
	// Output: 204
}

// The allocations of a signature, one string for the values and one array for
// their header slices, and of the signature of a body, which adds the two of the
// copy GetBody returns.
const (
	signAllocs     = 2
	signBodyAllocs = signAllocs + 2
)

func TestSignerSignAllocs(t *testing.T) {
	s := newTestSigner(t)
	for _, tc := range []struct {
		body   string
		allocs float64
	}{{"", signAllocs}, {body4KiB(), signBodyAllocs}} {
		r := newRequest(t, http.MethodPost, "https://api.example/v1/items?page=2", tc.body)
		assertAllocs(t, tc.allocs, func() {
			if err := s.Sign(t.Context(), r); err != nil {
				t.Fatalf("Sign(%d-byte body) = %v, want nil", len(tc.body), err)
			}
		})
	}
	// The copy GetBody returns, and nothing for the refusal, built once.
	over := newRequest(t, http.MethodPost, "https://api.example/v1/items", strings.Repeat("x", maxBodyBytes+1))
	assertAllocs(t, signBodyAllocs-signAllocs, func() {
		if err := s.Sign(t.Context(), over); !errors.Is(err, ErrInvalidBody) || !errors.Is(err, errBodyTooLarge) {
			t.Fatalf("Sign(body over 1 MiB) = %v, want ErrInvalidBody wrapping errBodyTooLarge", err)
		}
	})
}

func BenchmarkSignerSign(b *testing.B) {
	s := newTestSigner(b)
	for _, bc := range []struct{ name, body string }{{"no body", ""}, {"4 KiB body", body4KiB()}} {
		r := newRequest(b, http.MethodPost, "https://api.example/v1/items?page=2", bc.body)
		b.Run(bc.name, func(b *testing.B) {
			if err := s.Sign(b.Context(), r); err != nil {
				b.Fatalf("Sign = %v, want nil", err)
			}
			if err := newTestVerifier(b).Verify(b.Context(), r); err != nil {
				b.Fatalf("Verify(signed request) = %v, want nil", err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := s.Sign(b.Context(), r); err != nil {
					b.Fatalf("Sign = %v, want nil", err)
				}
			}
		})
	}
}

// BenchmarkSignerSignParallel signs a bodiless request on every goroutine, all
// sharing the Signer's MAC pool.
func BenchmarkSignerSignParallel(b *testing.B) {
	s := newTestSigner(b)
	r := newRequest(b, http.MethodGet, "https://api.example/v1/items?page=2", "")
	if err := s.Sign(b.Context(), r); err != nil {
		b.Fatalf("Sign = %v, want nil", err)
	}
	if err := newTestVerifier(b).Verify(b.Context(), r); err != nil {
		b.Fatalf("Verify(signed request) = %v, want nil", err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		own := r.Clone(b.Context())
		for pb.Next() {
			if err := s.Sign(b.Context(), own); err != nil {
				b.Errorf("Sign = %v, want nil", err)
				return
			}
		}
	})
}
