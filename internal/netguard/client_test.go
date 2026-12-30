package netguard

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The timeout Client is given, and one of a base client.
const (
	testTimeout = 3 * time.Second
	baseTimeout = 7 * time.Second
)

func TestClientTimeout(t *testing.T) {
	t.Parallel()
	cases := []struct {
		base    *http.Client
		timeout time.Duration
		want    time.Duration
	}{
		{nil, testTimeout, testTimeout},
		{nil, 0, 0},
		{&http.Client{}, testTimeout, testTimeout},
		{&http.Client{Timeout: 2 * time.Second}, 0, 2 * time.Second},
		{&http.Client{Timeout: time.Nanosecond}, testTimeout, time.Nanosecond},
		{&http.Client{Timeout: baseTimeout}, time.Nanosecond, time.Nanosecond},
		{&http.Client{Timeout: -time.Second}, testTimeout, testTimeout},
		{&http.Client{Timeout: time.Second}, -time.Second, time.Second},
	}
	for i, tc := range cases {
		if got := Client(tc.base, tc.timeout).Timeout; got != tc.want {
			t.Fatalf("case %d: Timeout = %v, want %v", i, got, tc.want)
		}
	}
}

func TestClientKeepsBase(t *testing.T) {
	t.Parallel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New = %v, want a jar", err)
	}
	transport := &http.Transport{}
	base := &http.Client{Transport: transport, Timeout: baseTimeout, Jar: jar}
	c := Client(base, time.Second)
	if want := (unlocated{transport}); c.Transport != want || c.Jar != jar {
		t.Fatalf("Client transport = %+v and jar %v, want %+v and the jar of the base", c.Transport, c.Jar, want)
	}
	if base.Timeout != baseTimeout || base.Transport != transport {
		t.Fatalf("base = timeout %v, transport %v, want %v and %v", base.Timeout, base.Transport, baseTimeout,
			transport)
	}
	if want := (unlocated{http.DefaultTransport}); Client(nil, 0).Transport != want {
		t.Fatalf("Client(nil) transport = %+v, want %+v", Client(nil, 0).Transport, want)
	}
}

// TestClientFollowsNoRedirect returns a redirect like any other answer, be its Location
// a URL or not, and takes that off it, whatever the policy of the base client.
func TestClientFollowsNoRedirect(t *testing.T) {
	t.Parallel()
	const good, bad, last2xx = "/next", "/next%zz", 299
	type answer struct {
		location string
		status   int
	}
	sent, requests := answer{}, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.Header().Set("Location", sent.location)
			w.WriteHeader(sent.status)
		}
	}))
	defer srv.Close()
	allow := func(*http.Request, []*http.Request) error { return nil }
	for _, sent = range []answer{
		{good, http.StatusCreated}, {bad, last2xx}, {good, http.StatusMultipleChoices}, {good, http.StatusFound},
		{bad, http.StatusFound}, {bad, http.StatusUnauthorized},
	} {
		want := answer{sent.location, sent.status}
		if sent.status > last2xx {
			want.location = ""
		}
		for _, base := range []*http.Client{srv.Client(), {Transport: srv.Client().Transport, CheckRedirect: allow}} {
			requests = 0
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader("secret=x"))
			if err != nil {
				t.Fatalf("NewRequestWithContext = %v, want a request", err)
			}
			got, err := Exchange(Client(base, 0), req, func(resp *http.Response) (answer, error) {
				return answer{resp.Header.Get("Location"), resp.StatusCode}, nil
			})
			if got != want || err != nil || requests != 1 {
				t.Errorf("answer %+v = %+v, %v after %d requests, want %+v after one", sent, got, err, requests, want)
			}
		}
	}
}
