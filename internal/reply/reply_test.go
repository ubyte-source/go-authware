package reply

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// oddText is a text that a trim, a change of case, a repair of its UTF-8, a dropped
// control byte and a cut at 64 bytes all alter; a test ends it in "/" or in "=".
const oddText = " \x01\xffOdd bytes, and more of them than the 64 that a cut might keep of a text"

// TestError answers as http.Error does with the header value set beside, though the
// values of the answer before have changed in place.
func TestError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status              int
		name, header, value string
	}{
		{http.StatusUnauthorized, Challenge, "WWW-Authenticate", oddText + "/"},
		{http.StatusUnauthorized, Challenge, "WWW-Authenticate", oddText + "="},
		{http.StatusForbidden, Challenge, "WWW-Authenticate", ""},
		{http.StatusServiceUnavailable, RetryAfter, "Retry-After", "30"},
	} {
		got, want := stale(), stale()
		Error(got, tc.status, tc.name, tc.value)
		if tc.value != "" {
			want.Header().Set(tc.header, tc.value)
		}
		http.Error(want, strings.ToLower(http.StatusText(tc.status)), tc.status)
		if !reflect.DeepEqual(got.Result(), want.Result()) {
			t.Errorf("Error(%d, %s, %q) = %d %v %q, want %d %v %q", tc.status, tc.name, tc.value,
				got.Code, got.Header(), got.Body, want.Code, want.Header(), want.Body)
		}
		for _, values := range got.Header() {
			values[0] = "changed"
		}
	}
}

// TestErrorHeadersApart adds a value to each fixed header of an answer, which leaves
// the value of every other header alone.
func TestErrorHeadersApart(t *testing.T) {
	t.Parallel()
	const added = "added"
	w := httptest.NewRecorder()
	Error(w, http.StatusUnauthorized, Challenge, "Bearer")
	w.Header().Add("Content-Type", added)
	w.Header().Add("X-Content-Type-Options", added)
	want := http.Header{"Content-Type": {"text/plain; charset=utf-8", added},
		"X-Content-Type-Options": {"nosniff", added}, Challenge: {"Bearer"}}
	if !maps.EqualFunc(w.Header(), want, slices.Equal[[]string]) {
		t.Errorf("header = %v, want %v", w.Header(), want)
	}
}

// stale returns a recorder whose header holds values an answer must replace, and one it
// must keep.
func stale() *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Length", "99")
	rec.Header().Set("Content-Type", "application/json")
	rec.Header().Set("Vary", "Origin")
	return rec
}

// discard is a ResponseWriter that keeps only its header.
type discard struct{ h http.Header }

func (d *discard) Header() http.Header { return d.h }

func (*discard) Write(b []byte) (int, error) { return len(b), nil }

func (*discard) WriteString(s string) (int, error) { return len(s), nil }

func (*discard) WriteHeader(int) {}

// TestErrorAllocs pins the one allocation of an error reply: the array of its
// header values.
func TestErrorAllocs(t *testing.T) {
	w := &discard{h: make(http.Header, 4)}
	assertAllocs(t, 1, func() {
		clear(w.h)
		Error(w, http.StatusUnauthorized, Challenge, "Bearer")
	})
}

// BenchmarkError answers a missing credential, against http.Error.
func BenchmarkError(b *testing.B) {
	const status = http.StatusUnauthorized
	for name, answer := range map[string]func(w http.ResponseWriter){
		"Error": func(w http.ResponseWriter) { Error(w, status, Challenge, "Bearer") },
		"http.Error": func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", status)
		},
	} {
		got := httptest.NewRecorder()
		answer(got)
		if got.Code != status || got.Header().Get("WWW-Authenticate") != "Bearer" ||
			got.Body.String() != body(status) {
			b.Fatalf("%s = %d %v %q", name, got.Code, got.Header(), got.Body)
		}
		b.Run(name, func(b *testing.B) {
			w := &discard{h: make(http.Header, 4)}
			b.ReportAllocs()
			for b.Loop() {
				clear(w.h)
				answer(w)
			}
		})
	}
}
