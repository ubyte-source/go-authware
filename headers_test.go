package authware

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const frameDeny = "DENY"

// headerFrameOptions is a header the security headers set, testCSP the text of another.
const (
	headerFrameOptions = "X-Frame-Options"
	testCSP            = "default-src 'self'; script-src 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='"
)

// TestSecurityHeaders writes each header in place of one already there, whatever the
// method, and gives every response values of its own, in one allocation for them all.
func TestSecurityHeaders(t *testing.T) {
	cfg := SecurityHeadersConfig{
		HSTSMaxAge: 31536000, HSTSIncludeSubDomains: true, HSTSPreload: true, CSP: testCSP,
		FrameOptions: frameDeny, ContentTypeNosniff: true, ReferrerPolicy: "no-referrer",
		PermissionsPolicy: "geolocation=()",
	}
	mw := SecurityHeaders(&cfg)
	cfg = SecurityHeadersConfig{}
	first := true
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if first {
			w.Header()[headerFrameOptions][0] = "SAMEORIGIN"
			first = false
		}
	}))
	want := map[string]string{
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
		"Content-Security-Policy":   testCSP,
		headerFrameOptions:          frameDeny,
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "geolocation=()",
	}
	edited := httptest.NewRecorder()
	h.ServeHTTP(edited, newReq(t, http.MethodPost, pathRoot, http.NoBody))
	appended := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k := range want {
			w.Header().Add(k, "added")
		}
	}))
	w := httptest.NewRecorder()
	appended.ServeHTTP(w, newReq(t, http.MethodGet, pathRoot, http.NoBody))
	for k, v := range want {
		if got := w.Header().Values(k); !slices.Equal(got, []string{v, "added"}) {
			t.Fatalf("%s after Add = %q, want [%s added]", k, got, v)
		}
	}
	for range 2 {
		w := httptest.NewRecorder()
		w.Header().Set(headerFrameOptions, "SAMEORIGIN")
		h.ServeHTTP(w, newReq(t, http.MethodGet, pathRoot, http.NoBody))
		if len(w.Header()) != len(want) {
			t.Fatalf("headers = %v, want %v", w.Header(), want)
		}
		for k, v := range want {
			if got := w.Header().Values(k); !slices.Equal(got, []string{v}) {
				t.Fatalf("%s = %q, want only %q", k, got, v)
			}
		}
	}
	if got := edited.Header().Get(headerFrameOptions); got != "SAMEORIGIN" {
		t.Fatalf("%s of an earlier response = %q, want the SAMEORIGIN its handler wrote", headerFrameOptions, got)
	}
	reused, r := newBenchWriter(), newReq(t, http.MethodGet, pathRoot, http.NoBody)
	assertAllocs(t, 1, func() { h.ServeHTTP(reused, r) })
}

func TestSecurityHeadersPassthrough(t *testing.T) {
	next := http.NotFoundHandler()
	for _, cfg := range []*SecurityHeadersConfig{nil, {}} {
		if got := SecurityHeaders(cfg)(next); fmt.Sprint(got) != fmt.Sprint(next) {
			t.Fatalf("SecurityHeaders(%v)(next) = %v, want next unchanged", cfg, got)
		}
	}
}

// TestSecurityHeadersAlone writes each header without the others, HSTS from a max age
// of one second and with each directive that is set.
func TestSecurityHeadersAlone(t *testing.T) {
	const hsts = "Strict-Transport-Security"
	for cfg, want := range map[SecurityHeadersConfig]http.Header{
		{HSTSMaxAge: 1}: {hsts: {"max-age=1"}},
		{HSTSMaxAge: 1, HSTSIncludeSubDomains: true}:                  {hsts: {"max-age=1; includeSubDomains"}},
		{HSTSMaxAge: 1, HSTSPreload: true}:                            {hsts: {"max-age=1; preload"}},
		{HSTSMaxAge: -1, HSTSPreload: true, ContentTypeNosniff: true}: {"X-Content-Type-Options": {"nosniff"}},
		{CSP: " c="}:              {"Content-Security-Policy": {" c="}},
		{FrameOptions: frameDeny}: {headerFrameOptions: {frameDeny}},
		{ReferrerPolicy: "r"}:     {"Referrer-Policy": {"r"}},
		{PermissionsPolicy: "p"}:  {"Permissions-Policy": {"p"}},
	} {
		w := httptest.NewRecorder()
		SecurityHeaders(&cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w,
			newReq(t, http.MethodGet, pathRoot, http.NoBody))
		if !maps.EqualFunc(w.Header(), want, slices.Equal) {
			t.Errorf("SecurityHeaders(%+v) wrote %v, want %v", cfg, w.Header(), want)
		}
	}
}

func ExampleSecurityHeaders() {
	apiHandler := http.NotFoundHandler()
	headers := SecurityHeaders(&SecurityHeadersConfig{
		HSTSMaxAge:            31536000,
		HSTSIncludeSubDomains: true,
		ContentTypeNosniff:    true,
		FrameOptions:          "DENY",
		ReferrerPolicy:        "no-referrer",
	})
	handler := headers(apiHandler)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, pathRoot, http.NoBody))
	fmt.Println(w.Header().Get("Strict-Transport-Security"), w.Header().Get(headerFrameOptions))
	// Output: max-age=31536000; includeSubDomains DENY
}

func BenchmarkSecurityHeaders(b *testing.B) {
	h := SecurityHeaders(&SecurityHeadersConfig{HSTSMaxAge: 31536000, ContentTypeNosniff: true,
		FrameOptions: frameDeny})(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := newReq(b, http.MethodGet, pathRoot, http.NoBody)
	w := newBenchWriter()
	h.ServeHTTP(w, r)
	if got := w.headers.Get(headerFrameOptions); got != frameDeny {
		b.Fatalf("X-Frame-Options = %q, want %q", got, frameDeny)
	}
	b.ReportAllocs()
	for b.Loop() {
		w.reset()
		h.ServeHTTP(w, r)
	}
}

// dirtyTail is long enough that a builder not grown first would reallocate.
const dirtyTail = 62

// TestSanitizeHeaderValue returns a clean value as it is, and blanks another in one
// allocation.
func TestSanitizeHeaderValue(t *testing.T) {
	assertAllocs(t, 0, func() { sanitizeHeaderValue("clean value") })
	dirty := "a\n" + strings.Repeat("b", dirtyTail)
	assertAllocs(t, 1, func() { sanitizeHeaderValue(dirty) })
}

// FuzzSanitizeHeaderValue checks every control byte becomes a space and every
// other byte is kept.
func FuzzSanitizeHeaderValue(f *testing.F) {
	for _, seed := range []string{"", "clean", "with\rCR", "a\r\nb", "\x00null", "\x1f\x7f\xff", "\x7f", "é~\n~é"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := sanitizeHeaderValue(in)
		if len(out) != len(in) {
			t.Fatalf("sanitizeHeaderValue(%q) = %q, want the same length", in, out)
		}
		for i := range len(in) {
			want := in[i]
			if want < 0x20 || want == 0x7F {
				want = ' '
			}
			if out[i] != want {
				t.Fatalf("sanitizeHeaderValue(%q) byte %d = %q, want %q", in, i, out[i], want)
			}
		}
	})
}
