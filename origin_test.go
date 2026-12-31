package authware

import (
	"crypto/tls"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

// TestOriginResolverOrigin takes the scheme from X-Forwarded-Proto when it is trusted,
// and nothing from the other headers of a proxy.
func TestOriginResolverOrigin(t *testing.T) {
	const host = "api-of-a-name-past-the-64-bytes-that-a-cut-might-keep-of-a-text.example"
	tests := []struct {
		name     string
		tls      *tls.ConnectionState
		public   string
		proto    string
		want     string
		trustXFP bool
	}{
		{name: "tls", tls: &tls.ConnectionState{}, want: "https://" + host},
		{name: "untrusted proto", proto: "https", want: "http://" + host},
		{name: "trusted proto", proto: " HTTPS , http", trustXFP: true, want: "https://" + host},
		{name: "trusted bogus", proto: "ftp", trustXFP: true, want: "http://" + host},
		{name: "tls wins", tls: &tls.ConnectionState{}, proto: "http", trustXFP: true, want: "https://" + host},
		{name: "public", public: testPublicURL, tls: &tls.ConnectionState{}, want: testPublicURL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newReq(t, http.MethodGet, "http://"+host+"/mcp", http.NoBody)
			r.TLS, r.Header = tc.tls, http.Header{"X-Forwarded-Host": {"evil.example"}, "X-Forwarded-Scheme": {"wss"},
				"X-Forwarded-Prefix": {"/evil"}, "Forwarded": {"host=evil.example;proto=wss"}}
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			o := originResolver{public: tc.public, trustProto: tc.trustXFP}
			if got := o.origin(r); got != tc.want {
				t.Fatalf("origin = %q, want %q", got, tc.want)
			}
		})
	}
}

// FuzzForwardedProto checks forwardedProto against a reference: the first
// element of the first X-Forwarded-Proto value, without surrounding white
// space, when it spells http or https in any ASCII case, lower-cased.
func FuzzForwardedProto(f *testing.F) {
	for _, seed := range []string{
		" HTTPS , http", "hTTpS", "http,https", "ftp", "", "\u00a0https", "http\u017f", "htt", "hxxp", "hxxps", "wss",
	} {
		f.Add(seed, netguard.SchemeHTTPS)
	}
	f.Fuzz(func(t *testing.T, first, second string) {
		element, _, _ := strings.Cut(first, ",")
		element = strings.TrimFunc(element, unicode.IsSpace)
		want := ""
		for _, scheme := range []string{netguard.SchemeHTTP, netguard.SchemeHTTPS} {
			if len(element) == len(scheme) && strings.EqualFold(element, scheme) {
				want = scheme
			}
		}
		if got := forwardedProto(http.Header{"X-Forwarded-Proto": {first, second}}); got != want {
			t.Fatalf("forwardedProto(%q, %q) = %q, want %q", first, second, got, want)
		}
	})
}

// TestOriginResolverWriteDocument caches a document privately, varying by host and
// scheme besides what an outer handler names, and one of a fixed origin publicly, in
// place of the type and the caching that the handler set.
func TestOriginResolverWriteDocument(t *testing.T) {
	const vary, outer = "Vary", "Origin"
	for public, want := range map[string]http.Header{
		"": {headerContentType: {testTypeJSON}, headerCacheControl: {"private, max-age=300"},
			vary: {outer, "Host, X-Forwarded-Proto"}},
		testHTTPS: {headerContentType: {testTypeJSON}, headerCacheControl: {"public, max-age=300"}, vary: {outer}},
	} {
		w := httptest.NewRecorder()
		h := w.Header()
		for name := range want {
			h.Set(name, outer)
		}
		originResolver{public: public}.writeDocument(w, []byte(`{}`))
		if w.Code != http.StatusOK || w.Body.String() != `{}` || !maps.EqualFunc(want, h, slices.Equal) {
			t.Errorf("writeDocument of the origin %q = %d %q with %v, want 200 {} with %v", public, w.Code, w.Body, h,
				want)
		}
	}
}
