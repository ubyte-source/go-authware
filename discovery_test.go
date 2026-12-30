package authware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

// metadataLimit is the largest discovery document accepted, 256 KiB.
const metadataLimit = 256 << 10

// sizedDoc pads a metadata document for base to exactly size bytes.
func sizedDoc(base string, size int) string {
	doc := metadataDoc(base, base)
	return strings.Repeat(" ", size-len(doc)) + doc
}

func discoverWith(tb testing.TB, client *http.Client, raw string) (*serverMetadata, error) {
	tb.Helper()
	return (&issuer{client: client, url: raw}).discover(tb.Context())
}

func TestIssuerDiscover(t *testing.T) {
	const path = "/Tenants/00000000-0000-0000-0000-000000000000/oauth2/v2.0"
	openID := []string{testOpenIDConfiguration}
	tests := []struct {
		name   string
		suffix string
		docs   map[string]func(string) string
		paths  []string
	}{
		{"trailing slash", "/", openIDDoc(func(b string) string { return metadataDoc(b+"/", b) }), openID},
		{"authorization server at the root", "", map[string]func(string) string{
			testServerMetadata: func(b string) string { return metadataDoc(b, b) },
		}, []string{testOpenIDConfiguration, testServerMetadata}},
		{"authorization server after another issuer", path, map[string]func(string) string{
			path + testOpenIDConfiguration: func(b string) string { return metadataDoc(testIssuerURL, b) },
			testServerMetadata + path:      func(b string) string { return metadataDoc(b+path, b) },
		}, []string{path + testOpenIDConfiguration, testServerMetadata + path}},
		{"escaped path with a slash", "/a%2Fb/", map[string]func(string) string{
			testServerMetadata + "/a%2Fb": func(b string) string { return metadataDoc(b+"/a%2Fb/", b) },
		}, []string{"/a%2Fb" + testOpenIDConfiguration, testServerMetadata + "/a%2Fb"}},
		{"size limit", "", openIDDoc(func(b string) string { return sizedDoc(b, metadataLimit) }), openID},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newMetadataServer(t, tc.docs)
			md, err := discoverWith(t, srv.Client(), srv.URL+tc.suffix)
			if err != nil {
				t.Fatalf("discover = %v, want the metadata", err)
			}
			want := serverMetadata{
				iss:                   srv.URL + tc.suffix,
				jwksURI:               srv.URL + testJWKSPath,
				authorizationEndpoint: srv.URL + "/authorize",
				tokenEndpoint:         srv.URL + "/token",
			}
			if *md != want || strings.Join(srv.paths, " ") != strings.Join(tc.paths, " ") {
				t.Fatalf("discover = %+v after %v; want %+v after %v", md, srv.paths, &want, tc.paths)
			}
		})
	}
}

// TestIssuerDiscoverRejects refuses, at both locations, a document over the size limit,
// one that names its issuer twice, one of no issuer or of one near the one asked, and
// one with endpoints on another origin, whose first it names.
func TestIssuerDiscoverRejects(t *testing.T) {
	docs := map[string]string{
		sizedDoc(testIssuerURL, metadataLimit+1): "body too large",
		`{"issuer":"x","issuer":"` + testIssuerURL + `"}`: "invalid server metadata: not one UTF-8 JSON object " +
			"nested at most 32 deep in which no object repeats a name",
	}
	const other, refused = "https://other.example", "endpoint off the issuer origin: "
	docs[metadataDoc(testIssuerURL, other)] = refused + other + testJWKSPath
	docs[`{"issuer":"`+testIssuerURL+`","token_endpoint":"`+other+`/token","authorization_endpoint":"`+other+
		`/authorize"}`] = refused + other + "/authorize"
	for _, iss := range append(near(testIssuerURL), "") {
		docs[metadataDoc(iss, testIssuerURL)] = fmt.Sprintf("discovered issuer differs: %q", iss)
	}
	for doc, want := range docs {
		md, err := discoverWith(t, &http.Client{Transport: answerWith(http.StatusOK, doc)}, testIssuerURL)
		if want = "discovery failed: " + want + "\n" + want; md != nil || err == nil || err.Error() != want {
			t.Errorf("discover(%.60s) = %+v, %v; want nil, %s", strings.TrimSpace(doc), md, err, want)
		}
	}
}

// TestIssuerDiscoverRejectsBoth names the failure of each location, in the order asked.
func TestIssuerDiscoverRejectsBoth(t *testing.T) {
	srv := newMetadataServer(t, map[string]func(string) string{
		"/a" + testOpenIDConfiguration: func(b string) string { return metadataDoc(testIssuerURL, b) },
	})
	md, err := discoverWith(t, srv.Client(), srv.URL+"/a")
	const want = `discovery failed: discovered issuer differs: "` + testIssuerURL + `"` +
		"\nanswer refused: status 404"
	if md != nil || !errors.Is(err, errIssuerMismatch) || err.Error() != want {
		t.Fatalf("discover = %+v, %v; want nil, %s", md, err, want)
	}
}

func TestIssuerDiscoverInsecure(t *testing.T) {
	md, err := discoverWith(t, http.DefaultClient, "https://user:pw@issuer.example")
	const want = "discovery failed: insecure URL: userinfo not allowed"
	if md != nil || err == nil || !errors.Is(err, errDiscovery) || !errors.Is(err, ErrInsecureURL) ||
		err.Error() != want {
		t.Errorf("discover = %+v, %v, want nil, %s", md, err, want)
	}
}

// TestServerMetadataSet records a member at the cost of one allocation, the copy that
// frees the document, and refuses one that is no string.
func TestServerMetadataSet(t *testing.T) {
	var md serverMetadata
	assertAllocs(t, 1, func() {
		if err := md.set(metaIssuer, `"https://issuer.example/tenant"`); err != nil {
			t.Fatalf("set(issuer) = %v, want nil", err)
		}
	})
	const refusal = "invalid server metadata: issuer is not a string"
	if err := md.set(metaIssuer, "5"); err == nil || !errors.Is(err, errMetadata) || err.Error() != refusal {
		t.Errorf("set(issuer 5) = %v, want errMetadata: %s", err, refusal)
	}
}

// TestSameOrigin refuses the endpoints of an http issuer on localhost with another
// scheme or another name of the loopback host.
func TestSameOrigin(t *testing.T) {
	base := &url.URL{Scheme: netguard.SchemeHTTP, Host: "localhost:8080"}
	for _, raw := range []string{"https://localhost:8080/keys", "http://127.0.0.1:8080/keys"} {
		if err := sameOrigin(base, raw); err == nil || errors.Is(err, ErrInsecureURL) ||
			err.Error() != "endpoint off the issuer origin: "+raw {
			t.Errorf("sameOrigin(%s, %s) = %v, want errCrossOrigin alone, naming the endpoint", base, raw, err)
		}
	}
	const insecure = `endpoint: insecure URL: scheme "http" to host "idp.example"`
	if err := sameOrigin(base, "http://idp.example/keys"); err == nil || !errors.Is(err, ErrInsecureURL) ||
		err.Error() != insecure {
		t.Errorf("sameOrigin(plain HTTP) = %v, want %s", err, insecure)
	}
}

// guarded reports whether c is a client of netguard.Client, which follows no redirect.
func guarded(c *http.Client) bool {
	return reflect.TypeOf(c.Transport) == reflect.TypeOf(netguard.Client(nil, 0).Transport)
}

func TestNewIssuer(t *testing.T) {
	caller := &http.Client{Transport: http.DefaultTransport, Timeout: time.Minute}
	iss := newIssuer(&Config{HTTPClient: caller, OAuth: OAuthConfig{
		Issuer: testIssuerURL + "/", KeysCacheTTL: time.Hour, FetchTimeout: time.Second,
	}})
	type summary struct {
		url                         string
		clientTimeout, ttl, timeout time.Duration
		guarded, shared, logging    bool
	}
	got := summary{
		iss.url, iss.client.Timeout, iss.metadata.ttl, iss.metadata.timeout, guarded(iss.client),
		iss.client == caller, iss.log.Enabled(t.Context(), slog.LevelError),
	}
	if want := (summary{testIssuerURL + "/", time.Second, time.Hour, time.Second, true, false, false}); got != want ||
		guarded(caller) {
		t.Fatalf("newIssuer = %+v, want %+v with the caller's client untouched and no log", got, want)
	}
}

// TestIssuerFetch stalls a fetch until its context ends: its failure is logged once,
// under its values in a context that goes on.
func TestIssuerFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logCapture
		iss := newIssuer(&Config{ErrorLog: slog.New(&logs), OAuth: OAuthConfig{Issuer: testIssuerURL},
			HTTPClient: &http.Client{Transport: roundTripFunc(stall)}})
		ctx, cancel := context.WithTimeout(marked(t), time.Second)
		defer cancel()
		_, err := iss.fetch(ctx, time.Now())
		synctest.Wait()
		if got := logs.logged(); !logs.warned("authware: metadata fetch failed", err) ||
			!errors.Is(err, context.DeadlineExceeded) || !got[0].inMarked {
			t.Fatalf("fetch = %v, logged %+v, want one warning in a marked context that has not ended", err, got)
		}
	})
}

// FuzzFetchMetadata checks every document of the issuer testIssuerURL
// against referenceMetadata: the endpoints it accepts, else its refusal class.
func FuzzFetchMetadata(f *testing.F) {
	for _, doc := range variations(f, metadataDoc(testIssuerURL, testIssuerURL)) {
		f.Add(doc)
	}
	f.Add(`{"issuer":"x","jwks_uri":"https://ISSUER.example.com:443/k",` +
		`"token_endpoint":"https://issuer.example.com:8443/t"}`)
	f.Add(`{"jwks_uri":"https://ISSUER.example.com:443/k"}`)
	f.Add(`{"jwks_uri":"https://issuer.example.com.evil.example/k"}`)
	f.Add(`{"jwks_uri":"https://a.issuer.example.com/k"}`)
	f.Add(`{"jwks_uri":"/k"}`)
	f.Add(`{"jwks_uri":"https://u:p@issuer.example.com/k"}`)
	f.Add(`{"jwks_uri":"https://issuer.example.com:8443/k"}`)
	f.Add(`{"jwks_uri":"http://issuer.example.com/k"}`)
	f.Add(`{"authorization_endpoint":"https://issuer.example.com:8443/a"}`)
	f.Add(`{"token_endpoint":"http://issuer.example.com/t"}`)
	f.Add(`{"token_endpoint":"https://other.example/t"}`)
	f.Add(`{"authorization_endpoint":"https://other.example/a"}`)
	f.Add(`{"issuer":"x"`)
	f.Add(jsonEmptyArray)
	f.Add(`{"authorization_endpoint":"http://issuer.example.com/a","extra":[{"a":1}]}`)
	f.Add(`{"issuer":"https://issuer.example.com","extra":[{"a":1,"a":1}]}`)
	f.Add(`{"issuer":"https://issuer.example.com","x":1e400,"extra":[{"a":-1E+999}]}`)
	f.Add(`{"issuer":null,"jwks_uri":1}`)
	f.Add(`{"token_endpoint":"https://u@issuer.example.com/t","issuer":"i"}x`)
	base, err := url.Parse(testIssuerURL)
	if err != nil {
		f.Fatalf("Parse(%s) = %v, want the URL", testIssuerURL, err)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		client := &http.Client{Transport: answerWith(http.StatusOK, doc)}
		md, err := fetchMetadata(t.Context(), client, testIssuerURL+testOpenIDConfiguration, base)
		want, wantErr := referenceMetadata(doc)
		if !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) || (md == nil) != (want == nil) ||
			(md != nil && *md != *want) {
			t.Fatalf("fetchMetadata(%q) = %+v, %v; want %+v, %v", doc, md, err, want, wantErr)
		}
	})
}

// referenceMetadata returns the endpoints of doc, testIssuerURL's metadata, or
// errMetadata for a fault or a member neither string nor null, then
// ErrInsecureURL or errCrossOrigin for an endpoint refused or off the origin.
func referenceMetadata(doc string) (*serverMetadata, error) {
	if len(doc) > metadataLimit {
		return nil, errBodyTooLarge
	}
	var md serverMetadata
	fields := map[string]*string{
		"issuer": &md.iss, "jwks_uri": &md.jwksURI, "authorization_endpoint": &md.authorizationEndpoint,
		"token_endpoint": &md.tokenEndpoint,
	}
	err := strictMembers(doc, func(name string, value json.RawMessage) error {
		dst, read := fields[name]
		if !read || string(value) == jsonNull {
			return nil
		}
		s, ok := stringValue(value)
		if !ok {
			return errMetadata
		}
		*dst = s
		return nil
	})
	if err != nil {
		return nil, errMetadata
	}
	for _, endpoint := range []string{md.jwksURI, md.authorizationEndpoint, md.tokenEndpoint} {
		if err := referenceEndpoint(endpoint); err != nil {
			return nil, err
		}
	}
	return &md, nil
}

// referenceEndpoint accepts an endpoint that is empty, or that passes the
// outbound URL policy on the origin of testIssuerURL.
func referenceEndpoint(endpoint string) error {
	if endpoint == "" {
		return nil
	}
	if _, err := netguard.Check(endpoint, errNoRoute); err != nil {
		return ErrInsecureURL
	}
	if !onIssuerOrigin(endpoint) {
		return errCrossOrigin
	}
	return nil
}

// onIssuerOrigin reports whether raw is an https URL of the host of
// testIssuerURL on the default port, without userinfo.
func onIssuerOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.User == nil &&
		strings.EqualFold(u.Hostname(), "issuer.example.com") && (u.Port() == "" || u.Port() == "443")
}
