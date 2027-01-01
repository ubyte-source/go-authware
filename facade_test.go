package authware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// plainIDP is the identity provider of the tests over plain http.
const plainIDP = "http://" + testIDPHost

// TestNewUpstreamWrapsTheCause refuses an endpoint outside the outbound URL policy, an
// authorization endpoint with a fragment or a malformed query, and keeps the reason.
func TestNewUpstreamWrapsTheCause(t *testing.T) {
	const insecure = `insecure URL: scheme "http" to host "` + testIDPHost + `"`
	for name, tc := range map[string]struct {
		authorize, token string
		cause            error
		text             string
	}{
		"token":     {testIDPAuthorize, plainIDP + "/token", ErrInsecureURL, "token endpoint: " + insecure},
		"authorize": {plainIDP + "/authorize", testIDPToken, ErrInsecureURL, "authorization endpoint: " + insecure},
		"none":      {"", testIDPToken, ErrInsecureURL, "authorization endpoint: insecure URL: missing host"},
		"fragment": {testIDPAuthorize + "#f", testIDPToken, errUpstreamEndpoint,
			"authorization endpoint has a fragment"},
		"no fragment after #": {testIDPAuthorize + "#", testIDPToken, errUpstreamEndpoint,
			"authorization endpoint has a fragment"},
		"query": {testIDPAuthorize + "?p=%zz", testIDPToken, url.EscapeError("%zz"),
			`authorization endpoint query: invalid URL escape "%zz"`},
	} {
		u, err := newUpstream(&serverMetadata{authorizationEndpoint: tc.authorize, tokenEndpoint: tc.token})
		if !reflect.ValueOf(u).IsZero() || err == nil || !errors.Is(err, errUpstreamEndpoint) ||
			!errors.Is(err, tc.cause) || err.Error() != "unusable upstream endpoint: "+tc.text {
			t.Errorf("%s: newUpstream = %+v, %v, want the zero upstream, errUpstreamEndpoint wrapping %v in %q",
				name, u, err, tc.cause, tc.text)
		}
	}
}

// TestNewUpstream keeps each endpoint as the metadata names it, the parameters of the
// authorization endpoint apart.
func TestNewUpstream(t *testing.T) {
	const base = "https://idp.example:8443/Tenant-of-a-name-past-the-64-bytes-that-a-cut-might-keep%2Fa"
	for _, end := range []string{"/", "="} {
		authorize, exchange := base+end, base+"/t?p=B2C_1_SignIn"+end
		u, err := newUpstream(&serverMetadata{
			authorizationEndpoint: authorize + "?p=B2C_1_SignIn&q", tokenEndpoint: exchange,
		})
		if err != nil || u.authorizeURL != authorize || u.authorizeQuery.Encode() != "p=B2C_1_SignIn&q=" ||
			u.tokenURL.String() != exchange {
			t.Errorf("newUpstream = %+v, %v; want %s with p=B2C_1_SignIn&q= and %s", u, err, authorize, exchange)
		}
	}
}

func TestNewFacade(t *testing.T) {
	for _, required := range [][]string{
		{testScopeMemory, "Mail"}, {scopeOfflineAccess, testScopeMemory}, {testScopeMemory, scopeOfflineAccess},
	} {
		cfg := facadeConfig(newFakeIDP(t))
		cfg.OAuth.RequiredScopes = required
		iss := &issuer{url: testIDPIssuer}
		origin := originResolver{public: testPublicURL}
		f := newFacade(&withDefaults(cfg).OAuth, origin, iss)
		want := append(slices.Clone(required), scopeOfflineAccess)
		if slices.Contains(required, scopeOfflineAccess) {
			want = required
		}
		if !slices.Equal(f.params.defaults, want) || f.idp != iss || f.origin != origin ||
			!f.secret.Equal(secret.New(testFacadeSecret)) || f.params.clientID != testFacadeClient {
			t.Errorf("newFacade(%v) = %+v, want scopes %v, the given issuer and origin, and the facade client",
				required, f, want)
		}
	}
}

// TestEndpointErrorWrite answers a refused request 400 and an issuer the facade cannot
// reach or use 503, each as an OAuth JSON error; the 503 alone sets Retry-After, to 30,
// in place of the value that an outer handler gave it.
func TestEndpointErrorWrite(t *testing.T) {
	const outer = "1"
	tests := []struct {
		e      *endpointError
		status int
		body   string
		retry  []string
	}{
		{badRequest("invalid_request", "bad"), http.StatusBadRequest,
			`{"error":"invalid_request","error_description":"bad"}`, []string{outer}},
		{unavailable(), http.StatusServiceUnavailable,
			`{"error":"temporarily_unavailable","error_description":"authorization server unavailable"}`,
			[]string{"30"}},
	}
	for _, tc := range tests {
		w := httptest.NewRecorder()
		w.Header().Set("Retry-After", outer)
		tc.e.write(w)
		if got := w.Header().Values("Retry-After"); w.Code != tc.status || w.Body.String() != tc.body ||
			!slices.Equal(got, tc.retry) {
			t.Errorf("write(%+v) = %d %s, Retry-After %q; want %d %s, Retry-After %q", tc.e, w.Code,
				w.Body.String(), got, tc.status, tc.body, tc.retry)
		}
	}
}

// TestFacadeEndpointsFollowIssuer moves the token endpoint upstream: the facade keeps
// the very endpoints it derived first, whoever derives them again, within the TTL and
// while the fetch after it fails, and relays to the new ones then.
func TestFacadeEndpointsFollowIssuer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		idp := newFakeIDP(t)
		f := testFacade(t, facadeConfig(idp))
		start := time.Now()
		first, err := f.endpoints(t.Context())
		if err != nil {
			t.Fatalf("endpoints = %v, want nil", err)
		}
		late, err := f.record(t.Context(), f.idp.metadata.snap.Load().value)
		if err != nil || !reflect.DeepEqual(late, first) {
			t.Fatalf("record of a caller that found none = %+v, %v, want %+v", late, err, first)
		}
		const moved = testIDPToken + "2"
		for _, step := range []struct {
			at     time.Duration
			status int
			want   string
		}{
			{wantKeysTTL - time.Nanosecond, http.StatusOK, testIDPToken},
			{wantKeysTTL, http.StatusBadGateway, testIDPToken},
			{wantKeysTTL + fetchPause, http.StatusOK, moved},
		} {
			time.Sleep(time.Until(start.Add(step.at)))
			idp.doc = func() (int, string) {
				return step.status, `{"issuer":"` + testIDPIssuer + `","authorization_endpoint":"` + testIDPAuthorize +
					`","token_endpoint":"` + moved + `"}`
			}
			up, err := f.endpoints(t.Context())
			if err != nil || up.tokenURL.String() != step.want ||
				(up.tokenURL == first.tokenURL) != (step.want == testIDPToken) {
				t.Fatalf("endpoints(+%v) = %v, %v, want %s, the one derived first until a fetch succeeds", step.at,
					up.tokenURL, err, step.want)
			}
		}
	})
}

// TestFacadeRecordWarnsOnce asks for unusable endpoints twice and after a refresh, then
// calls record on the first metadata, as a caller that found no record and left does:
// each metadata keeps the failure recorded with it, warned once under a live context.
func TestFacadeRecordWarnsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		idp := newFakeIDP(t)
		idp.doc = func() (int, string) {
			return http.StatusOK,
				`{"issuer":"` + testIDPIssuer + `","authorization_endpoint":"` + testIDPAuthorize + `"}`
		}
		var logs logCapture
		cfg := facadeConfig(idp)
		cfg.ErrorLog = slog.New(&logs)
		f := testFacade(t, cfg)
		md, err := f.idp.metadata.get(t.Context(), time.Now())
		if err != nil {
			t.Fatalf("metadata error = %v, want nil", err)
		}
		over, cancel := context.WithCancel(marked(t))
		cancel()
		_, first := f.endpoints(over)
		_, again := f.endpoints(over)
		time.Sleep(wantKeysTTL)
		_, second := f.endpoints(marked(t))
		up, late := f.record(over, md)
		if !reflect.ValueOf(up).IsZero() || !errors.Is(late, errUpstreamEndpoint) || !errors.Is(again, first) ||
			!errors.Is(md.derived.Load().err, first) || idp.discoveries.Load() != 2 ||
			!logs.warned("authware: upstream endpoints unusable", first, second) ||
			!logs.logged()[0].inMarked || !logs.logged()[1].inMarked {
			t.Fatalf("endpoints = %v, %v and %v after %d discoveries, record of the first = %+v, %v, logged %+v; want "+
				"the first twice, another after 2, the zero upstream, errUpstreamEndpoint, and two warnings, marked",
				first, again, second, idp.discoveries.Load(), up, late, logs.logged())
		}
	})
}

// TestFacadeRecordWarnsOnceConcurrently races callers for the record of one unusable
// metadata after the other: one of them warns.
func TestFacadeRecordWarnsOnceConcurrently(t *testing.T) {
	var logs logCapture
	cfg := facadeConfig(newFakeIDP(t))
	cfg.ErrorLog = slog.New(&logs)
	f := testFacade(t, cfg)
	metadata := make([]serverMetadata, 5_000)
	atOnce(func() {
		for i := range metadata {
			if _, err := f.record(t.Context(), &metadata[i]); !errors.Is(err, errUpstreamEndpoint) {
				t.Errorf("record of a metadata without endpoints = %v, want errUpstreamEndpoint", err)
				return
			}
		}
	})
	if got := len(logs.logged()); got != len(metadata) {
		t.Errorf("%d callers of each of %d metadata logged %d warnings, want one each", callers, len(metadata), got)
	}
}

func BenchmarkFacadeEndpoints(b *testing.B) {
	idp := newFakeIDP(b)
	f := testFacade(b, facadeConfig(idp))
	if up, err := f.endpoints(b.Context()); err != nil || up.authorizeURL != testIDPAuthorize {
		b.Fatalf("endpoints = %s, %v, want %s", up.authorizeURL, err, testIDPAuthorize)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.endpoints(b.Context()); err != nil {
			b.Fatalf("endpoints = %v, want nil", err)
		}
	}
	if n := idp.discoveries.Load(); n != 1 {
		b.Fatalf("discoveries = %d, want 1", n)
	}
}

// metadataDocument renders the metadata the facade serves for issuerURL, with the JSON
// strings of the scopes it supports.
func metadataDocument(issuerURL, scopes string) string {
	return fmt.Sprintf(`{"issuer":%[1]q,"authorization_endpoint":"%[1]s/authorize",`+
		`"token_endpoint":"%[1]s/token","registration_endpoint":"%[1]s/register",`+
		`"scopes_supported":[%[2]s],"response_types_supported":["code"],`+
		`"grant_types_supported":["authorization_code","refresh_token"],`+
		`"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`, issuerURL,
		scopes)
}

// TestFacadeServeMetadata checks the document, its caching, and that its issuer is the
// authorization server the resource metadata names, beside the required scopes alone,
// neither asking the upstream one.
func TestFacadeServeMetadata(t *testing.T) {
	const host, both = "http://mcp.example.com", `"memory","offline_access"`
	tests := []struct {
		name      string
		configure func(*OAuthConfig)
		request   func(*http.Request)
		issuerURL string
		scopes    string
		public    bool
	}{
		{"untrusted proto", func(o *OAuthConfig) {
			o.Facade, o.RequiredScopes = FacadeConfig{ClientID: testFacadeClient}, nil
		}, func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }, host, `"offline_access"`, false},
		{"trusted proto", func(o *OAuthConfig) { o.TrustForwardedProto = true },
			func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "HTTPS, http") }, testMCPOrigin, both, false},
		{"public URL", func(o *OAuthConfig) { o.PublicURL = testPublicURL }, func(*http.Request) {}, testPublicURL,
			both, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			idp := newFakeIDP(t)
			cfg := facadeConfig(idp)
			tc.configure(&cfg.OAuth)
			mux, want := facadeMux(t, cfg), metadataDocument(tc.issuerURL, tc.scopes)
			r := newReq(t, http.MethodGet, host+testServerMetadata, http.NoBody)
			tc.request(r)
			w := serve(mux, r)
			reference := httptest.NewRecorder()
			originResolver{public: cfg.OAuth.PublicURL}.writeDocument(reference, nil)
			hd := w.Header()
			if w.Code != http.StatusOK || w.Body.String() != want ||
				tc.public != (hd.Get("Vary") == "") || !maps.EqualFunc(hd, reference.Header(), slices.Equal) {
				t.Fatalf("metadata = %d %v %s, want 200 %s with the headers of writeDocument", w.Code, hd, w.Body, want)
			}
			r = newReq(t, http.MethodGet, host+pathResourceMetadata+"/mcp", http.NoBody)
			tc.request(r)
			var prm struct {
				Servers []string `json:"authorization_servers"`
				Scopes  []string `json:"scopes_supported"`
			}
			if err := json.Unmarshal(serve(mux, r).Body.Bytes(), &prm); err != nil ||
				!slices.Equal(prm.Servers, []string{tc.issuerURL}) || idp.discoveries.Load() != 0 ||
				!slices.Equal(prm.Scopes, cfg.OAuth.RequiredScopes) {
				t.Fatalf("resource metadata = %+v (%v) after %d discoveries, want [%s] and %v after none", prm, err,
					idp.discoveries.Load(), tc.issuerURL, cfg.OAuth.RequiredScopes)
			}
		})
	}
}

func TestFacadeConfigValidate(t *testing.T) {
	const noID = "facade settings require a facade client ID"
	tests := []struct {
		name     string
		facade   FacadeConfig
		required []string
		want     string
	}{
		{"prefix without id", FacadeConfig{ScopePrefix: "api://x"}, []string{"urn:y"}, noID},
		{"secret without id", FacadeConfig{ClientSecret: secret.New("s")}, nil, noID},
		{"resource without id", FacadeConfig{UpstreamResource: testUpstreamRes}, nil, noID},
		{"spaced prefix", FacadeConfig{ClientID: testClientID, ScopePrefix: "api://App https://graph.microsoft.com"},
			nil, `facade scope prefix "api://App https://graph.microsoft.com" is not a scope token`},
		{"quoted prefix", FacadeConfig{ClientID: testClientID, ScopePrefix: `api://"app`}, nil,
			`facade scope prefix "api://\"app" is not a scope token`},
		{"prefix beyond ASCII", FacadeConfig{ClientID: testClientID, ScopePrefix: "api://\u00e9"}, nil,
			"facade scope prefix \"api://\u00e9\" is not a scope token"},
		{"prefix with a break", FacadeConfig{ClientID: testClientID, ScopePrefix: "api://app\n"}, nil,
			`facade scope prefix "api://app\n" is not a scope token`},
		{"spaced resource", FacadeConfig{ClientID: testClientID, UpstreamResource: "https://api.example/A "}, nil,
			`facade upstream resource "https://api.example/A " is not an absolute URI without a fragment`},
		{"foreign scope", FacadeConfig{ClientID: testClientID, ScopePrefix: "api://app"},
			[]string{testRead, "API://app/x"},
			`required scope "API://app/x" names a resource outside the facade scope prefix`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := problems.New(ErrInvalidConfig)
			tc.facade.validate(p, tc.required)
			if got := recorded(p); len(got) != 1 || !errors.Is(got[0], ErrInvalidConfig) ||
				got[0].Error() != ErrInvalidConfig.Error()+": "+tc.want {
				t.Fatalf("validate = %v, want one problem, ErrInvalidConfig: %s", got, tc.want)
			}
		})
	}
}

// TestFacadeConfigValidateEveryProblem names each problem of a facade, a malformed
// scope left to its own check, and none of one whose scopes are under its prefix.
func TestFacadeConfigValidateEveryProblem(t *testing.T) {
	for want, tc := range map[int]struct {
		facade   FacadeConfig
		required []string
	}{
		0: {FacadeConfig{ClientID: testClientID, ScopePrefix: "api://x/"}, []string{"api://x/read", testRead}},
		3: {FacadeConfig{ScopePrefix: "a b", UpstreamResource: "c"}, []string{"urn:x", "urn:y"}},
		4: {FacadeConfig{ClientID: testClientID, ClientSecret: secret.New("s"), ScopePrefix: "a b",
			UpstreamResource: "c"}, []string{"urn:x", "urn:y", " d", "d ", "", " "}},
	} {
		p := problems.New(ErrInvalidConfig)
		tc.facade.validate(p, tc.required)
		if len(recorded(p)) != want {
			t.Errorf("validate(%+v, %q) = %v, want %d problems", tc.facade, tc.required, recorded(p), want)
		}
	}
}

func TestResourceURI(t *testing.T) {
	for s, want := range map[string]bool{
		testUpstreamRes: true, "urn:example:api": true, "http://api.example/?x=1": true,
		"not-a-uri": false, "https://api.example/#": false, "urn:a b": false,
		"https://api.example/#f": false, "https://api.example/%zz": false,
	} {
		if got := resourceURI(s); got != want {
			t.Errorf("resourceURI(%q) = %v, want %v", s, got, want)
		}
	}
}

// ExampleFacadeConfig enables the authorization server facade in front of
// Microsoft Entra ID and mounts its endpoints beside /mcp.
func ExampleFacadeConfig() {
	mcpHandler := http.NotFoundHandler()
	clientSecret := secret.New("the client secret of the Entra app")
	gate, err := New(&Config{
		Mode: ModeOAuth,
		OAuth: OAuthConfig{
			Issuer:    "https://login.microsoftonline.com/contoso/v2.0",
			Audience:  "api://orders",
			PublicURL: "https://mcp.example.com",
			Facade: FacadeConfig{
				ClientID:     "orders-mcp",
				ClientSecret: clientSecret,
				ScopePrefix:  "api://orders",
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", gate.Middleware(mcpHandler))
	gate.Mount(mux, "/mcp") // metadata, /authorize, /register, /token
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://mcp.example.com/register", strings.NewReader(`{"redirect_uris":["http://127.0.0.1:8765/cb"]}`)))
	fmt.Println(w.Code)
	// Output: 201
}

// FuzzFacadeServeMetadata checks that a strict reader reads back the document of any
// request host: the issuer and the endpoints under it, as written.
func FuzzFacadeServeMetadata(f *testing.F) {
	for _, host := range []string{
		"mcp.example.com", "", `a"b\c`, "h\xff", "\u2028<&>", "[::1]:8443", "x\x00y\x7f", "\xed\xa0\x80", `\ud800`,
	} {
		f.Add(host)
	}
	f.Fuzz(func(t *testing.T, host string) {
		fac := testFacade(t, facadeConfig(newFakeIDP(t)))
		r := newReq(t, http.MethodGet, pathServerMetadata, http.NoBody)
		r.Host = host
		w := serve(http.HandlerFunc(fac.serveMetadata), r)
		origin := "http://" + host
		want := object(
			textMember(metaIssuer, origin), textMember(metaAuthorizationEndpoint, origin+pathAuthorize),
			textMember(metaTokenEndpoint, origin+pathToken), textMember("registration_endpoint", origin+pathRegister),
			arrayMember("scopes_supported", testScopeMemory, scopeOfflineAccess),
			arrayMember("response_types_supported", responseTypeCode),
			arrayMember("grant_types_supported", grantAuthorizationCode, oauthwire.GrantRefreshToken),
			arrayMember("token_endpoint_auth_methods_supported", authMethodNone),
			arrayMember("code_challenge_methods_supported", pkceMethodS256))
		if got := readBack(t, w.Body.Bytes()); w.Code != http.StatusOK || !slices.Equal(got, want) {
			t.Fatalf("metadata of host %q = %d %s, read back as %q, want 200 %q", host, w.Code, w.Body, got, want)
		}
	})
}
