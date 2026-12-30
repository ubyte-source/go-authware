package authware

import (
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// requestAuthorize answers the authorization request with rawQuery through f.
func requestAuthorize(t *testing.T, f *facade, rawQuery string) *httptest.ResponseRecorder {
	t.Helper()
	r := newReq(t, http.MethodGet, testMCPOrigin+pathAuthorize+"?"+rawQuery, http.NoBody)
	return serveStale(f.serveAuthorize, r, headerCacheControl)
}

// upstreamAuthorize splits the redirect in w into its endpoint and its query, which is
// encoded as a form.
func upstreamAuthorize(tb testing.TB, w *httptest.ResponseRecorder) (endpoint string, query url.Values) {
	tb.Helper()
	loc, err := url.Parse(w.Header().Get(headerLocation))
	if w.Code != http.StatusFound || err != nil || loc.RawQuery != loc.Query().Encode() || len(w.Header()) != 2 ||
		w.Header().Get("Cache-Control") != oauthwire.CacheNoStore || w.Body.Len() != 0 {
		tb.Fatalf("authorize = %d %v %s %v, want 302 with no-store and the Location alone", w.Code, w.Header(), w.Body,
			err)
	}
	return loc.Scheme + "://" + loc.Host + loc.Path, loc.Query()
}

// TestFacadeServeAuthorizePassesTheContext discovers the upstream endpoints under the
// context of the request, whose answer names the one of them that it redirects to.
func TestFacadeServeAuthorizePassesTheContext(t *testing.T) {
	var fetches atomic.Int32
	cfg := facadeConfig(newFakeIDP(t))
	cfg.HTTPClient.Transport = markCounting(&fetches, cfg.HTTPClient.Transport)
	r := newReq(t, http.MethodGet, testMCPOrigin+pathAuthorize+"?"+claudeAuthorizeQuery().Encode(), http.NoBody)
	w := serveStale(testFacade(t, cfg).serveAuthorize, r.WithContext(marked(t)), headerLocation)
	if endpoint, _ := upstreamAuthorize(t, w); endpoint != testIDPAuthorize || fetches.Load() != 1 {
		t.Fatalf("authorize redirects to %s after %d marked fetches, want %s after 1", endpoint, fetches.Load(),
			testIDPAuthorize)
	}
}

// TestFacadeServeAuthorizeKeepsEndpointQuery relays the parameters of the authorization
// endpoint in place of those the client sends under their names, and none that another
// client sent before.
func TestFacadeServeAuthorizeKeepsEndpointQuery(t *testing.T) {
	idp := newFakeIDP(t)
	idp.doc = func() (int, string) {
		return http.StatusOK, `{"issuer":"` + testIDPIssuer + `","authorization_endpoint":"` + testIDPAuthorize +
			`?p=b2c_1_signin&p=2&prompt=login","token_endpoint":"` + testIDPToken + `"}`
	}
	fac, q := testFacade(t, facadeConfig(idp)), claudeAuthorizeQuery()
	q.Set("p", "attacker_policy")
	q.Set("prompt", "none")
	for _, state := range []string{"state-1", ""} {
		if state == "" {
			q.Del("state")
		}
		endpoint, got := upstreamAuthorize(t, requestAuthorize(t, fac, q.Encode()))
		if endpoint != testIDPAuthorize || !slices.Equal(got["p"], []string{"b2c_1_signin", "2"}) ||
			!slices.Equal(got["prompt"], []string{"login"}) || got.Get("state") != state {
			t.Fatalf("authorize redirect = %s?%v, want %s with p=b2c_1_signin&p=2, prompt=login and the state %q",
				endpoint, got, testIDPAuthorize, state)
		}
	}
}

// TestFacadeServeAuthorizeRejects refuses a request without redirecting it or asking
// the issuer for its endpoints.
func TestFacadeServeAuthorizeRejects(t *testing.T) {
	const badChallenge = "code_challenge must be a base64url SHA-256 digest"
	valid := claudeAuthorizeQuery()
	hashed := valid.Get(paramCodeChallenge)
	for name, tc := range map[string]struct{ query, code, desc string }{
		"bad escape": {valid.Encode() + "&x=%zz", "invalid_request", "malformed or repeated parameters"},
		"no redirect": {without(valid, paramRedirectURI).Encode(), codeInvalidRequest,
			"redirect_uri must be an https or loopback http URL"},
		"request object": {valid.Encode() + "&request=eyJhbGciOiJub25lIn0.e30.", codeInvalidRequest,
			"request objects are not supported"},
		"no response type": {without(valid, paramResponseType).Encode(), unsupportedResponse,
			"response_type must be code"},
		"no method": {without(valid, paramCodeChallengeMethod).Encode(), codeInvalidRequest,
			"code_challenge_method must be S256"},
		"no challenge": {without(valid, paramCodeChallenge).Encode(), codeInvalidRequest, badChallenge},
		"standard alphabet": {with(valid, paramCodeChallenge, "+"+hashed[1:]).Encode(), codeInvalidRequest,
			badChallenge},
		"short challenge": {with(valid, paramCodeChallenge, hashed[1:]).Encode(), codeInvalidRequest, badChallenge},
		"verifier":        {with(valid, paramCodeChallenge, "a"+hashed).Encode(), codeInvalidRequest, badChallenge},
	} {
		idp := newFakeIDP(t)
		w := requestAuthorize(t, testFacade(t, facadeConfig(idp)), tc.query)
		if code, desc := oauthRefusal(t, w); w.Code != http.StatusBadRequest || code != tc.code || desc != tc.desc ||
			w.Header().Get(headerLocation) != "" || idp.discoveries.Load() != 0 {
			t.Errorf("%s: authorize = %d %s, Location %q after %d discoveries; want 400 %s %q, no Location, no "+
				"discovery", name, w.Code, w.Body, w.Header().Get(headerLocation), idp.discoveries.Load(), tc.code,
				tc.desc)
		}
	}
}

// TestCheckAuthorize refuses every response type but code, the hybrid one among them,
// and every challenge method but S256, plain among them.
func TestCheckAuthorize(t *testing.T) {
	refused := func(param, value, code string) {
		if e := checkAuthorize(with(claudeAuthorizeQuery(), param, value)); e == nil || e.code != code {
			t.Errorf("checkAuthorize(%s=%q) = %+v, want %s", param, value, e, code)
		}
	}
	for _, responseType := range append(near("code"), "code id_token") {
		refused(paramResponseType, responseType, unsupportedResponse)
	}
	for _, param := range []string{paramRequest, paramRequestURI} {
		refused(param, "", codeInvalidRequest)
	}
	for _, method := range append(near("S256"), "plain") {
		refused(paramCodeChallengeMethod, method, codeInvalidRequest)
	}
}

// TestFacadeServeAuthorizeUnavailable answers 503, never a redirect, when the issuer
// fails and while that failure backs off, without asking it again, and redirects then.
func TestFacadeServeAuthorizeUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		idp := newFakeIDP(t)
		up := idp.doc
		idp.doc = func() (int, string) { return http.StatusInternalServerError, "" }
		f := testFacade(t, facadeConfig(idp))
		for range 2 {
			w := requestAuthorize(t, f, claudeAuthorizeQuery().Encode())
			if !unavailableAnswer(t, w) || w.Header().Get(headerLocation) != "" || idp.discoveries.Load() != 1 {
				t.Fatalf("authorize = %d %v %s after %d discoveries; want the 503 to retry in 30s, no Location, "+
					"after 1", w.Code, w.Header(), w.Body, idp.discoveries.Load())
			}
		}
		idp.doc = up
		time.Sleep(fetchPause)
		if w := requestAuthorize(t, f, claudeAuthorizeQuery().Encode()); w.Code != http.StatusFound {
			t.Fatalf("authorize once the issuer answers and the pause is over = %d %s, want 302", w.Code, w.Body)
		}
	})
}

// headerLocation names a redirect target.
const headerLocation = "Location"

// FuzzFacadeServeAuthorize answers structured authorization requests with a
// reference: a redirect upstream in its client's terms exactly when every
// check passes, and otherwise a 400 without a Location; it logs none.
func FuzzFacadeServeAuthorize(f *testing.F) {
	_, codeChallenge := pkcePair("claude")
	for _, seed := range []struct {
		pick                                 uint8
		responseType, method, pkce, scope, x string
	}{
		{0, responseTypeCode, pkceMethodS256, codeChallenge, testScopeMemory, ""},
		{1, responseTypeCode, pkceMethodS256, codeChallenge, "", "resource=r&state=YWJj/w=="},
		{0, "token", pkceMethodS256, codeChallenge, "", ""},
		{0, responseTypeCode, "plain", codeChallenge, "", ""},
		{0, responseTypeCode, pkceMethodS256, codeChallenge + "=", "", ""},
		{0, responseTypeCode, pkceMethodS256, " " + codeChallenge + " ", "", ""},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "memory https://graph.microsoft.com/.default", ""},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "openid " + testScopePrefix + "/x urn:x", ""},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "memory\turn:other:admin", ""},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "", "redirect%5Furi=https://evil.example/cb"},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "", "audience=x&claims=%7B%7D&nonce=n&prompt=login" +
			"&x-unknown=1&client_secret=s&client_assertion=jwt&login_hint=h/"},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "", "request_uri=https://evil.example/r"},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "openid", "state="},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "memory+x,y", "state=a%3Bb"},
		{0, responseTypeCode, pkceMethodS256, codeChallenge, "", "state=a;b"},
		{2, responseTypeCode, pkceMethodS256, codeChallenge, "", "x=%zz"},
	} {
		f.Add(seed.pick, seed.responseType, seed.method, seed.pkce, seed.scope, seed.x)
	}
	redirects := redirectCases()
	for pick := range redirects {
		f.Add(uint8(pick), responseTypeCode, pkceMethodS256, codeChallenge, "", "")
	}
	f.Fuzz(func(t *testing.T, pick uint8, responseType, method, pkce, scope, extra string) {
		fac := testFacade(t, silent(t, facadeConfig(newFakeIDP(t))))
		redirect := redirects[int(pick)%len(redirects)]
		raw := url.Values{
			paramRedirectURI: {redirect.uri}, paramResponseType: {responseType}, paramCodeChallengeMethod: {method},
			paramCodeChallenge: {pkce}, oauthwire.ParamScope: {scope}, oauthwire.ParamClientID: {"any"},
		}.Encode() + "&" + extra
		r := newReq(t, http.MethodGet, testMCPOrigin+pathAuthorize, http.NoBody)
		r.URL.RawQuery = raw
		w := serve(http.HandlerFunc(fac.serveAuthorize), r)
		want, code := referenceAuthorize(raw, redirect)
		if code != "" {
			if w.Code != http.StatusBadRequest || w.Header().Get(headerLocation) != "" || oauthErrorCode(t, w) != code {
				t.Fatalf("authorize(%s) = %d %s, Location %q, want 400 %s without a Location", raw, w.Code,
					w.Body, w.Header().Get(headerLocation), code)
			}
			return
		}
		endpoint, got := upstreamAuthorize(t, w)
		if endpoint != testIDPAuthorize || !maps.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("authorize(%s) = %s?%v, want %s?%v", raw, endpoint, got, testIDPAuthorize, want)
		}
	})
}

// The scope parameter the facade qualifies upstream, and the OAuth error code of a
// response type it does not serve.
const (
	formScope           = "scope"
	unsupportedResponse = "unsupported_response_type"
)

// referenceAuthorize returns the upstream query the facade redirects the
// query raw to, or the OAuth error code of its refusal; redirect is the case
// of its redirect_uri.
func referenceAuthorize(raw string, redirect redirectCase) (want url.Values, code string) {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil, codeInvalidRequest
	}
	if code = refusedAuthorize(vals, redirect.valid); code != "" {
		return nil, code
	}
	scope, ok := referenceScope(vals.Get(oauthwire.ParamScope))
	if !ok {
		return nil, testInvalidScope
	}
	want = url.Values{formClientID: {testFacadeClient}, formScope: {scope}}
	for _, k := range []string{
		paramResponseType, "redirect_uri", "state", "code_challenge", "code_challenge_method", "nonce", "prompt",
		"login_hint",
	} {
		if v, ok := vals[k]; ok {
			want[k] = v
		}
	}
	return want, ""
}

// refusedAuthorize returns the OAuth error code of the refusal of vals, whose
// redirect_uri is valid as redirectValid says, or "" when each parameter comes
// once and they ask for a code with an S256 challenge and no request object.
func refusedAuthorize(vals url.Values, redirectValid bool) string {
	for _, v := range vals {
		if len(v) != 1 {
			return codeInvalidRequest
		}
	}
	switch {
	case vals.Has("request") || vals.Has("request_uri") || !redirectValid:
		return codeInvalidRequest
	case vals.Get("response_type") != "code":
		return unsupportedResponse
	case vals.Get("code_challenge_method") != "S256" || !s256Challenge(vals.Get("code_challenge")):
		return codeInvalidRequest
	}
	return ""
}

// s256Challenge reports whether pkce is a SHA-256 digest in strict unpadded
// base64url on one line.
func s256Challenge(pkce string) bool {
	sum, err := base64.RawURLEncoding.Strict().DecodeString(pkce)
	return err == nil && len(sum) == sha256.Size && !strings.ContainsAny(pkce, "\r\n")
}

// referenceScope returns the upstream scope of an authorization request that
// asks for scope, or false when one of its scopes is malformed or names
// another resource.
func referenceScope(scope string) (string, bool) {
	requested := spaceFields(scope)
	if len(requested) == 0 {
		requested = []string{testScopeMemory}
	}
	return referenceUpstreamScope([]string{scopeOpenID, scopeOfflineAccess}, requested)
}

// TestValidChallenge accepts the digest of a published example and refuses an empty
// one, one of 31 bytes, 43 bytes that end in a line break, and the example one letter
// longer, with either unused bit set and with a line break.
func TestValidChallenge(t *testing.T) {
	const example = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	for c, want := range map[string]bool{
		example: true, strings.Repeat("A", minVerifier-1): false, example + "A": false,
		example[:minVerifier-1] + "N": false, example[:minVerifier-1] + "O": false,
		example + "\n": false, example[:minVerifier/2] + "\r" + example[minVerifier/2:]: false,
		strings.Repeat("A", minVerifier-1) + "\n": false, "": false,
	} {
		if got := validChallenge(c); got != want {
			t.Errorf("validChallenge(%q) = %v, want %v", c, got, want)
		}
	}
}
