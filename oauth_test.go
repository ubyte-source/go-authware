package authware

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/hmac"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// newTestOAuth builds the authenticator of oc, prepared with client as its HTTP
// client; it fails tb when oc is invalid.
func newTestOAuth(tb testing.TB, oc *OAuthConfig, client *http.Client) *oauthAuthenticator {
	tb.Helper()
	cfg, err := (&Config{Mode: ModeOAuth, OAuth: *oc, HTTPClient: client}).prepare()
	if err != nil {
		tb.Fatalf("prepare = %v, want a valid config", err)
	}
	prepared := &cfg.OAuth
	return newOAuthAuthenticator(prepared, prepared.keys(func() *issuer { return newIssuer(cfg) }))
}

// jwksOAuth configures the JWKS served at testJWKSURL.
func jwksOAuth() *OAuthConfig {
	return &OAuthConfig{Issuer: testIssuerURL, Audience: testMCPServer, JWKSURL: testJWKSURL}
}

// hmacOAuth configures HMAC verification with testLongSecret.
func hmacOAuth() *OAuthConfig {
	return &OAuthConfig{Issuer: testIssuerURL, Audience: testMCPServer, HMACSecret: secret.New(testLongSecret)}
}

// Literals of the OAuth tests: key ids, and the JWKS requests once a refetch ran.
const (
	kidA             = "a"
	kidR             = " r of a Long name\x7f, past the 64 bytes that a cut might keep of a text="
	hitsAfterRefetch = 3
)

func TestOAuthConfigValidate(t *testing.T) {
	const plainURL, plain = "http://idp.example", `: insecure URL: scheme "http" to host "idp.example"`
	tests := []struct {
		name string
		edit func(o *OAuthConfig)
		want string
	}{
		{"plain jwks", func(o *OAuthConfig) { o.HMACSecret, o.JWKSURL = secret.Value{}, plainURL },
			"oauth JWKS URL" + plain},
		{"plain issuer", func(o *OAuthConfig) { o.HMACSecret, o.Issuer = secret.Value{}, plainURL },
			"oauth issuer" + plain},
		{"issuer userinfo of a facade", func(o *OAuthConfig) {
			o.HMACSecret, o.Issuer, o.Facade.ClientID = secret.Value{}, "https://user:pw@idp.example", testClientID
		}, "oauth issuer: insecure URL: userinfo not allowed"},
		{"negative skew", func(o *OAuthConfig) { o.ClockSkew = -time.Second }, "oauth clock skew is negative"},
		{"negative ttl", func(o *OAuthConfig) { o.KeysCacheTTL = -time.Second }, "oauth keys cache TTL is negative"},
		{"negative timeout", func(o *OAuthConfig) { o.FetchTimeout = -time.Second },
			"oauth fetch timeout is negative"},
		{"public userinfo", func(o *OAuthConfig) { o.PublicURL = "https://user@public.example" },
			"public URL: insecure URL: userinfo not allowed"},
		{"public path", func(o *OAuthConfig) { o.PublicURL = testHTTPS + "/" },
			"public URL must be an origin: scheme://host[:port], lower case, without the default port"},
		{"plain resource", func(o *OAuthConfig) { o.Resource.Identifier = plainURL }, "resource identifier" + plain},
		{"resource userinfo", func(o *OAuthConfig) { o.Resource.Identifier = "https://user@mcp.example" },
			"resource identifier: insecure URL: userinfo not allowed"},
		{"plain server", func(o *OAuthConfig) { o.Resource.AuthorizationServers = []string{plainURL} },
			"authorization server" + plain},
		{"facade servers", func(o *OAuthConfig) {
			o.Facade.ClientID, o.Resource.AuthorizationServers = testClientID, []string{testIssuerURL}
		}, "authorization servers and facade client ID are exclusive"},
		{"facade audience", func(o *OAuthConfig) { o.Facade.ClientID = o.Audience },
			"oauth audience equal to the facade client ID needs required scopes or the at+jwt type"},
		{"facade uri scope", func(o *OAuthConfig) {
			o.Facade.ClientID, o.RequiredScopes = testClientID, []string{"https://api.example.com/read"}
		}, `required scope "https://api.example.com/read" names a resource outside the facade scope prefix`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validOAuth()
			tc.edit(&cfg.OAuth)
			got, err := cfg.prepare()
			if got != nil || err == nil || !errors.Is(err, ErrInvalidConfig) ||
				err.Error() != "authware: invalid config: "+tc.want {
				t.Fatalf("prepare = %+v, %v, want nil, ErrInvalidConfig: %s", got, err, tc.want)
			}
		})
	}
}

// TestOAuthConfigValidateFacadeAudience accepts the facade client ID as the
// audience with a required scope or the at+jwt type, and any other audience
// without; a config with neither audience nor facade names only the audience.
func TestOAuthConfigValidateFacadeAudience(t *testing.T) {
	for name, edit := range map[string]func(o *OAuthConfig){
		"scope":  func(o *OAuthConfig) { o.Facade.ClientID, o.RequiredScopes = o.Audience, []string{testRead} },
		"at+jwt": func(o *OAuthConfig) { o.Facade.ClientID, o.RequireAccessTokenType = o.Audience, true },
		"scope and at+jwt": func(o *OAuthConfig) {
			o.Facade.ClientID, o.RequiredScopes, o.RequireAccessTokenType = o.Audience, []string{testRead}, true
		},
		"longer audience": func(o *OAuthConfig) { o.Facade.ClientID, o.Audience = o.Audience, o.Audience+"x" },
		"audience's case": func(o *OAuthConfig) { o.Facade.ClientID = strings.ToUpper(o.Audience) },
	} {
		cfg := validOAuth()
		edit(&cfg.OAuth)
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate(%s) = %v, want nil", name, err)
		}
	}
	cfg := validOAuth()
	cfg.OAuth.Audience = ""
	err := cfg.Validate()
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "oauth audience is required") ||
		strings.Contains(err.Error(), "facade") {
		t.Errorf("Validate(no audience, no facade) = %v, want only the required audience", err)
	}
}

// TestOAuthConfigInUseNegative reports a negative duration, which no mode accepts,
// as a setting in use.
func TestOAuthConfigInUseNegative(t *testing.T) {
	for name, o := range map[string]OAuthConfig{
		"ClockSkew": {ClockSkew: -1}, "KeysCacheTTL": {KeysCacheTTL: -1}, "FetchTimeout": {FetchTimeout: -1},
	} {
		if !o.inUse() {
			t.Errorf("inUse(%s of -1ns) = false, want true", name)
		}
	}
}

// TestOAuthConfigKeys reaches no issuer for the key of an HMAC secret.
func TestOAuthConfigKeys(t *testing.T) {
	k := hmacOAuth().keys(func() *issuer {
		t.Error("keys(HMAC) built the issuer, want none")
		return nil
	})
	if _, ok := k.(*hmacKey); !ok {
		t.Fatalf("keys(HMAC) = %T, want the HMAC key", k)
	}
}

// TestCheckOrigin expects each refusal as one ErrInvalidConfig: wrapping
// ErrInsecureURL for the outbound URL policy, else naming the origin form.
func TestCheckOrigin(t *testing.T) {
	const notOrigin = "public URL must be an origin"
	for raw, want := range map[string]error{
		testHTTPS:                      nil,
		"https://api.example:8443":     nil,
		"https://example.com:80":       nil,
		"https://example.com:44":       nil,
		"https://example.com:444":      nil,
		"https://example.com:65535":    nil,
		"http://localhost:8080":        nil,
		"http://localhost:443":         nil,
		"https://[::1]":                nil,
		"https://[::1]:1":              nil,
		"http://public.example":        ErrInsecureURL,
		"https://user@example.com":     ErrInsecureURL,
		testHTTPS + "/":                ErrInvalidConfig,
		"HTTPS://example.com":          ErrInvalidConfig,
		"https://Example.COM":          ErrInvalidConfig,
		"https://[FE80::1]":            ErrInvalidConfig,
		"https://example.com:443":      ErrInvalidConfig,
		"http://localhost:80":          ErrInvalidConfig,
		"https://example.com:":         ErrInvalidConfig,
		"https://example.com:0443":     ErrInvalidConfig,
		"https://example.com:0":        ErrInvalidConfig,
		"https://example.com:65536":    ErrInvalidConfig,
		"https://example.com?x":        ErrInvalidConfig,
		"https://example.com#frag":     ErrInvalidConfig,
		"http://localhost:8080/app":    ErrInvalidConfig,
		"https://example.com:8443/app": ErrInvalidConfig,
	} {
		p := problems.New(ErrInvalidConfig)
		checkOrigin(p, raw)
		got, err := recorded(p), p.Err()
		insecure := errors.Is(want, ErrInsecureURL)
		if !errors.Is(err, want) || errors.Is(err, ErrInsecureURL) != insecure ||
			(err != nil && (len(got) != 1 || !errors.Is(err, ErrInvalidConfig) ||
				insecure == strings.Contains(err.Error(), notOrigin))) {
			t.Errorf("checkOrigin(%q) = %v, want one ErrInvalidConfig matching %v", raw, err, want)
		}
	}
}

// jwksFixture serves one key of each kind and signs tokens with them.
type jwksFixture struct {
	srv     *jwksServer
	members map[string]any
	kids    map[string]string
}

// newJWKSFixture returns a fixture whose RSA key is named rsaKid.
func newJWKSFixture(tb testing.TB, rsaKid string) *jwksFixture {
	tb.Helper()
	ed := mustEdKey(tb)
	f := &jwksFixture{
		members: map[string]any{
			algRS256: testRSAKey(), algRS384: testRSAKey(), algRS512: testRSAKey(),
			algPS256: testRSAKey(), algPS384: testRSAKey(), algPS512: testRSAKey(),
			algES256: mustECKey(tb, elliptic.P256()), algES384: mustECKey(tb, elliptic.P384()),
			algES512: mustECKey(tb, elliptic.P521()), algEdDSA: ed,
		},
		kids: map[string]string{algRS256: rsaKid, algES256: "e256", algES384: "e384", algES512: "e521", algEdDSA: "ed"},
	}
	jwks := make([]map[string]any, 0, len(f.kids))
	for alg, kid := range f.kids {
		jwks = append(jwks, publicJWK(tb, f.key(tb, alg), map[string]any{memberKid: kid}))
	}
	f.srv = newJWKSServer(tb, jwksDocument(tb, jwks...))
	return f
}

func (f *jwksFixture) sign(tb testing.TB, alg string, claims map[string]any) string {
	tb.Helper()
	kid := f.kids[alg]
	if kid == "" {
		kid = f.kids[algRS256]
	}
	return signToken(tb, alg, f.key(tb, alg), kid, claims)
}

// key returns the private key of alg.
func (f *jwksFixture) key(tb testing.TB, alg string) any {
	tb.Helper()
	k, ok := f.members[alg]
	if !ok {
		tb.Fatalf("key(%s) found none, want a fixture key", alg)
	}
	return k
}

// tokenOutcome is the identity of a validated token: its mode, subject,
// scopes joined by spaces, and claims text; the zero value stands for none.
type tokenOutcome struct {
	mode                    Mode
	subject, grants, claims string
}

func outcomeOf(id *Identity) tokenOutcome {
	if id == nil {
		return tokenOutcome{}
	}
	return tokenOutcome{mode: id.mode, subject: id.subject, grants: strings.Join(id.scopes, " "), claims: id.claims}
}

// TestOAuthAuthenticatorValidateToken verifies, at testUnix, a token over 12 KiB of
// each key of the fixture, and refuses each with the payload of another token.
func TestOAuthAuthenticatorValidateToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(testUnix, 0)))
		f := newJWKSFixture(t, kidR)
		a := newTestOAuth(t, jwksOAuth(), f.srv.client())
		claims := claimsWith(map[string]any{"pad": strings.Repeat("p", 10<<10)})
		want := tokenOutcome{mode: ModeOAuth, subject: testUser, grants: testRead + " " + testWrite,
			claims: mustJSON(t, claims)}
		for alg := range f.members {
			token := f.sign(t, alg, claims)
			id, err := a.validateToken(t.Context(), token)
			if got := outcomeOf(id); err != nil || got != want {
				t.Errorf("validateToken(%s) = %+v, %v, want %+v", alg, got, err, want)
			}
			other := f.sign(t, alg, claimsWith(map[string]any{claimSub: testAdmin}))
			parts, otherParts := strings.Split(token, jwsSeparator), strings.Split(other, jwsSeparator)
			forged := parts[0] + jwsSeparator + otherParts[1] + jwsSeparator + parts[2]
			if id, err := a.validateToken(t.Context(), forged); id != nil || !errors.Is(err, errSignature) {
				t.Errorf("validateToken(%s, swapped payload) = %+v, %v, want nil, errSignature", alg, id, err)
			}
		}
		if hits := f.srv.hits.Load(); hits != 1 {
			t.Errorf("JWKS requests = %d, want 1", hits)
		}
	})
}

// TestOAuthAuthenticatorValidateTokenSlowKeys judges the times of a token once its key
// has arrived: one that expires while the keys are fetched is refused, and one that
// becomes valid meanwhile admitted.
func TestOAuthAuthenticatorValidateTokenSlowKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slow, skew = 9 * time.Second, 30 * time.Second
		srv := newJWKSServer(t, jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: kidA})))
		client := srv.client()
		served := client.Transport
		client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			time.Sleep(slow)
			return served.RoundTrip(r)
		})
		for _, tc := range []struct {
			claim string
			from  time.Duration
			want  error
		}{
			{claimExp, slow - skew - time.Second, ErrTokenExpired}, {claimExp, slow - skew, nil},
			{claimNbf, slow + skew, nil}, {claimNbf, slow + skew + time.Second, errNotYetValid},
		} {
			claims := liveClaims()
			claims[tc.claim] = time.Now().Add(tc.from).Unix()
			token := signToken(t, algRS256, testRSAKey(), kidA, claims)
			id, err := newTestOAuth(t, jwksOAuth(), client).validateToken(t.Context(), token)
			if !errors.Is(err, tc.want) || (id == nil) != (tc.want != nil) {
				t.Errorf("validateToken(%s %v from now) after a fetch of 9s = %+v, %v, want %v", tc.claim, tc.from, id,
					err, tc.want)
			}
		}
	})
}

// TestOAuthAuthenticatorValidateTokenAccessType requires, at testUnix, the
// at+jwt type of the header when the config asks for it, before it fetches a key.
func TestOAuthAuthenticatorValidateTokenAccessType(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(testUnix, 0)))
		oc := hmacOAuth()
		oc.RequireAccessTokenType = true
		a := newTestOAuth(t, oc, nil)
		for header, want := range map[string]error{
			`{"alg":"HS256","typ":"at+jwt"}`: nil, `{"alg":"HS256"}`: errTokenType,
		} {
			claims := claimsWith(map[string]any{"pad": strings.Repeat("p", 10<<10)})
			token := signRaw(t, algHS256, []byte(testLongSecret), header, mustJSON(t, claims))
			id, err := a.validateToken(t.Context(), token)
			if !errors.Is(err, want) || (err == nil) == (id == nil) {
				t.Errorf("validateToken(header %s) = %+v, %v, want %v and an identity only without error", header, id,
					err, want)
			}
		}
		oc = jwksOAuth()
		oc.RequireAccessTokenType = true
		f := newJWKSFixture(t, kidR)
		_, err := newTestOAuth(t, oc, f.srv.client()).validateToken(t.Context(), f.sign(t, algRS256, testClaims()))
		const refusal = "invalid JWT typ header: at+jwt required"
		if hits := f.srv.hits.Load(); err == nil || err.Error() != refusal || hits != 0 {
			t.Errorf("validateToken(no type) = %v after %d requests, want %s after none", err, hits, refusal)
		}
	})
}

// TestOAuthAuthenticatorValidateTokenAlgorithms accepts an access token without a kid
// under each algorithm that one key of the set fits, and refuses the HMAC ones before
// it fetches a key.
func TestOAuthAuthenticatorValidateTokenAlgorithms(t *testing.T) {
	f := newJWKSFixture(t, kidR)
	a := newTestOAuth(t, jwksOAuth(), f.srv.client())
	for _, alg := range []string{algHS256, algHS384, algHS512} {
		mac := signToken(t, alg, []byte(testLongSecret), "", liveClaims())
		id, err := a.validateToken(t.Context(), mac)
		if id != nil || !errors.Is(err, errUnsupportedAlg) || f.srv.hits.Load() != 0 ||
			err.Error() != "unsupported JWT algorithm: not verified in this mode" {
			t.Errorf("validateToken(%s) = %+v, %v after %d requests, want nil and the refusal of the mode after none",
				alg, id, err, f.srv.hits.Load())
		}
	}
	for alg, key := range f.members {
		token := signRaw(t, alg, key, `{"alg":"`+alg+`","typ":"at+jwt"}`, mustJSON(t, liveClaims()))
		if id, err := a.validateToken(t.Context(), token); err != nil || id.Subject() != testUser {
			t.Errorf("validateToken(%s without a kid) = %+v, %v; want an identity of %s", alg, id, err, testUser)
		}
	}
}

// TestOAuthAuthenticatorValidateTokenRenewsKeys presents a token of a key
// the set lacks: the set is refetched once per retry.After until it has it.
func TestOAuthAuthenticatorValidateTokenRenewsKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Unix(testUnix, 0)
		time.Sleep(time.Until(t0))
		keyA, keyB := testRSAKey(), testRSAKey2()
		jwkA, jwkB := publicJWK(t, keyA, map[string]any{memberKid: kidA}), publicJWK(t, keyB,
			map[string]any{memberKid: "b"})
		srv := newJWKSServer(t, jwksDocument(t, jwkA))
		a := newTestOAuth(t, jwksOAuth(), srv.client())
		tokenB := signToken(t, algRS256, keyB, "b", testClaims())
		if _, err := a.validateToken(t.Context(), tokenB); !errors.Is(err, errNoKey) || srv.hits.Load() != 2 {
			t.Fatalf("validateToken = %v after %d requests, want errNoKey after 2", err, srv.hits.Load())
		}
		srv.set(http.StatusOK, jwksDocument(t, jwkA, jwkB))
		for _, st := range []struct {
			at   time.Duration
			want error
			hits int32
		}{
			{fetchPause - time.Second, errNoKey, 2},
			{fetchPause, nil, hitsAfterRefetch},
		} {
			time.Sleep(time.Until(t0.Add(st.at)))
			if _, err := a.validateToken(t.Context(), tokenB); !errors.Is(err, st.want) || srv.hits.Load() != st.hits {
				t.Fatalf("validateToken(+%v) = %v after %d requests, want %v after %d", st.at, err, srv.hits.Load(),
					st.want, st.hits)
			}
		}
		time.Sleep(fetchPause)
		noKid := signToken(t, algRS256, keyA, "", testClaims())
		if _, err := a.validateToken(t.Context(), noKid); !errors.Is(err, errAmbiguousKey) ||
			srv.hits.Load() != hitsAfterRefetch {
			t.Fatalf("validateToken(no kid, two keys) = %v after %d requests, want errAmbiguousKey after 3", err,
				srv.hits.Load())
		}
	})
}

// liveClaims returns testClaims valid for the next hour of the clock.
func liveClaims() map[string]any {
	return claimsWith(map[string]any{claimExp: time.Now().Add(time.Hour).Unix()})
}

// liveToken signs testClaims, valid for the next hour, with members replaced.
func liveToken(tb testing.TB, members map[string]any) string {
	tb.Helper()
	c := liveClaims()
	maps.Copy(c, members)
	return signToken(tb, algHS256, []byte(testLongSecret), "", c)
}

// scopedOAuth requires testRead and testWrite.
func scopedOAuth(tb testing.TB) *oauthAuthenticator {
	tb.Helper()
	oc := hmacOAuth()
	oc.RequiredScopes = []string{testRead, testWrite}
	return newTestOAuth(tb, oc, nil)
}

// TestOAuthAuthenticatorAuthenticatePassesTheContext discovers the issuer and
// fetches its keys, again for an unknown kid, under the context of the request.
func TestOAuthAuthenticatorAuthenticatePassesTheContext(t *testing.T) {
	priv := testRSAKey()
	jwks := jwksDocument(t, publicJWK(t, priv, map[string]any{memberKid: "r"}))
	idp := newFakeIDP(t)
	idp.doc = func() (int, string) {
		return http.StatusOK, `{"issuer":"` + testIDPIssuer + `","jwks_uri":"https://` + testIDPHost + `/tenant/keys"}`
	}
	mux := http.NewServeMux()
	mux.Handle("/tenant/keys", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(jwks); err != nil {
			t.Errorf("Write = %v, want nil", err)
		}
	}))
	mux.Handle(pathRoot, idp)
	var fetches atomic.Int32
	cfg := validOAuth()
	cfg.HTTPClient = &http.Client{Transport: markCounting(&fetches, hostTransport{testIDPHost: mux})}
	cfg.OAuth.Issuer, cfg.OAuth.HMACSecret = testIDPIssuer, secret.Value{}
	g := mustGate(t, cfg)
	claims := claimsWith(map[string]any{claimIss: testIDPIssuer, claimExp: time.Now().Add(time.Hour).Unix()})
	// The discovery and the key set, then the key set again for an unknown kid.
	const firstFetches, refetches = 2, 3
	for _, tc := range []struct {
		kid   string
		want  error
		total int32
	}{{"r", nil, firstFetches}, {"unknown", errNoKey, refetches}} {
		r := newReq(t, http.MethodGet, pathRoot, http.NoBody).WithContext(marked(t))
		r.Header.Set(headerAuthorization, "Bearer "+signToken(t, algRS256, priv, tc.kid, claims))
		_, err := g.Authenticate(r)
		if !errors.Is(err, tc.want) || fetches.Load() != tc.total {
			t.Fatalf("Authenticate(kid %s) = %v after %d marked fetches, want %v after %d", tc.kid, err,
				fetches.Load(), tc.want, tc.total)
		}
	}
}

func TestOAuthAuthenticatorAuthenticate(t *testing.T) {
	oc := hmacOAuth()
	oc.Issuer, oc.Audience = testHTTPS+"/", testClientID
	other := liveToken(t, map[string]any{claimIss: oc.Issuer, claimAud: oc.Audience})
	if id, e := newTestOAuth(t, oc, nil).authenticate(bearerRequest(t, other)); e != nil || id.Subject() != testUser {
		t.Fatalf("authenticate(issuer that ends in a slash) = %+v, %v, want an identity of %s", id, e, testUser)
	}
	id, e := scopedOAuth(t).authenticate(bearerRequest(t, liveToken(t, nil)))
	if e != nil || id.Subject() != testUser || id.Mode() != ModeOAuth {
		t.Fatalf("authenticate = %+v, %v, want an OAuth identity of %s", id, e, testUser)
	}
	if sub, ok := id.ClaimString(claimSub); !ok || sub != testUser {
		t.Fatalf("ClaimString(sub) = %q, %v, want %q", sub, ok, testUser)
	}
}

// heldKeys runs meanwhile during each lookup of a key under a marked context.
type heldKeys struct {
	keyResolver

	meanwhile func()
}

func (k *heldKeys) key(ctx context.Context, kid string, alg algorithm, now time.Time) (verificationKey, error) {
	if isMarked(ctx) {
		k.meanwhile()
	}
	return k.keyResolver.key(ctx, kid, alg, now)
}

// TestOAuthAuthenticatorValidateTokenOverlapping verifies a genuine token while a
// forged one of the same size waits for its key: the forged one stays refused.
func TestOAuthAuthenticatorValidateTokenOverlapping(t *testing.T) {
	a := newTestOAuth(t, hmacOAuth(), nil)
	genuine, claims := liveToken(t, map[string]any{claimSub: "guest"}), liveClaims()
	claims[claimSub] = "admin"
	forged := signToken(t, algHS256, []byte(testWideSecret), "", claims)
	a.resolver = &heldKeys{keyResolver: a.resolver, meanwhile: func() {
		if _, err := a.validateToken(t.Context(), genuine); err != nil {
			t.Errorf("validateToken(genuine) = %v, want nil", err)
		}
	}}
	atOnce(func() {
		if id, err := a.validateToken(marked(t), forged); !errors.Is(err, errSignature) || len(genuine) != len(forged) {
			t.Errorf("validateToken(forged, %d bytes, %d the genuine) = %+v, %v, want errSignature", len(forged),
				len(genuine), id, err)
		}
	})
}

func TestOAuthAuthenticatorAuthenticateFailures(t *testing.T) {
	a := scopedOAuth(t)
	expired := liveToken(t, map[string]any{claimExp: time.Now().Add(-time.Hour).Unix()})
	tests := []struct {
		name   string
		token  string
		kind   error
		status int
		scope  string
	}{
		{"no token", "", ErrMissingCredentials, http.StatusUnauthorized, ""},
		{"first scope alone", liveToken(t, map[string]any{claimScope: testRead}), ErrInsufficientScope,
			http.StatusForbidden, testReadW},
		{"last scope alone", liveToken(t, map[string]any{claimScope: testWrite}), ErrInsufficientScope,
			http.StatusForbidden, testReadW},
		{"expired", expired, ErrTokenExpired, http.StatusUnauthorized, ""},
		{"final slash", liveToken(t, nil) + "/", errMalformedToken, http.StatusUnauthorized, ""},
		{"over max size", liveToken(t, nil) + strings.Repeat("A", tokenLimit), errTokenTooLarge,
			http.StatusUnauthorized, ""},
		{"final control", liveToken(t, nil) + "\x7f", ErrInvalidCredentials, http.StatusUnauthorized, ""},
	}
	for _, tc := range tests {
		id, e := a.authenticate(bearerRequest(t, tc.token))
		if id != nil || e == nil || !errors.Is(e, tc.kind) || e.status != tc.status || e.scope != tc.scope {
			t.Errorf("authenticate(%s) = %+v, %v, want nil, %v %d scope %q", tc.name, id, e, tc.kind, tc.status,
				tc.scope)
		}
	}
}

// TestOAuthAuthenticatorAuthenticateKeysUnavailable refuses a token for the failed
// fetch of the keys, which it names.
func TestOAuthAuthenticatorAuthenticateKeysUnavailable(t *testing.T) {
	down := newJWKSServer(t, nil)
	down.set(http.StatusBadGateway, nil)
	token := signToken(t, algRS256, testRSAKey(), kidR, liveClaims())
	id, e := newTestOAuth(t, jwksOAuth(), down.client()).authenticate(bearerRequest(t, token))
	if id != nil || e == nil || !errors.Is(e, ErrKeysUnavailable) ||
		!errorMatches(e, statusError(http.StatusBadGateway)) {
		t.Fatalf("authenticate = %+v, %v, want nil, ErrKeysUnavailable caused by the 502", id, e)
	}
}

// TestOAuthAuthenticatorAuthenticateScope refuses a scope near a required one, unless
// it is that one with a space, which separates scopes, and one that is no scope token.
func TestOAuthAuthenticatorAuthenticateScope(t *testing.T) {
	a := scopedOAuth(t)
	for _, scope := range near(testRead) {
		id, e := a.authenticate(bearerRequest(t, liveToken(t, map[string]any{claimScope: testWrite + " " + scope})))
		class := ErrInsufficientScope
		if !scopeToken(strings.TrimSpace(scope)) {
			class = ErrInvalidCredentials
		}
		if want := strings.TrimSpace(scope) == testRead; (e == nil) != want || e != nil && !errors.Is(e, class) {
			t.Errorf("authenticate(scope write %q) = %+v, %v, want it accepted: %t, or %v", scope, id, e, want, class)
		}
	}
}

// errOther is an error that no classification knows.
var errOther = errors.New("test: other")

func TestOAuthAuthenticatorTokenFailure(t *testing.T) {
	a := newOAuthAuthenticator(hmacOAuth(), nil)
	outage := failure(ErrKeysUnavailable, "verification keys unavailable", errUpstream)
	if got := a.tokenFailure(outage); got != outage {
		t.Fatalf("tokenFailure(keys unavailable) = %+v, want it unchanged", got)
	}
	tests := []struct {
		err       error
		kind      error
		msg, text string
		status    int
	}{
		{ErrTokenExpired, ErrTokenExpired, "", "authware: token expired", http.StatusUnauthorized},
		{wrapError(errIssuer), ErrInvalidCredentials, string(errIssuer),
			"authware: invalid credentials: detail: invalid token issuer", http.StatusUnauthorized},
		{errOther, ErrInvalidCredentials, "invalid token", "authware: invalid credentials: test: other",
			http.StatusUnauthorized},
	}
	for _, tc := range tests {
		e := a.tokenFailure(tc.err)
		if !errors.Is(e, tc.kind) || !errors.Is(e, tc.err) || e.msg != tc.msg || e.Error() != tc.text ||
			e.status != tc.status {
			t.Errorf("tokenFailure(%v) = %+v %q, want %v %q %q %d", tc.err, e, e, tc.kind, tc.msg, tc.text, tc.status)
		}
	}
}

// TestTokenTextNamesEveryTokenError names each tokenError constant of the package by
// its own text, and tokenFailure refuses it, and each cause known, with one value.
func TestTokenTextNamesEveryTokenError(t *testing.T) {
	named := map[string]tokenError{
		"malformed JWT claims": errMalformedClaims, "invalid token issuer": errIssuer,
		"invalid token audience": errAudience, "missing exp claim": errMissingExpiry,
		"missing subject claim": errMissingSubject, "token not yet valid": errNotYetValid,
		"token issued in the future": errIssuedInFuture, "ID token not accepted": errIDToken,
		"token too large": errTokenTooLarge, "malformed token": errMalformedToken,
		"unsupported JWT algorithm": errUnsupportedAlg, "unsupported critical JWT header": errCriticalHeader,
		"invalid JWT typ header": errTokenType, "no JWT verification key found": errNoKey,
		"ambiguous JWT verification key": errAmbiguousKey, "invalid JWT signature": errSignature,
	}
	texts := tokenErrorTexts(t)
	if len(texts) != len(named) {
		t.Fatalf("tokenError constants = %q, want the %d named here", texts, len(named))
	}
	a := newOAuthAuthenticator(hmacOAuth(), nil)
	for _, text := range texts {
		cause := named[text]
		if got := tokenText(wrapError(cause)); got != text {
			t.Errorf("tokenText(a %q failure) = %q, want %q", text, got, text)
		}
		if e := a.tokenFailure(cause); e.msg != text || e != a.tokenFailure(cause) {
			t.Errorf("tokenFailure(%s) = %+v, want one refusal of that text", text, e)
		}
	}
	for _, want := range a.refusals {
		if e := a.tokenFailure(want.cause); e != want || e.msg != tokenText(want.cause) {
			t.Errorf("tokenFailure(%v) = %v, %q to the client, want its own refusal, %q", want.cause, e, e.msg,
				tokenText(want.cause))
		}
	}
}

// tokenErrorTexts reads the text of every tokenError constant of the package source.
func tokenErrorTexts(t *testing.T) []string {
	t.Helper()
	pkg := os.DirFS(".")
	names, err := fs.Glob(pkg, "*.go")
	if err != nil {
		t.Fatalf("Glob = %v, want the package files", err)
	}
	var texts []string
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := fs.ReadFile(pkg, name)
		if err != nil {
			t.Fatalf("ReadFile(%s) = %v, want its source", name, err)
		}
		for _, m := range tokenErrorLiteral.FindAllStringSubmatch(string(src), -1) {
			text, err := strconv.Unquote(m[1])
			if err != nil {
				t.Fatalf("Unquote(%s) = %v, want the text", m[1], err)
			}
			texts = append(texts, text)
		}
	}
	return texts
}

// tokenErrorLiteral matches the conversion of a string literal to tokenError.
var tokenErrorLiteral = regexp.MustCompile(`tokenError\(("(?:[^"\\]|\\.)*")\)`)

func wrapError(err error) error {
	return fmt.Errorf("detail: %w", err)
}

// testBlockSecret is longer than the 128 byte block of SHA-384 and SHA-512.
const testBlockSecret = testWideSecret + testWideSecret

// FuzzOAuthAuthenticatorValidateToken checks every token, at testUnix, against
// referenceValidate: the identity of a token it accepts, else its refusal
// class.
func FuzzOAuthAuthenticatorValidateToken(f *testing.F) {
	mac := []byte(testBlockSecret)
	for _, alg := range []string{algHS256, algHS384, algHS512} {
		f.Add(signToken(f, alg, mac, "k", testClaims()))
		f.Add(signToken(f, alg, mac, "", testClaims()))
	}
	f.Add(signRaw(f, algHS256, mac, `{"alg":"HS256","typ":"at+jwt"}`, mustJSON(f, claimsWith(map[string]any{
		claimAud: []string{"x", testMCPServer}, claimScp: []string{kidA}, testClaimNbf: testUnix + policySkew,
	}))))
	f.Add(signRaw(f, algHS256, mac, `{"alg":"HS256"}`, mustJSON(f, claimsWith(map[string]any{claimIss: "x"}))))
	f.Add(signToken(f, algHS256, mac, "", claimsWith(map[string]any{claimSub: nil})))
	f.Add(signToken(f, algHS256, mac, "", claimsWith(map[string]any{claimSub: testClientID})))
	f.Add(signToken(f, algHS256, []byte(testLongSecret), "", claimsWith(map[string]any{claimExp: 1})))
	f.Add(signToken(f, algRS256, testRSAKey(), "", testClaims()))
	f.Add(signToken(f, algHS256, mac, "", claimsWith(map[string]any{claimExp: int64(1 << 53)})))
	oc := hmacOAuth()
	oc.HMACSecret, oc.ClockSkew = secret.New(testBlockSecret), policySkew*time.Second
	a := newTestOAuth(f, oc, nil)
	f.Fuzz(func(t *testing.T, token string) {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(time.Unix(testUnix, 0)))
			id, err := a.validateToken(t.Context(), token)
			want, wantErr := referenceValidate(token)
			if got := outcomeOf(id); !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) || got != want {
				t.Fatalf("validateToken(%q) = %+v, %v; want %+v, %v", token, got, err, want, wantErr)
			}
		})
	})
}

// referenceValidate returns the outcome of a token that referenceJWS reads, of
// an HS* alg and the HMAC of testBlockSecret, whose claims referenceClaims
// accepts, or the class of its refusal.
func referenceValidate(token string) (tokenOutcome, error) {
	tok, err := referenceJWS(token)
	if err != nil {
		return tokenOutcome{}, err
	}
	hashes := map[string]crypto.Hash{"HS256": crypto.SHA256, "HS384": crypto.SHA384, "HS512": crypto.SHA512}
	hash, ok := hashes[tok.jose.algName]
	if !ok {
		return tokenOutcome{}, errUnsupportedAlg
	}
	mac := hmac.New(hash.New, []byte(testBlockSecret))
	_, _ = mac.Write([]byte(tok.signedAs))
	if !hmac.Equal(mac.Sum(nil), []byte(tok.sigText)) {
		return tokenOutcome{}, errSignature
	}
	c, err := referenceClaims(tok.claims)
	if err != nil {
		return tokenOutcome{}, err
	}
	return tokenOutcome{mode: ModeOAuth, subject: c.subject, grants: strings.Join(c.scopes, " "), claims: tok.claims},
		nil
}

// TestOAuthAuthenticatorValidateTokenAllocs pins the cost of an EdDSA token whose key
// the JWKS cache holds: the key adds no allocation.
func TestOAuthAuthenticatorValidateTokenAllocs(t *testing.T) {
	f := newJWKSFixture(t, kidR)
	a, token := newTestOAuth(t, jwksOAuth(), f.srv.client()), f.sign(t, algEdDSA, liveClaims())
	assertAllocs(t, verifiedTokenAllocs, func() {
		if _, err := a.validateToken(t.Context(), token); err != nil {
			t.Fatalf("validateToken = %v, want an identity", err)
		}
	})
}

func BenchmarkOAuthAuthenticatorValidateToken(b *testing.B) {
	bench := func(a *oauthAuthenticator, alg, token string) {
		b.Run(alg, func(b *testing.B) {
			if id, err := a.validateToken(b.Context(), token); err != nil || id.subject != benchUser {
				b.Fatalf("validateToken = %v, %v, want %s", id, err, benchUser)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := a.validateToken(b.Context(), token); err != nil {
					b.Fatalf("validateToken = %v, want nil", err)
				}
			}
		})
	}
	f := newJWKSFixture(b, "r")
	oc := &OAuthConfig{Issuer: benchIssuer, Audience: benchAudience, JWKSURL: testJWKSURL}
	jwks := newTestOAuth(b, oc, f.srv.client())
	for _, alg := range []string{
		algRS256, algRS384, algRS512, algPS256, algPS384, algPS512, algES256, algES384, algES512, algEdDSA,
	} {
		bench(jwks, alg, f.sign(b, alg, benchClaims(benchReadW)))
	}
	hc := &benchOAuth().OAuth
	hc.HMACSecret = secret.New(testWideSecret)
	mac := newTestOAuth(b, hc, nil)
	for _, alg := range []string{algHS256, algHS384, algHS512} {
		bench(mac, alg, signToken(b, alg, []byte(testWideSecret), "", benchClaims(benchReadW)))
	}
}
