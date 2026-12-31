package authware

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// The repeats of a digit run for a long token, and the header of the API
// key tests.
const (
	longRepeats   = 100
	testKeyHeader = "X-Test-Key"
	testToken     = testLongSecret + "\xff" + testLongSecret + testLongSecret
	testKey       = testToken + "/"
)

// TestStaticAuthenticatorBearer reads no token from the header of an API key, nor from
// one without a name, which a bearer authenticator leaves empty.
func TestStaticAuthenticatorBearer(t *testing.T) {
	a := newBearerAuthenticator(BearerConfig{Token: secret.New(testToken)}, defaultRealm)
	r := newReq(t, http.MethodGet, "/", http.NoBody)
	r.Header = http.Header{"": {testToken}, defaultKeyHeader: {testToken}}
	if id, e := a.authenticate(r); id != nil || e == nil || !errors.Is(e, ErrMissingCredentials) {
		t.Fatalf("authenticate = %+v, %v, want nil, ErrMissingCredentials", id, e)
	}
}

// TestStaticAuthenticatorAPIKey reads the API key from its header, else from
// Authorization: ApiKey.
func TestStaticAuthenticatorAPIKey(t *testing.T) {
	const invalidKey = "invalid API key"
	key := secret.New(testKey)
	cfg := withDefaults(&Config{APIKey: APIKeyConfig{Key: key, Header: strings.ToLower(testKeyHeader)}})
	a := newAPIKeyAuthenticator(cfg.APIKey, defaultRealm)
	tests := []struct {
		name   string
		header http.Header
		want   error
		text   string
	}{
		{"header", http.Header{testKeyHeader: {testKey}, headerAuthorization: {"Basic a", "Basic b"}}, nil, ""},
		{"authorization", http.Header{headerAuthorization: {"ApiKey " + testKey}}, nil, ""},
		{"absent", http.Header{}, ErrMissingCredentials, "no credentials"},
		{"bearer scheme", http.Header{headerAuthorization: {"Bearer " + testKey}}, ErrMissingCredentials,
			"no ApiKey credentials"},
		{"wrong authorization", http.Header{headerAuthorization: {"ApiKey wrong"}}, ErrInvalidCredentials,
			invalidKey},
		{"two credentials", http.Header{headerAuthorization: {"ApiKey " + testKey + " x"}}, ErrInvalidCredentials,
			"malformed ApiKey credentials"},
		{"repeated header", http.Header{testKeyHeader: {testKey, testKey}}, ErrInvalidCredentials,
			"repeated API key header"},
		{"empty header", http.Header{testKeyHeader: {""}, headerAuthorization: {"ApiKey " + testKey}},
			ErrInvalidCredentials, invalidKey},
		{
			"header wins",
			http.Header{testKeyHeader: {"wrong"}, headerAuthorization: {"ApiKey " + testKey}},
			ErrInvalidCredentials,
			invalidKey,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newReq(t, http.MethodGet, "/", http.NoBody)
			r.Header = tc.header
			id, e := a.authenticate(r)
			if tc.want == nil {
				if e != nil || id.Mode() != ModeAPIKey || id.Subject() != "static-apikey" {
					t.Fatalf("authenticate = %+v, %v, want the static API key identity", id, e)
				}
				return
			}
			if id != nil || e == nil || !errors.Is(e, tc.want) || e.msg != tc.text {
				t.Fatalf("authenticate = %+v, %v, want nil, %v: %s", id, e, tc.want, tc.text)
			}
		})
	}
}

// TestStaticAuthenticatorRealm challenges in its realm with every refusal, built once:
// Bearer describes the credentials it refuses.
func TestStaticAuthenticatorRealm(t *testing.T) {
	const realm = testRealm + "="
	const plain, described = `Bearer realm="` + realm + `"`, `, error="invalid_token", error_description=`
	bearer, apiKey := newBearerAuthenticator(BearerConfig{}, realm), newAPIKeyAuthenticator(APIKeyConfig{}, realm)
	want := map[*authError]string{
		bearer.scheme.absent: plain, bearer.scheme.missing: plain,
		bearer.scheme.malformed: plain + described + `"malformed Bearer credentials"`,
		bearer.scheme.repeated:  plain + described + `"repeated Authorization header"`,
		bearer.invalid:          plain + described + `"invalid bearer token"`,
	}
	s := apiKey.scheme
	for _, e := range []*authError{s.absent, s.missing, s.malformed, s.repeated, apiKey.invalid, apiKey.repeated} {
		want[e] = `ApiKey realm="` + realm + `"`
	}
	for e, text := range want {
		if e.rendered != text {
			t.Errorf("challenge of %q = %q, want %s", e.msg, e.rendered, text)
		}
	}
}

func TestMatchesDigest(t *testing.T) {
	const credential = "expected"
	want := sha256.Sum256([]byte(credential))
	if !matchesDigest(credential, &want) {
		t.Fatalf("matchesDigest(%s) = false, want true", credential)
	}
	for _, other := range append(near(credential), "") {
		if matchesDigest(other, &want) {
			t.Errorf("matchesDigest(%q) against the digest of %s = true, want false", other, credential)
		}
	}
	for i := range want {
		changed := want
		changed[i] ^= 1
		if matchesDigest(credential, &changed) {
			t.Fatalf("matchesDigest(digest differing in byte %d) = true, want false", i)
		}
	}
	long := strings.Repeat("0123456789", longRepeats)
	want = digestOf(secret.New(long))
	matched := []bool{matchesDigest(long, &want), matchesDigest(long[:999]+"x", &want),
		matchesDigest(long[:512], &want)}
	if !slices.Equal(matched, []bool{true, false, false}) {
		t.Fatalf("matchesDigest(1000 bytes, last byte changed, first 512) = %v, want [true false false]", matched)
	}
	assertAllocs(t, 0, func() { matchesDigest(long, &want) })
}

func BenchmarkStaticAuthenticator(b *testing.B) {
	// 32 bytes in base64url and in hex, as long as a typical token and key.
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	key := hex.EncodeToString(make([]byte, 32))
	bearer := newReq(b, http.MethodGet, "/", http.NoBody)
	bearer.Header.Set(headerAuthorization, schemeBearer+" "+token)
	apiKey := newReq(b, http.MethodGet, "/", http.NoBody)
	apiKey.Header.Set(defaultKeyHeader, key)
	for _, bc := range []struct {
		name string
		a    *staticAuthenticator
		r    *http.Request
		mode Mode
	}{
		{"shared token", newBearerAuthenticator(BearerConfig{Token: secret.New(token)}, defaultRealm), bearer,
			ModeBearer},
		{"shared key", newAPIKeyAuthenticator(APIKeyConfig{Key: secret.New(key), Header: defaultKeyHeader},
			defaultRealm), apiKey, ModeAPIKey},
	} {
		b.Run(bc.name, func(b *testing.B) {
			if id, e := bc.a.authenticate(bc.r); e != nil || id.mode != bc.mode {
				b.Fatalf("authenticate = %v, %v, want a %s identity", id, e, bc.mode)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, e := bc.a.authenticate(bc.r); e != nil {
					b.Fatalf("authenticate = %v, want nil", e)
				}
			}
		})
	}
}
