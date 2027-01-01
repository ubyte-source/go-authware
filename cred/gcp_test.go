package cred

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/syntax"
)

// wantGCPSource is the failure of a refused config.
const wantGCPSource = "NewGCPMetadata = %v, want a source"

func fakeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString([]byte(payload)) + ".c2ln"
}

func TestNewGCPMetadata(t *testing.T) {
	if _, err := NewGCPMetadata(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewGCPMetadata(nil) = %v, want ErrInvalidConfig", err)
	}
}

// TestNewGCPMetadataToken asks with the client of the config, below the path of
// BaseURL, for an access token without an Audience and for an ID token with one, and
// keeps the query of BaseURL, the parameters the source sets overriding those it holds.
func TestNewGCPMetadataToken(t *testing.T) {
	const below = "/computeMetadata/v1/instance/service-accounts/default/"
	const unscoped = below + "token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform"
	jwt := fakeJWT(`{"aud":"https://svc","exp":1700000000}`)
	at := `{"access_token":"` + wantAccess + `","token_type":"Bearer","expires_in":"3599"}`
	for _, tc := range []struct {
		cfg                *GCPMetadataConfig
		answer, value, url string
	}{
		{&GCPMetadataConfig{}, at, wantAccess, "http://metadata.google.internal" + unscoped},
		{&GCPMetadataConfig{Scopes: []string{"a"}, Timeout: time.Minute}, at, wantAccess,
			"http://metadata.google.internal" + below + "token?scopes=a"},
		{&GCPMetadataConfig{BaseURL: "https://meta.example/Proxy%2Fa//?x=1&scopes=old&y=/", Timeout: time.Minute}, at,
			wantAccess, "https://meta.example/Proxy%2Fa" + unscoped + "&x=1&y=%2F"},
		{&GCPMetadataConfig{BaseURL: "https://meta.example", Scopes: []string{
			"https://www.googleapis.com/auth/Drive.file", "https://mail.google.com/"}}, at, wantAccess,
			"https://meta.example" + below + "token?scopes=https%3A%2F%2Fwww.googleapis.com%2Fauth%2FDrive.file%2C" +
				"https%3A%2F%2Fmail.google.com%2F"},
		{&GCPMetadataConfig{Audience: oddText + "/"}, jwt + "\n", jwt, "http://metadata.google.internal" + below +
			"identity?audience=" + url.QueryEscape(oddText+"/") + "&format=full"},
		{&GCPMetadataConfig{BaseURL: "https://meta.example/Id%2Fp%20?audience=b&format=c&scopes=kept",
			Audience: oddText + "=", Timeout: time.Minute}, jwt, jwt, "https://meta.example/Id%2Fp%20" + below +
			"identity?audience=" + url.QueryEscape(oddText+"=") + "&format=full&scopes=kept"},
	} {
		client, last := clientOf(tc.answer)
		tc.cfg.HTTPClient = client
		src, err := NewGCPMetadata(tc.cfg)
		if err != nil {
			t.Fatalf(wantGCPSource, err)
		}
		before := time.Now()
		tok := nextToken(t, src)
		if tok.Value.Reveal() != tc.value || tc.value == jwt && !tok.Expires.Equal(time.Unix(expiresOn, 0)) ||
			tc.value != jwt && tok.Expires.Before(before.Add(3599*time.Second)) {
			t.Errorf("token = %q expiring %v, want %q expiring as it says", tok.Value.Reveal(), tok.Expires, tc.value)
		}
		checkGet(t, last(), tc.url, "Metadata-Flavor", "Google")
	}
}

// TestGCPMetadataConfigValidate names each problem of a config, the query of a refused
// BaseURL not among them.
func TestGCPMetadataConfigValidate(t *testing.T) {
	if err := (*GCPMetadataConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	if err := (&GCPMetadataConfig{Scopes: []string{"a"}}).Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	const (
		insecure = `insecure token URL: scheme "http" to host "meta.example"`
		audience = "GCP scopes are not allowed with an audience"
		negative = "timeout is negative"
	)
	for _, tc := range []struct {
		cfg      *GCPMetadataConfig
		problems []string
	}{
		{&GCPMetadataConfig{BaseURL: "http://meta.example/?a=%zz", Audience: "x", Scopes: []string{" A,b"},
			Timeout: -1}, []string{insecure, audience, `scope " A,b" is not a scope token`,
			`GCP scope " A,b" holds a comma`, negative}},
		{&GCPMetadataConfig{BaseURL: "http://meta.example"}, []string{insecure}},
		{&GCPMetadataConfig{BaseURL: " https://meta.example"}, []string{"insecure token URL: unparseable"}},
		{&GCPMetadataConfig{BaseURL: "http://metadata.google.internal/?a=1;b=2"},
			[]string{"metadata URL query: invalid semicolon separator in query"}},
		{&GCPMetadataConfig{Audience: "x", Scopes: []string{"a"}, Timeout: 1}, []string{audience}},
		{&GCPMetadataConfig{Scopes: []string{"", "x y", "a", "a"}, Timeout: 1}, []string{
			`scope "" is not a scope token`, `scope "x y" is not a scope token`, `scope "a" is repeated`}},
		{&GCPMetadataConfig{Scopes: []string{"a", ",", "b,"}, Timeout: 1}, []string{`GCP scope "," holds a comma`,
			`GCP scope "b," holds a comma`}},
		{&GCPMetadataConfig{Timeout: -1}, []string{negative}},
	} {
		_, err := NewGCPMetadata(tc.cfg)
		checkProblems(t, err, tc.cfg.Validate(), tc.problems...)
	}
}

// TestNewGCPMetadataTokenErrors names the service in the refusal of an answer that is
// not the token asked for, and keeps the status of one that is an error.
func TestNewGCPMetadataTokenErrors(t *testing.T) {
	down := newRecording(t, answer(http.StatusServiceUnavailable, "down"))
	for _, tc := range []struct{ audience, body, want string }{
		{"", `{"expires_in":10}`, "cred: gcp metadata: invalid token response: missing access_token"},
		{"x", fakeJWT(`{"aud":"x"}`), "cred: gcp metadata: invalid token response: ID token has no exp"},
	} {
		client, _ := clientOf(tc.body)
		src, err := NewGCPMetadata(&GCPMetadataConfig{HTTPClient: client, Audience: tc.audience})
		if err != nil {
			t.Fatalf(wantGCPSource, err)
		}
		if _, err = src.Token(t.Context()); !errors.Is(err, ErrInvalidTokenResponse) || err.Error() != tc.want {
			t.Errorf("Token = %v, want %q", err, tc.want)
		}
		if src, err = NewGCPMetadata(&GCPMetadataConfig{BaseURL: down.srv.URL, Audience: tc.audience}); err != nil {
			t.Fatalf(wantGCPSource, err)
		}
		var oe *OAuth2Error
		if _, err = src.Token(t.Context()); !errors.As(err, &oe) || oe.Status != http.StatusServiceUnavailable {
			t.Errorf("Token of an answer 503 = %v, want *OAuth2Error of its status", err)
		}
	}
}

// TestParseIDTokenNamesTheFault says why it refuses a body, a body that is no compact
// JWT with a refusal built once.
func TestParseIDTokenNamesTheFault(t *testing.T) {
	for _, tc := range []struct {
		body, text string
		want       error
	}{
		{"a.b", "ID token is not a JWT", errIDTokenNotJWT},
		{"a.%%%.c", "ID token payload is not base64url", errIDTokenPayload},
		{fakeJWT(`{"sub":"x"}`), "ID token has no exp", errIDTokenNoExp},
		{fakeJWT(`{"exp":0}`), "exp is not a positive integer", errExpNotPositive},
	} {
		tok, err := parseIDToken(tc.body)
		if tok != nil || !errors.Is(err, tc.want) || err.Error() != "invalid token response: "+tc.text {
			t.Errorf("parseIDToken(%s) = %v, %v, want the refusal %q", tc.body, tok, err, tc.text)
		}
	}
	for _, name := range near("exp") {
		if tok, err := parseIDToken(fakeJWT(`{"` + name + `":42}`)); tok != nil || !errors.Is(err, errIDTokenNoExp) {
			t.Errorf("parseIDToken(%s of 42) = %v, %v, want errIDTokenNoExp", name, tok, err)
		}
	}
	assertAllocs(t, 0, func() {
		if _, err := parseIDToken("a.b"); !errors.Is(err, errIDTokenNotJWT) {
			t.Fatalf("parseIDToken(a.b) error = %v, want errIDTokenNotJWT", err)
		}
	})
}

func FuzzParseIDToken(f *testing.F) {
	for _, seed := range []string{
		fakeJWT(`{"exp":42}`), " " + fakeJWT(`{"exp":"42"}`) + "\n", fakeJWT(`{"exp":null}`),
		fakeJWT(`{"exp":1,"exp":2}`),
		fakeJWT(`{"exp":99999999999}`) + "\x01", "a.b.c", "", fakeJWT(`{"exp":99999999999999999999}`),
		fakeJWT(`{"iss":"1","exp":0}`), fakeJWT(`{"exp":42}`) + ".c", "a.eyJleHAiOjQyfR.c", fakeJWT(`[1]`),
	} {
		f.Add(seed)
	}
	for _, claims := range variations(f, `{"exp":42}`) {
		f.Add(fakeJWT(claims))
	}
	f.Fuzz(func(t *testing.T, body string) {
		before := time.Now()
		tok, err := parseIDToken(body)
		checkIDToken(t, body, tok, err, before)
	})
}

// checkIDToken fails unless parseIDToken, called at before on body, answered
// tok and err as the reference reads body: the token of the trimmed compact
// JWS, expiring at the exp of its payload, or a refusal.
func checkIDToken(t *testing.T, body string, tok *Token, err error, before time.Time) {
	t.Helper()
	want, exp := referenceIDToken(body)
	if want == nil || err != nil {
		checkRefusal(t, body, tok, err, want)
		return
	}
	checkToken(t, body, tok, want)
	checkExpiry(t, exp, tok.Expires, before)
}

// jwsParts counts the segments of a compact JWS.
const jwsParts = 3

// referenceIDToken returns the token of the trimmed body and the exp of its
// payload, nil unless body is a header value and a compact JWS whose payload,
// unpadded base64url, is a strict JSON object with a canonical Unix exp.
func referenceIDToken(body string) (tok *referenceAnswer, exp string) {
	jwt := strings.TrimSpace(body)
	parts := strings.Split(jwt, ".")
	if len(parts) != jwsParts || strings.ContainsAny(parts[1], "\r\n") || !syntax.IsFieldValue(jwt) {
		return nil, ""
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, ""
	}
	exp, dated := jsonMember(string(payload), "exp")
	if _, strict := strictMembers(string(payload)); !strict || !dated {
		return nil, ""
	}
	if _, canonical := canonicalEpoch(exp); !canonical {
		return nil, ""
	}
	return &referenceAnswer{access: jwt}, exp
}

// checkAnswer fails unless parseAccessToken, called at before on body,
// answered tok and err as the reference reads body: its token, expiring its
// lifetime after the parse, or a refusal wrapping ErrInvalidTokenResponse.
func checkAnswer(t *testing.T, body string, tok *Token, err error, before time.Time) {
	t.Helper()
	want := readAnswer(body)
	if want == nil || err != nil {
		checkRefusal(t, body, tok, err, want)
		return
	}
	checkToken(t, body, tok, want)
	checkLifetime(t, body, tok.Expires, want.lifetime, before)
}

func FuzzParseAccessToken(f *testing.F) {
	for _, seed := range []string{
		okToken, `{"access_token":"at","token_type":"MAC","expires_in":"60"}`,
		`{"access_token":"at","token_type":"bEARER"}`,
		`{"access_token":"at","expires_in":null}`, `{"token_type":"Bearer"}`, `{"access_token":"a\r\nb"}`,
		`{"access_token":"at","expires_in":0}`, `{"access_token":"at","expires_in":1e-700000000}`,
		`{"access_token":"at","expires_on":"1700000000"}`, `{"access_token":"at","access_token":"bt"}`, `[]`,
	} {
		f.Add(seed)
	}
	for _, body := range variations(f, okToken) {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		before := time.Now()
		tok, err := parseAccessToken(body)
		checkAnswer(t, body, tok, err, before)
	})
}
