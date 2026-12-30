package cred

import (
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

const plainIDP = "http://169.254.169.254/token"

// clientConfig returns a ClientConfig of the token endpoint at tokenURL.
func clientConfig(tokenURL string) ClientConfig {
	return ClientConfig{TokenURL: tokenURL, ClientID: testClientID, ClientSecret: secret.New("s")}
}

func TestClientConfigValidate(t *testing.T) {
	if err := (*ClientConfig)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	cfg := clientConfig(idpEndpoint)
	cfg.Scopes = []string{"read", "api://x/.default"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	for want, bad := range map[string]ClientConfig{
		invalidConfig(`insecure token URL: scheme "http" to host "169.254.169.254"`, "missing client ID",
			"unknown auth style 2", `scope "" is not a scope token`, `scope "" is not a scope token`,
			`scope "" is repeated`, "timeout is negative"): {TokenURL: plainIDP, AuthStyle: AuthStyleParams + 1,
			Scopes: []string{"", ""}, Timeout: -time.Nanosecond, ClientSecret: secret.New("s")},
		invalidConfig("unknown auth style 2", `scope "" is not a scope token`, "timeout is negative"): {
			TokenURL: idpEndpoint, ClientID: testClientID, AuthStyle: AuthStyleParams + 1, Scopes: []string{""},
			Timeout: -time.Nanosecond},
	} {
		err := bad.Validate()
		insecure := bad.TokenURL == plainIDP
		if !eachInvalid(err) || err.Error() != want || errors.Is(err, ErrInsecureTokenURL) != insecure {
			t.Errorf("Validate() = %v, want every problem: %s", err, want)
		}
	}
}

func TestClientConfigEndpoint(t *testing.T) {
	base := &http.Client{Timeout: time.Minute}
	for timeout, want := range map[time.Duration]time.Duration{0: wantTimeout, customTimeout: customTimeout} {
		cfg := clientConfig(idpEndpoint)
		cfg.HTTPClient, cfg.AuthStyle, cfg.Timeout = base, AuthStyleParams, timeout
		ep, err := cfg.endpoint()
		if err != nil || ep.client.Timeout != want || !guarded(ep.client) || ep.client == base {
			t.Fatalf("endpoint(Timeout %v) client = %+v, %v, want a copy refusing redirects within %v", timeout,
				ep.client, err, want)
		}
		if ep.url.String() != idpEndpoint || ep.id != testClientID || ep.secret.Reveal() != "s" ||
			ep.style != AuthStyleParams {
			t.Fatalf("endpoint = %+v, want the URL, client and style of the config", ep)
		}
	}
}

// mustEndpoint returns the token endpoint at tokenURL of a public client.
func mustEndpoint(t *testing.T, tokenURL string) tokenEndpoint {
	t.Helper()
	ep, err := (&ClientConfig{TokenURL: tokenURL, ClientID: testClientID}).endpoint()
	if err != nil {
		t.Fatalf("endpoint = %v, want a token endpoint", err)
	}
	return ep
}

// TestTokenEndpointPostBodyLimit reads an answer of exactly MaxTokenBody bytes
// and refuses one a byte longer.
func TestTokenEndpointPostBodyLimit(t *testing.T) {
	exact := strings.Repeat(" ", mib-len(okToken)) + okToken
	for body, want := range map[string]error{exact: nil, " " + exact: ErrInvalidTokenResponse} {
		rec := newRecording(t, answer(http.StatusOK, body))
		ep := mustEndpoint(t, rec.srv.URL)
		resp, err := ep.post(t.Context(), url.Values{})
		if !errors.Is(err, want) || (want == nil) != (resp.AccessToken == wantAccess) {
			t.Errorf("post(answer of %d bytes) = %+v, %v; want %v", len(body), resp, err, want)
		}
	}
}

// TestTokenEndpointPostAuthenticates posts, to the path of the token URL, a
// confidential client as Basic credentials, form-urlencoded first, or in the form,
// and a public one by client_id alone under either style.
func TestTokenEndpointPostAuthenticates(t *testing.T) {
	const app, confidential = "app:id é", "p@ss w+rd/%"
	basic := func(credentials string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	}
	const odd = "+%01%FFOdd+bytes%2C+and+more+of+them+than+the+64+that+a+cut+might+keep+of+a+text"
	const formKey, formValue = "k", "v/="
	sent := url.Values{formKey: {formValue}}
	for _, tc := range []struct {
		style            AuthStyle
		id, clientSecret string
		header           string
		params           url.Values
	}{
		{AuthStyleHeader, app, confidential, basic("app%3Aid+%C3%A9:p%40ss+w%2Brd%2F%25"), nil},
		{AuthStyleHeader, oddText + "/", oddText + "=", basic(odd + "%2F:" + odd + "%3D"), nil},
		{AuthStyleHeader, oddText + "=", oddText + "/", basic(odd + "%3D:" + odd + "%2F"), nil},
		{AuthStyleParams, app, confidential, "", url.Values{"client_id": {app}, "client_secret": {confidential}}},
		{AuthStyleParams, oddText + "/", oddText + "=", "", url.Values{"client_id": {oddText + "/"},
			"client_secret": {oddText + "="}}},
		{AuthStyleParams, oddText + "=", oddText + "/", "", url.Values{"client_id": {oddText + "="},
			"client_secret": {oddText + "/"}}},
		{AuthStyleHeader, app, "", "", url.Values{"client_id": {app}}},
		{AuthStyleParams, app, "", "", url.Values{"client_id": {app}}},
	} {
		rec := newRecording(t, answer(http.StatusOK, okToken))
		ep, err := (&ClientConfig{TokenURL: rec.srv.URL + "/Token/", ClientID: tc.id, AuthStyle: tc.style,
			ClientSecret: secret.New(tc.clientSecret)}).endpoint()
		if err != nil {
			t.Fatalf("endpoint = %v, want a token endpoint", err)
		}
		if _, err := ep.post(t.Context(), sent); err != nil || len(sent) != 1 {
			t.Fatalf("post = %v leaving the caller's form %v, want the token and the form untouched", err, sent)
		}
		want := url.Values{formKey: {formValue}}
		maps.Copy(want, tc.params)
		got := rec.requests()[0]
		if got.method != http.MethodPost || got.path != "/Token/" ||
			got.requestHeader.Get(authorization) != tc.header || got.form.Encode() != want.Encode() {
			t.Errorf("style %d, secret %q: %s %s with Authorization %q and form %v, want a POST to /Token/ with %q "+
				"and %v", tc.style, tc.clientSecret, got.method, got.path, got.requestHeader.Get(authorization),
				got.form, tc.header, want)
		}
	}
}

func TestOAuth2ErrorError(t *testing.T) {
	cases := []struct {
		err  OAuth2Error
		want string
	}{
		{OAuth2Error{Status: http.StatusBadRequest, Code: "bad\ncode"}, `oauth2: status 400 error "bad\ncode"`},
		{OAuth2Error{Status: http.StatusBadRequest, Code: oddText + "/", Description: oddText + "="},
			"oauth2: status 400 error " + strconv.Quote(oddText+"/") + ": " + strconv.Quote(oddText+"=")},
		{OAuth2Error{Status: http.StatusBadRequest, Code: oddText + "=", Description: oddText + "/"},
			"oauth2: status 400 error " + strconv.Quote(oddText+"=") + ": " + strconv.Quote(oddText+"/")},
		{OAuth2Error{Status: http.StatusBadGateway}, "oauth2: status 502"},
		{OAuth2Error{Status: http.StatusInternalServerError, Description: "down"}, `oauth2: status 500: "down"`},
	}
	for _, tc := range cases {
		if got := tc.err.Error(); got != tc.want {
			t.Fatalf("Error() = %q, want %q", got, tc.want)
		}
	}
}

func TestOAuth2ErrorTransient(t *testing.T) {
	const lastClientError, lastServerError, lastStatus = 499, 599, 999
	cases := []struct {
		err  OAuth2Error
		want bool
	}{
		{OAuth2Error{Status: http.StatusInternalServerError}, true},
		{OAuth2Error{Status: http.StatusTooManyRequests}, true},
		{OAuth2Error{Status: http.StatusTooManyRequests, Code: "invalid_request"}, true},
		{OAuth2Error{Status: http.StatusServiceUnavailable, Code: "invalid_client"}, true},
		{OAuth2Error{Status: http.StatusBadRequest, Code: "server_error"}, false},
		{OAuth2Error{Status: http.StatusRequestTimeout}, false},
		{OAuth2Error{Status: http.StatusNotFound}, false},
		{OAuth2Error{Status: http.StatusBadRequest, Code: "temporarily_unavailable"}, true},
		{OAuth2Error{Status: http.StatusBadRequest, Code: "slow_down"}, true},
		{OAuth2Error{Status: lastClientError}, false},
		{OAuth2Error{Status: lastServerError}, true},
		{OAuth2Error{Status: lastServerError + 1}, false},
		{OAuth2Error{Status: lastStatus}, false},
		{OAuth2Error{Status: http.StatusTemporaryRedirect}, false},
	}
	for _, tc := range cases {
		if got := tc.err.Transient(); got != tc.want {
			t.Errorf("%+v Transient = %v, want %v", tc.err, got, tc.want)
		}
	}
	others := []string{"access_denied", "invalid_client", "unsupported_grant_type"}
	for _, code := range slices.Concat(near("temporarily_unavailable"), near("slow_down"), others) {
		if e := (&OAuth2Error{Status: http.StatusBadRequest, Code: code}); e.Transient() {
			t.Errorf("%+v Transient = true, want false", e)
		}
	}
}
