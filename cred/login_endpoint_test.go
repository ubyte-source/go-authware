package cred

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// TestLoginEndpointLogin posts the body as JSON, without a tenant when none is named.
func TestLoginEndpointLogin(t *testing.T) {
	want := sentLogin{method: "POST", address: loginURL, payload: `{"user":"u","password":"p"}`, fields: http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json"},
	}}
	sent, tok, err := loginTo(t, mustLogin(t, loginConfig(nil)), "", http.StatusNoContent,
		http.Header{"Set-Cookie": {"sid=s1", "csrf=c1"}}, "")
	if !reflect.DeepEqual(sent, want) {
		t.Errorf("login = %+v, want %+v", sent, want)
	}
	if err != nil || tok.Header != "Cookie" || tok.Value.Reveal() != "sid=s1; csrf=c1" || !tok.Bare ||
		!tok.Expires.IsZero() {
		t.Fatalf("token = %+v, %v, want the bare Cookie sid=s1; csrf=c1 without an expiry", tok, err)
	}
}

// TestLoginEndpointLoginHeaders sends the headers of the config on each login, a media
// type, a host, a value no host could have and names near one another among them,
// whatever becomes of those of the login before.
func TestLoginEndpointLoginHeaders(t *testing.T) {
	cfg := loginConfig(nil)
	cfg.Username = "virtual"
	cfg.Headers = secrets(map[string]string{
		"x-call-type": "call 2", "content-type": "application/vnd.api+json", "host": "{username}.example",
		"x-call": "1", "call-type": "2", "call": "3", "accept": "text/plain",
	})
	e := mustLogin(t, cfg)
	want := sentLogin{method: "POST", address: loginURL, host: "virtual.example", fields: http.Header{
		"X-Call-Type": {"call 2"}, "Content-Type": {"application/vnd.api+json"}, "Host": {"virtual.example"},
		"Accept": {"text/plain"}, "X-Call": {"1"}, "Call-Type": {"2"}, "Call": {"3"},
	}}
	for _, tenant := range []string{"alpha", "beta"} {
		want.payload = `{"user":"u","password":"p","tenant":"` + tenant + `"}`
		sent, _, err := loginTo(t, e, tenant, http.StatusOK, http.Header{"Set-Cookie": {"sid=s1"}}, "")
		if err != nil || !reflect.DeepEqual(sent, want) {
			t.Errorf("login to %s = %+v, %v, want %+v", tenant, sent, err, want)
		}
	}
}

// TestLoginEndpointLoginTexts carries the texts of a config, of a tenant and of an
// answer as they are, whatever they begin and end with and however long they are.
func TestLoginEndpointLoginTexts(t *testing.T) {
	const (
		plain  = "Odd text, and more of it than the 64 bytes that a cut might keep"
		header = "X-An-Odd-Name-And-More-Of-It-Than-The-64-Bytes-That-A-Cut-Might-Keep"
		cookie = "sid." + header
	)
	for _, end := range []string{"/", "="} {
		text, word := " "+plain+end, plain+end
		basic := base64.StdEncoding.EncodeToString([]byte(text + ":" + word))
		e := mustLogin(t, &LoginConfig{
			URL:      loginURL + "/Odd?Next=" + end,
			Body:     secret.New(`{"user":"{username}","password":"{password}","key":"{basic}","` + text + `":{}}`),
			Username: text, Password: secret.New(word), TenantMember: text + "." + text, TenantEcho: text + "." + text,
			Headers: secrets(map[string]string{header: "\xff\t{username}{password}{basic}" + end}),
			SessionHeaders: secrets(map[string]string{"Cookie": "{cookies}",
				header: "\xff\t" + text + "{cookie:" + cookie + "}{header:" + header + "}{json:" + text + ".value}" +
					end}),
		})
		sent, tok, err := loginTo(t, e, "\x01"+word, http.StatusOK,
			http.Header{"Set-Cookie": {cookie + "=" + text}, header: {"\xff\t" + text}},
			`{"`+text+`":{"`+text+`":"\u0001`+word+`","value":"`+text+`"}}`)
		want := sentLogin{method: "POST", address: loginURL + "/Odd?Next=" + end,
			payload: `{"user":"` + text + `","password":"` + word + `","key":"` + basic + `","` + text + `":{"` + text +
				`":"\u0001` + word + `"}}`,
			fields: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"},
				header: {"\xff\t" + text + word + basic + end}}}
		if err != nil || !reflect.DeepEqual(sent, want) {
			t.Fatalf("login = %+v, %v, want %+v", sent, err, want)
		}
		r, value := &http.Request{}, "\xff\t"+text+text+"\xff\t"+text+text+end
		tok.Apply(r)
		if !reflect.DeepEqual(r.Header, http.Header{"Cookie": {cookie + "=" + text}, header: {value}}) {
			t.Errorf("signed headers = %q, want the Cookie and %q", r.Header, value)
		}
	}
}

// TestLoginEndpointLoginLifetime ends the use of a session its lifetime after the
// answer, which comes a second after the login here, whatever the end of its cookie.
func TestLoginEndpointLoginLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, lifetime := range []time.Duration{time.Nanosecond, 48 * time.Hour} {
			cfg := loginConfig(slowly(&loginServer{}, time.Second))
			cfg.Lifetime = lifetime
			tok, err := mustLogin(t, cfg).login(t.Context(), "")
			if err != nil || !tok.Expires.Equal(time.Now().Add(lifetime)) {
				t.Fatalf("login = %+v, %v, want a session used for %v", tok, err, lifetime)
			}
		}
	})
}

// TestLoginEndpointLoginRefused fails a login on every status but 2xx, without a word
// of an answer that repeats the password, on a 200 without the session and with its
// context.
func TestLoginEndpointLoginRefused(t *testing.T) {
	header := http.Header{"Set-Cookie": {"sid=s1"}}
	const refusal = `{"error":"no user u with p","error_description":"{\"password\":\"p\"}"}`
	for _, status := range []int{http.StatusFound, http.StatusBadRequest, http.StatusUnauthorized} {
		_, tok, err := loginTo(t, mustLogin(t, loginConfig(nil)), "", status, header, refusal)
		var oe *OAuth2Error
		if tok != nil || !errors.As(err, &oe) || *oe != (OAuth2Error{Status: status}) {
			t.Errorf("login answered %d = %v, %v, want an OAuth2Error of the status alone", status, tok, err)
		}
	}
	cfg := loginConfig(nil)
	cfg.Lifetime = time.Hour
	_, tok, err := loginTo(t, mustLogin(t, cfg), "", http.StatusOK, http.Header{}, "")
	if tok != nil || !errors.Is(err, ErrInvalidTokenResponse) {
		t.Errorf("login answered without a cookie = %v, %v, want ErrInvalidTokenResponse", tok, err)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	stopping := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("transport: %w", r.Context().Err())
	})
	tok, err = mustLogin(t, loginConfig(stopping)).login(ended, "")
	if tok != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("login under an ended context = %v, %v, want context.Canceled", tok, err)
	}
}

// TestLoginEndpointLoginSize reads an answer of 1 MiB and refuses one of a byte more.
func TestLoginEndpointLoginSize(t *testing.T) {
	for size, want := range map[int]error{mib: nil, mib + 1: ErrInvalidTokenResponse} {
		_, tok, err := loginTo(t, mustLogin(t, loginConfig(nil)), "", http.StatusOK,
			http.Header{"Set-Cookie": {"sid=s1"}}, strings.Repeat("x", size))
		if !errors.Is(err, want) || (tok == nil) != (want != nil) {
			t.Errorf("login answered with %d bytes = %v, %v, want %v", size, tok, err, want)
		}
	}
}

// TestLoginEndpointLoginEcho opens a session of a tenant only when the answer names it,
// in any letter case.
func TestLoginEndpointLoginEcho(t *testing.T) {
	header := http.Header{"Set-Cookie": {"sid=s1"}}
	for _, tc := range []struct{ tenant, body, want string }{
		{"alpha", `{"data":{"site":"Alpha"}}`, ""},
		{"Alpha", `{"data":{"site":"Alpha"}}`, ""},
		{"alpha", `{"data":{"site":"Default"}}`, "the login's answer names another tenant"},
		{"alpha", `{"data":{"site":null}}`, "data.site is not a string"},
		{"alpha", `{"data":{"site":{}}}`, "data.site is not a string"},
		{"alpha", `{"data":{"site":[]}}`, "data.site is not a string"},
		{"alpha", `{"data":{"site":""}}`, "the login's answer has no member data.site"},
		{"alpha", `{"data":"Alpha"}`, "the login's answer has no member data.site"},
		{"alpha", `{"data":{}}`, "the login's answer has no member data.site"},
		{"alpha", "", "not one UTF-8 JSON object nested at most 32 deep in which no object repeats a name"},
		{"", `{"data":{"site":null}}`, ""},
		{"", "", ""},
	} {
		cfg := loginConfig(nil)
		cfg.TenantEcho = "data.site"
		_, tok, err := loginTo(t, mustLogin(t, cfg), tc.tenant, http.StatusOK, header, tc.body)
		if (err == nil) != (tc.want == "") || (tok == nil) != (err != nil) || err != nil &&
			(!errors.Is(err, ErrInvalidTokenResponse) || err.Error() != "invalid token response: "+tc.want) {
			t.Errorf("login of %q answered %s = %v, %v, want only %q", tc.tenant, tc.body, tok, err, tc.want)
		}
	}
}
