package cred

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestLoginEndpointLogin posts the body as JSON, without a tenant when none is named.
func TestLoginEndpointLogin(t *testing.T) {
	want := sentLogin{method: "POST", address: loginURL, payload: `{"user":"u","password":"p"}`, fields: http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json"},
	}}
	sent, tok, err := loginTo(t, mustLogin(t, loginConfig(nil)), "", http.StatusNoContent,
		http.Header{"Set-Cookie": {"sid=s1"}}, "")
	if !reflect.DeepEqual(sent, want) {
		t.Errorf("login = %+v, want %+v", sent, want)
	}
	if err != nil || tok.Header != "Cookie" || tok.Value.Reveal() != "sid=s1" || !tok.Bare || !tok.Expires.IsZero() {
		t.Fatalf("token = %+v, %v, want the bare Cookie sid=s1 without an expiry", tok, err)
	}
}

// TestLoginEndpointLoginHeaders sends the headers of the config on each login, a media
// type, a host and a value no host could have among them, whatever becomes of those of
// the login before.
func TestLoginEndpointLoginHeaders(t *testing.T) {
	cfg := loginConfig(nil)
	cfg.Username = "virtual"
	cfg.Headers = secrets(map[string]string{
		"x-call-type": "call 2", "content-type": "application/vnd.api+json", "host": "{username}.example",
	})
	e := mustLogin(t, cfg)
	want := sentLogin{method: "POST", address: loginURL, host: "virtual.example", fields: http.Header{
		"X-Call-Type": {"call 2"}, "Content-Type": {"application/vnd.api+json"}, "Host": {"virtual.example"},
		"Accept": {"application/json"},
	}}
	for _, tenant := range []string{"alpha", "beta"} {
		want.payload = `{"user":"u","password":"p","tenant":"` + tenant + `"}`
		sent, _, err := loginTo(t, e, tenant, http.StatusOK, http.Header{"Set-Cookie": {"sid=s1"}}, "")
		if err != nil || !reflect.DeepEqual(sent, want) {
			t.Errorf("login to %s = %+v, %v, want %+v", tenant, sent, err, want)
		}
	}
}

// TestLoginEndpointLoginLifetime ends the use of a session its lifetime after the
// answer, which comes a second after the login here.
func TestLoginEndpointLoginLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, lifetime := range []time.Duration{time.Nanosecond, time.Hour} {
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
// of an answer that repeats the password, and on a 200 without the session.
func TestLoginEndpointLoginRefused(t *testing.T) {
	header := http.Header{"Set-Cookie": {"sid=s1"}}
	const refusal = `{"error":"no user u with p","error_description":"{\"password\":\"p\"}"}`
	for _, status := range []int{
		http.StatusFound, http.StatusBadRequest, http.StatusUnauthorized, http.StatusBadGateway,
	} {
		for _, body := range []string{refusal, `{"password":"p"}`} {
			_, tok, err := loginTo(t, mustLogin(t, loginConfig(nil)), "", status, header, body)
			var oe *OAuth2Error
			if tok != nil || !errors.As(err, &oe) || *oe != (OAuth2Error{Status: status}) {
				t.Errorf("login answered %d %s = %v, %v, want an OAuth2Error of the status alone", status, body,
					tok, err)
			}
		}
	}
	cfg := loginConfig(nil)
	cfg.Lifetime = time.Hour
	_, tok, err := loginTo(t, mustLogin(t, cfg), "", http.StatusOK, http.Header{}, "")
	if tok != nil || !errors.Is(err, ErrInvalidTokenResponse) {
		t.Errorf("login answered without a cookie = %v, %v, want ErrInvalidTokenResponse", tok, err)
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

// TestLoginEndpointLoginEcho opens a session of a tenant only when the answer names it.
func TestLoginEndpointLoginEcho(t *testing.T) {
	header := http.Header{"Set-Cookie": {"sid=s1"}}
	for _, tc := range []struct {
		tenant, body string
		want         error
	}{
		{"alpha", `{"data":{"site":"Alpha"}}`, nil},
		{"alpha", `{"data":{"site":"Default"}}`, ErrInvalidTokenResponse},
		{"alpha", `{"data":{"site":null}}`, ErrInvalidTokenResponse},
		{"alpha", "", ErrInvalidTokenResponse},
		{"", `{"data":{"site":null}}`, nil},
		{"", "", nil},
	} {
		cfg := loginConfig(nil)
		cfg.TenantEcho = "data.site"
		_, tok, err := loginTo(t, mustLogin(t, cfg), tc.tenant, http.StatusOK, header, tc.body)
		if !errors.Is(err, tc.want) || (tok == nil) != (tc.want != nil) {
			t.Errorf("login of %q answered %s = %v, %v, want %v", tc.tenant, tc.body, tok, err, tc.want)
		}
	}
}
