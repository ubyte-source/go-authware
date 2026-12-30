package authware

import (
	"errors"
	"net/http"
	"testing"
)

// TestFailure gives each class its text, status and code; a failure matches no other
// class.
func TestFailure(t *testing.T) {
	tests := []struct {
		kind   error
		text   string
		code   string
		status int
	}{
		{ErrMissingCredentials, "missing credentials", "", http.StatusUnauthorized},
		{ErrInvalidCredentials, "invalid credentials", codeInvalidToken, http.StatusUnauthorized},
		{ErrTokenExpired, "token expired", codeInvalidToken, http.StatusUnauthorized},
		{ErrInsufficientScope, "insufficient scope", "", http.StatusForbidden},
		{ErrKeysUnavailable, "verification keys unavailable", "", http.StatusServiceUnavailable},
	}
	for i, tc := range tests {
		e := failure(tc.kind, "m", nil)
		if e.Error() != "authware: "+tc.text+": m" || e.status != tc.status || e.code != tc.code {
			t.Errorf("failure(%v) = %q, status %d code %q; want %q, %d %q", tc.kind, e, e.status, e.code, tc.text,
				tc.status, tc.code)
		}
		for j, other := range tests {
			if got := errors.Is(e, other.kind); got != (i == j) {
				t.Errorf("errors.Is(failure(%v), %v) = %t, want %t", tc.kind, other.kind, got, i == j)
			}
		}
	}
}

func TestErrInsecureURL(t *testing.T) {
	const want = `authware: invalid config: oauth issuer: insecure URL: scheme "http" to host "idp.example"`
	_, err := New(&Config{Mode: ModeOAuth, OAuth: OAuthConfig{Issuer: "http://idp.example", Audience: anyValue}})
	if !errors.Is(err, ErrInsecureURL) || !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
		t.Fatalf("New = %v, want %s, of ErrInvalidConfig and ErrInsecureURL", err, want)
	}
}
