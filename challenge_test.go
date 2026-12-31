package authware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The challenge that names testRealm and the DEL control byte.
const (
	bearerRealm = `Bearer realm="` + testRealm + `"`
	del         = 0x7F
)

func TestChallengeHeader(t *testing.T) {
	const detail = "Invalid bearer token, past the 64 bytes that a cut might keep of a text="
	invalid := failure(ErrInvalidCredentials, detail, errUpstream)
	missing := failure(ErrMissingCredentials, "no credentials", nil)
	tests := []struct {
		name   string
		scheme string
		e      *authError
		meta   string
		want   string
	}{
		{"bearer invalid", schemeBearer, invalid, "",
			bearerRealm + `, error="invalid_token", error_description="` + detail + `"`},
		{"bearer expired", schemeBearer, failure(ErrTokenExpired, "", nil), "",
			bearerRealm + `, error="invalid_token", error_description="token expired"`},
		{"bearer missing", schemeBearer, missing, "https://x/.well-known/oauth-protected-resource",
			bearerRealm + `, resource_metadata="https://x/.well-known/oauth-protected-resource"`},
		{"bearer scope", schemeBearer, insufficientScope([]string{testRead, testWrite}), "https://m",
			bearerRealm + `, error="insufficient_scope", error_description="missing required scope", scope="` +
				testReadW + `", resource_metadata="https://m"`},
		{"bearer forbidden", schemeBearer, forbidden(), "https://m", ""},
		{"bearer unavailable", schemeBearer, failure(ErrKeysUnavailable, "down", nil), "https://m", ""},
		{"apikey invalid", schemeAPIKey, invalid, "", `ApiKey realm="` + testRealm + `"`},
		{"apikey scope", schemeAPIKey, insufficientScope([]string{"a"}), "", ""},
		{"no scheme", "", invalid, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := challengeHeader(tc.scheme, testRealm, tc.e, tc.meta); got != tc.want {
				t.Fatalf("challengeHeader = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestWriteChallenge answers a refusal with its status and a body that names the
// status alone: a 401 with the challenge of the scheme, or as a 403 in a mode
// without one, and a 503 with a retry after 30 s.
func TestWriteChallenge(t *testing.T) {
	invalid := failure(ErrInvalidCredentials, "secret detail", nil)
	down := failure(ErrKeysUnavailable, "idp down", nil)
	for _, tc := range []struct {
		scheme     string
		e          *authError
		status     int
		body       string
		retry      string
		challenges int
	}{
		{schemeBearer, invalid, http.StatusUnauthorized, "unauthorized\n", "", 1},
		{schemeBearer, insufficientScope([]string{"a"}), http.StatusForbidden, "forbidden\n", "", 1},
		{schemeBearer, down, http.StatusServiceUnavailable, "service unavailable\n", "30", 0},
		{"", invalid, http.StatusForbidden, "forbidden\n", "", 0},
		{"", forbidden(), http.StatusForbidden, "forbidden\n", "", 0},
		{"", down, http.StatusServiceUnavailable, "service unavailable\n", "30", 0},
	} {
		w := httptest.NewRecorder()
		writeChallenge(w, tc.scheme, testRealm, tc.e, "")
		if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Retry-After") != tc.retry ||
			len(w.Header().Values(headerChallenge)) != tc.challenges {
			t.Errorf("writeChallenge(scheme %q, %v) = %d %v %q, want %d %q with retry %q and %d challenges", tc.scheme,
				tc.e, w.Code, w.Header(), w.Body.String(), tc.status, tc.body, tc.retry, tc.challenges)
		}
	}
}

// TestChallenge separates the auth-params and keeps each value in its quotes.
func TestChallenge(t *testing.T) {
	if got := challenge("S"); got != "S" {
		t.Errorf("challenge without parameters = %q, want the scheme alone", got)
	}
	for i := range byteValues {
		value := string([]byte{byte(i)})
		quoted := value
		switch c := byte(i); {
		case c < ' ' || c == del:
			quoted = " "
		case c == '"' || c == '\\':
			quoted = `\` + value
		}
		want := `S realm="` + quoted + "\u00e9" + quoted + `", x="y"`
		if got := challenge("S", [2]string{"realm", value + "\u00e9" + value}, [2]string{"x", "y"}); got != want {
			t.Errorf("challenge with the byte %#x = %q, want %q", i, got, want)
		}
	}
}

// TestChallengeHeaderAllocs renders in one allocation a challenge a byte longer than a
// size class of the allocator, which room for a few bytes less would not hold, whether
// the names of its parameters are longer than their values or shorter.
func TestChallengeHeaderAllocs(t *testing.T) {
	for sizeClass, e := range map[int]*authError{
		48: failure(ErrMissingCredentials, "", nil), 240: insufficientScope([]string{"a", "b"}),
	} {
		realm := strings.Repeat("r", sizeClass+1-len(challengeHeader(schemeBearer, "", e, "https://m")))
		assertAllocs(t, 1, func() { challengeHeader(schemeBearer, realm, e, "https://m") })
	}
}
