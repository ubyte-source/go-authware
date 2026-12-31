package authware

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// tokenPattern matches an HTTP token, the form of an authentication scheme.
var tokenPattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// FuzzAuthorizationCredential checks one or two Authorization values against
// a reference: two are invalid, and one holds a credential after a token that
// is the scheme in any ASCII case and one space or more, then no space or tab.
func FuzzAuthorizationCredential(f *testing.F) {
	for _, seed := range []string{
		"ApiKey abc", "aPiKeY abc", "Basic abc", schemeAPIKey, "ApiKey ", "ApiKey a b", "ApiKey a\tb", "ApiKey   abc",
		" ApiKey abc", "Api\u212aey abc", "ApiKey\tabc", "ApiKe abc", "ApiKeyX abc", "piKey abc", "ApiKey abc ", "Ap",
		"ApiKey  ", "ApiKey \tabc",
	} {
		f.Add(seed, "", false)
	}
	f.Add("ApiKey abc", "ApiKey abc", true)
	f.Fuzz(func(t *testing.T, first, second string, repeated bool) {
		values := []string{first}
		if repeated {
			values = append(values, second)
		}
		want, refusal := referenceCredential(values)
		got, e := authorizationCredential(&http.Request{Header: http.Header{headerAuthorization: values}},
			newCredentialScheme(schemeAPIKey))
		refused := ""
		if e != nil {
			refused = e.Error()
		}
		if got != want || refused != refusal {
			t.Fatalf("authorizationCredential(%q) = %q, %q, want %q, %q", values, got, refused, want, refusal)
		}
	})
}

// referenceCredential returns the ApiKey credential of the Authorization
// values, or the text of their refusal.
func referenceCredential(values []string) (credential, refusal string) {
	if len(values) > 1 {
		return "", "authware: invalid credentials: repeated Authorization header"
	}
	scheme, credential, found := strings.Cut(values[0], " ")
	credential = strings.TrimLeft(credential, " ")
	switch {
	case !found || !tokenPattern.MatchString(scheme) || !strings.EqualFold(scheme, schemeAPIKey):
		return "", "authware: missing credentials: no ApiKey credentials"
	case credential == "" || strings.ContainsAny(credential, " \t"):
		return "", "authware: invalid credentials: malformed ApiKey credentials"
	}
	return credential, ""
}

// TestAuthorizationCredentialAllocs refuses an absent, a foreign and a malformed
// credential without allocating: the scheme holds its refusals.
func TestAuthorizationCredentialAllocs(t *testing.T) {
	scheme := newCredentialScheme(schemeBearer)
	for _, tc := range []struct {
		values []string
		want   error
		msg    string
	}{
		{nil, ErrMissingCredentials, "no credentials"},
		{[]string{"Basic abc"}, ErrMissingCredentials, "no Bearer credentials"},
		{[]string{"Bearer a b"}, ErrInvalidCredentials, "malformed Bearer credentials"},
	} {
		r := &http.Request{Header: http.Header{headerAuthorization: tc.values}}
		assertAllocs(t, 0, func() {
			if got, e := authorizationCredential(r, scheme); got != "" || !errors.Is(e, tc.want) || e.msg != tc.msg {
				t.Fatalf("authorizationCredential(%q) = %q, %v, want \"\", %v: %s", tc.values, got, e, tc.want, tc.msg)
			}
		})
	}
}
