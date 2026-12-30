package cred

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// basicUser is the user of the Basic tests.
const (
	basicUser = "svc"
)

func TestBasic(t *testing.T) {
	for user, password := range map[string]string{
		basicUser: "p:w", oddValue + "/": oddText + "=", oddValue + "=": oddText + "/",
	} {
		tok, err := Basic(user, secret.New(password))
		if err != nil {
			t.Fatalf("Basic(%q) = %v, want a token", user, err)
		}
		r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
		tok.Apply(r)
		if gotUser, got, ok := r.BasicAuth(); !ok || gotUser != user || got != password {
			t.Errorf("BasicAuth() = %q, %q, %v, want %q, %q", gotUser, got, ok, user, password)
		}
	}
	for password, want := range map[string]string{"": "c3ZjOg==", ">>>": "c3ZjOj4+Pg==", "??": "c3ZjOj8/"} {
		if tok, err := Basic(basicUser, secret.New(password)); err != nil || tok.Type != "Basic" ||
			tok.Value.Reveal() != want {
			t.Errorf("Basic(svc, %s) = %v, %v, want Basic %s in the standard alphabet", password, tok, err, want)
		}
	}
}

func TestBasicRejects(t *testing.T) {
	const want = "cred: invalid config: basic user must be a header value without a colon"
	for _, user := range []string{"", "a:b", "svc\n", " svc", "s\x00vc"} {
		for _, password := range []secret.Value{{}, secret.New("p")} {
			if _, err := Basic(user, password); err == nil || !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
				t.Errorf("Basic(%q, %s) err = %v, want ErrInvalidConfig: %s", user, password, err, want)
			}
		}
	}
}
