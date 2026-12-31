package problems

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var (
	// errSentinel is the sentinel the tested problems wrap.
	errSentinel = errors.New("pkg: invalid config")
	// errCause is the cause a problem carries.
	errCause = errors.New("cause")
	// errOwn is a problem that wraps the sentinel through a sentinel of its own.
	errOwn = fmt.Errorf("%w: insecure URL", errSentinel)
)

// minBytes is a length bound of a problem.
const minBytes = 32

func TestListScopes(t *testing.T) {
	t.Parallel()
	l := New(errSentinel)
	l.Scopes([]string{" a%20b", "a", "A", "a/", "a=", " a%20b", "", "a", "a"})
	want := "pkg: invalid config: scope \" a%20b\" is not a scope token\n" +
		"pkg: invalid config: scope \" a%20b\" is not a scope token\n" +
		"pkg: invalid config: scope \" a%20b\" is repeated\n" +
		"pkg: invalid config: scope \"\" is not a scope token\n" +
		"pkg: invalid config: scope \"a\" is repeated\n" +
		"pkg: invalid config: scope \"a\" is repeated"
	if err := l.Err(); !errors.Is(err, errSentinel) || err.Error() != want {
		t.Fatalf("Err = %v, want %q", err, want)
	}
}

func TestListScopeToken(t *testing.T) {
	t.Parallel()
	l := New(errSentinel)
	l.ScopeToken("scope prefix", "api://app/")
	l.ScopeToken("scope prefix", `a"b`)
	if want := `pkg: invalid config: scope prefix "a\"b" is not a scope token`; !errors.Is(l.Err(), errSentinel) ||
		l.Err().Error() != want {
		t.Fatalf("ScopeToken(a\"b) = %v, want %q", l.Err(), want)
	}
}

// TestListErr joins the problems in the order recorded, each one wrapping the sentinel
// and its cause.
func TestListErr(t *testing.T) {
	t.Parallel()
	l := New(errSentinel)
	l.Add(nil)
	if err := l.Err(); err != nil {
		t.Fatalf("Err after Add(nil) = %v, want nil", err)
	}
	l.Addf("no key")
	l.Addf("%s is shorter than %d bytes", "token", minBytes)
	l.Add(errOwn)
	l.Wrap("issuer", errCause)
	var joined interface{ Unwrap() []error }
	if !errors.As(l.Err(), &joined) {
		t.Fatalf("Err = %T, want the joined problems", l.Err())
	}
	got, want := joined.Unwrap(), []struct {
		text  string
		cause error
	}{
		{"pkg: invalid config: no key", errSentinel},
		{"pkg: invalid config: token is shorter than 32 bytes", errSentinel},
		{"pkg: invalid config: insecure URL", errOwn}, {"pkg: invalid config: issuer: cause", errCause},
	}
	for i, tc := range want {
		if len(got) != len(want) || got[i].Error() != tc.text || !errors.Is(got[i], errSentinel) ||
			!errors.Is(got[i], tc.cause) {
			t.Fatalf("problems = %q, want %q as number %d of %d, wrapping its cause", got, tc.text, i, len(want))
		}
	}
}

func TestListNonNegative(t *testing.T) {
	l := New(errSentinel)
	l.NonNegative("zero", 0)
	l.NonNegative("lifetime", time.Nanosecond)
	if err := l.Err(); err != nil {
		t.Fatalf("NonNegative(0 and 1ns) = %v, want no problem", err)
	}
	l.NonNegative("timeout", -time.Nanosecond)
	if err := l.Err(); !errors.Is(err, errSentinel) || err.Error() != errSentinel.Error()+": timeout is negative" {
		t.Fatalf("NonNegative(-1ns) = %v, want the negative timeout", err)
	}
}
