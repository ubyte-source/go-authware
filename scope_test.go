package authware

import (
	"slices"
	"testing"
)

func TestScopeTokens(t *testing.T) {
	for in, want := range map[string][]string{
		"":                                 nil,
		"  a  b a ":                        {scopeA, scopeB, scopeA},
		"a\t\n\v\f\r\u0085\u00a0\u2028x b": {"a\t\n\v\f\r\u0085\u00a0\u2028x", scopeB},
	} {
		if got := scopeTokens(in); !slices.Equal(got, want) {
			t.Errorf("scopeTokens(%q) = %q, want %q", in, got, want)
		}
	}
	// One allocation: the tokens are counted before the split.
	assertAllocs(t, 1, func() { scopeTokens("orders.read orders.write admin") })
}

// TestScopeList accepts the lists whose fields are all scope tokens, the empty
// list among them, and reads a list without allocating.
func TestScopeList(t *testing.T) {
	for in, want := range map[string]bool{
		"  a  b ": true, "admin\tx b": false, "a \x1f b": false, `a b c"`: false,
	} {
		if got := scopeList(in); got != want {
			t.Errorf("scopeList(%q) = %t, want %t", in, got, want)
		}
	}
	assertAllocs(t, 0, func() { scopeList("orders.read orders.write admin") })
}
