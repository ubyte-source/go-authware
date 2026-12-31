package authware

import (
	"slices"
	"strings"
	"testing"
)

// TestScopeTokens splits a list on spaces alone, without empty tokens, in one
// allocation, and scopeList reads without any whether each is a scope token.
func TestScopeTokens(t *testing.T) {
	const foreign = "a\t\n\v\f\r\u0085\u00a0\u2028x"
	for in, want := range map[string]struct {
		tokens []string
		list   bool
	}{
		"": {nil, true}, "  a  b a ": {[]string{scopeA, scopeB, scopeA}, true},
		foreign + " b": {[]string{foreign, scopeB}, false}, `a b"`: {[]string{scopeA, `b"`}, false},
	} {
		if tokens, list := scopeTokens(in), scopeList(in); !slices.Equal(tokens, want.tokens) || list != want.list {
			t.Errorf("scopeTokens(%q) = %q, a list %t, want %q, %t", in, tokens, list, want.tokens, want.list)
		}
	}
	const list = "orders.read orders.write stock.read stock.write admin"
	var tokens []string
	assertAllocs(t, 1, func() { tokens = scopeTokens(list) })
	assertAllocs(t, 0, func() { scopeList(list) })
	if want := strings.Split(list, " "); !slices.Equal(tokens, want) {
		t.Errorf("scopeTokens(%q) = %q, want %q", list, tokens, want)
	}
}
