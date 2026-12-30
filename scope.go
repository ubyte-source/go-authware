package authware

import (
	"strings"

	"github.com/ubyte-source/go-authware/v2/internal/syntax"
)

// separatesScopes reports whether c is a space, the only scope separator.
func separatesScopes(c rune) bool { return c == ' ' }

// scopeTokens splits s on spaces, dropping empty tokens.
func scopeTokens(s string) []string { return strings.FieldsFunc(s, separatesScopes) }

// scopeList reports whether every field scopeTokens splits s into is a scope
// token.
func scopeList(s string) bool {
	for field := range strings.FieldsFuncSeq(s, separatesScopes) {
		if !syntax.IsScope(field) {
			return false
		}
	}
	return true
}
