package oauthwire

import (
	"errors"
	"strings"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
)

// maxErrorExcerpt bounds in bytes each text kept from an answer that is not 2xx.
const maxErrorExcerpt = 256

// errNotOAuth refuses a body that is not a strict OAuth error object.
var errNotOAuth = errors.New("not an OAuth error object")

const (
	// ParamError holds the code of an OAuth error object, which has always one.
	ParamError = "error"
	// ParamErrorDescription holds the text for a person that an error object may add.
	ParamErrorDescription = "error_description"
)

// CodeTemporarilyUnavailable is the error code of a server that cannot
// answer the request now.
const CodeTemporarilyUnavailable = "temporarily_unavailable"

// errorMembers returns the code and the description of body, an answer that is not 2xx
// to a URL with query, each kept as its excerpt; a body that is not a strict OAuth
// error object with a code has no code and becomes the description.
func errorMembers(body []byte, query string) (code, description string) {
	text := string(body)
	err := jsonobj.Iterate(text, errNotOAuth, func(name, value string) error {
		switch name {
		case ParamError:
			return jsonobj.CopyString(&code, name, value, errNotOAuth)
		case ParamErrorDescription:
			return jsonobj.CopyString(&description, name, value, errNotOAuth)
		}
		return nil
	})
	if err == nil && strings.TrimSpace(code) != "" {
		return excerpt(code, query), excerpt(description, query)
	}
	return "", excerpt(text, query)
}

// excerpt copies what beforeQuery leaves of s, cut to maxErrorExcerpt bytes past its
// leading space, drops invalid UTF-8, a rune split by the cut included, and trims the
// result, so an error never keeps the body it quotes.
func excerpt(s, query string) string {
	s = strings.TrimSpace(beforeQuery(s, query))
	return strings.Clone(strings.TrimSpace(strings.ToValidUTF8(s[:min(len(s), maxErrorExcerpt)], "")))
}

// beforeQuery returns s, or for a URL with query what precedes its first "?" and the
// first name of query with its "=", both past an XML declaration: an answer may repeat
// the URL, cut or escaped, and a value there can be a key.
func beforeQuery(s, query string) string {
	if query == "" {
		return s
	}
	text := pastDeclaration(s)
	before, _, _ := strings.Cut(text, "?")
	end := len(before)
	for param := range strings.FieldsFuncSeq(query, func(c rune) bool { return c == '&' || c == ';' }) {
		if name, _, valued := strings.Cut(param, "="); valued {
			before, _, _ = strings.Cut(text, name+"=")
			end = min(end, len(before))
		}
	}
	return s[:len(s)-len(text)+end]
}

// pastDeclaration returns s without the XML declaration that it may start with.
func pastDeclaration(s string) string {
	const space = " \t\r\n"
	end := strings.IndexByte(s, '>') + 1
	attributes, declared := strings.CutPrefix(strings.TrimLeft(s[:end], "\ufeff"+space), "<?xml")
	if declared && strings.HasSuffix(attributes, "?>") && strings.IndexAny(attributes, space) == 0 {
		return s[end:]
	}
	return s
}
