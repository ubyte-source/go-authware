package cred

import (
	"fmt"
	"maps"
	"net/textproto"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/internal/syntax"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// piece is a stretch of a session header: the value that read finds in the answer of a
// login, or text without a read.
type piece struct {
	read func(a *loginAnswer) (string, error)
	text secret.Value
}

// parsePieces splits the value of a session header at its references. A brace that
// belongs to none stays in the text.
func parsePieces(value string) []piece {
	parts := strings.Split(value, "{")
	pieces := []piece{{text: secret.New(parts[0])}}
	for _, part := range parts[1:] {
		inner, after, closed := strings.Cut(part, "}")
		if read := parseReference(inner); closed && read != nil {
			pieces = append(pieces, piece{read: read}, piece{text: secret.New(after)})
		} else {
			pieces = append(pieces, piece{text: secret.New("{" + part)})
		}
	}
	return pieces
}

// parseReference returns what reads the value of the reference inner, the text between
// its braces, or nil when it is none.
func parseReference(inner string) func(a *loginAnswer) (string, error) {
	part, name, named := strings.Cut(inner, ":")
	switch {
	case part == "cookies" && !named:
		return (*loginAnswer).cookies
	case part == "cookie" && syntax.IsToken(name):
		return func(a *loginAnswer) (string, error) { return a.cookie(name) }
	case part == "header" && syntax.IsToken(name):
		return func(a *loginAnswer) (string, error) { return a.header(name) }
	case part == "json" && isMemberPath(name):
		return func(a *loginAnswer) (string, error) { return a.member(name) }
	}
	return nil
}

// isMemberPath reports whether path is member names joined by dots, UTF-8 without a
// brace.
func isMemberPath(path string) bool {
	return utf8.ValidString(path) && !strings.ContainsAny(path, "{}") && !slices.Contains(strings.Split(path, "."), "")
}

// configHeader is a header of a LoginConfig under its canonical name; label names it in
// a problem.
type configHeader struct {
	label, name string
	text        secret.Value
}

// loginHeaders returns the headers of a login, their references replaced, or records in
// p why it cannot carry them: a name no login can set or that repeats another, a value
// that is not clean.
func loginHeaders(p *problems.List, values map[string]secret.Value, references *strings.Replacer) []configHeader {
	headers := configHeaders(p, "login", isLoginHeader, values)
	for i, h := range headers {
		value := references.Replace(h.text.Reveal())
		if !syntax.IsFieldValue(value) || h.name == hostHeader && !netguard.SentAsIs(value) {
			p.Addf(notHeaderValue, h.label)
		}
		headers[i].text = secret.New(value)
	}
	return headers
}

// mediaType returns the type that headers, those of a login, give its body, in lower
// case and without parameters: application/json when they name none.
func mediaType(headers []configHeader) string {
	for _, h := range headers {
		if h.name == "Content-Type" {
			kind, _, _ := strings.Cut(h.text.Reveal(), ";")
			return strings.ToLower(strings.TrimSpace(kind))
		}
	}
	return oauthwire.JSONContentType
}

// isLoginHeader reports whether name is one of a header that a login can carry.
func isLoginHeader(name string) bool { return name == hostHeader || isHeader(name) }

// configHeaders returns values, the headers of a login or a session as kind says, in
// the order of their names, or records in p each name that admits refuses or that
// repeats another.
func configHeaders(p *problems.List, kind string, admits func(name string) bool, values map[string]secret.Value,
) []configHeader {
	headers := make([]configHeader, 0, len(values))
	for _, name := range slices.Sorted(maps.Keys(values)) {
		h := configHeader{name: textproto.CanonicalMIMEHeaderKey(name), text: values[name]}
		h.label = fmt.Sprintf("%s header %q", kind, h.name)
		if !admits(h.name) {
			p.Addf(notHeaderName, h.label)
		}
		if slices.ContainsFunc(headers, func(other configHeader) bool { return other.name == h.name }) {
			p.Addf("%s is set twice", h.label)
		}
		headers = append(headers, h)
	}
	return headers
}

// sessionHeader is a header of the signed requests, its value split at its references.
type sessionHeader struct {
	label, name string
	pieces      []piece
}

// sessionHeaders returns the headers of values in the order of their names, or records
// in p why they cannot carry a session: a name no request can set or that repeats
// another, a value that is not clean, a brace of no reference, no reference at all.
func sessionHeaders(p *problems.List, values map[string]secret.Value) []sessionHeader {
	headers := make([]sessionHeader, 0, len(values))
	referenced := false
	for _, h := range configHeaders(p, "session", isHeader, values) {
		pieces := parsePieces(h.text.Reveal())
		value := sample(pieces)
		if strings.ContainsAny(value, "{}") {
			p.Addf("%s: a brace belongs to none of {cookies}, {cookie:NAME}, {header:NAME} and {json:A.B}", h.label)
		}
		if !syntax.IsFieldValue(value) {
			p.Addf(notHeaderValue, h.label)
		}
		referenced = referenced || slices.ContainsFunc(pieces, func(q piece) bool { return q.read != nil })
		headers = append(headers, sessionHeader{label: h.label, name: h.name, pieces: pieces})
	}
	if !referenced {
		p.Addf("no session header refers to the login's answer")
	}
	return headers
}

// sample renders pieces with a letter in place of each value a reference reads.
func sample(pieces []piece) string {
	var b strings.Builder
	for _, q := range pieces {
		if q.read == nil {
			b.WriteString(q.text.Reveal())
		} else {
			b.WriteByte('x')
		}
	}
	return b.String()
}

// token returns the header as a token, its references replaced by the values they read
// in a, or an error wrapping ErrInvalidTokenResponse.
func (h *sessionHeader) token(a *loginAnswer) (*Token, error) {
	var b strings.Builder
	for _, q := range h.pieces {
		text := q.text.Reveal()
		if q.read != nil {
			value, err := q.read(a)
			if err != nil {
				return nil, err
			}
			text = value
		}
		b.WriteString(text)
	}
	if !syntax.IsFieldValue(b.String()) {
		return nil, fmt.Errorf("%w: "+notHeaderValue, ErrInvalidTokenResponse, h.label)
	}
	tok := &Token{Header: h.name, Value: secret.New(b.String()), Bare: true}
	return tok.shared(), nil
}

// maxSession bounds in bytes the values of the headers that carry a session.
const maxSession = 64 << 10

// headersToken returns the token that carries in headers, one at least, the session a
// opens, or an error wrapping ErrInvalidTokenResponse.
func headersToken(headers []sessionHeader, a *loginAnswer) (*Token, error) {
	tokens := make([]*Token, len(headers))
	size := 0
	for i := range headers {
		tok, err := headers[i].token(a)
		if err != nil {
			return nil, err
		}
		tokens[i] = tok
		size += len(tok.Value.Reveal())
	}
	if size > maxSession {
		return nil, fmt.Errorf("%w: a session of more than %d bytes", ErrInvalidTokenResponse, maxSession)
	}
	tokens[0].companions = tokens[1:]
	return tokens[0], nil
}
