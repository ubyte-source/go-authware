package cred

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ubyte-source/go-authware/v2/internal/problems"
)

// texts returns the text of each piece, that of a reference being the reason why an
// empty answer has no value for it, between angle brackets.
func texts(pieces []piece) string {
	var b strings.Builder
	for _, q := range pieces {
		if q.read != nil {
			_, err := q.read(answerOf("{}"))
			_, missing, _ := strings.Cut(err.Error(), "the login's answer has no ")
			fmt.Fprintf(&b, "<%s>", missing)
			continue
		}
		b.WriteString(q.text.Reveal())
	}
	return b.String()
}

func TestSessionHeaders(t *testing.T) {
	p := problems.New(ErrInvalidConfig)
	headers := sessionHeaders(p, secrets(map[string]string{
		"x-csrf": "{cookie:csrf}", "Referer": "https://api.example/", "cookie": "{cookies}",
	}))
	got := make([]string, len(headers))
	for i, h := range headers {
		got[i] = h.name + ": " + texts(h.pieces)
	}
	if want := "Referer: https://api.example/|Cookie: <live cookie>|X-Csrf: <cookie csrf>"; p.Err() != nil ||
		strings.Join(got, "|") != want {
		t.Fatalf("sessionHeaders = %q, %v, want %q in the order of the names", got, p.Err(), want)
	}
	const (
		cookie, prefix = "{cookies}", "cred: invalid config: "
		notSettable    = " is not a header name a request can set"
		wrongBrace     = ": a brace belongs to none of {cookies}, {cookie:NAME}, {header:NAME} and {json:A.B}"
		notValue       = " is empty or not a valid header value"
	)
	for _, tc := range []struct {
		name   string
		values map[string]string
		want   string
	}{
		{"no reference", map[string]string{"X-Key": "k"}, "no session header refers to the login's answer"},
		{"no name", map[string]string{"": cookie, "Cookie": cookie}, `session header ""` + notSettable},
		{"spaced name and brace", map[string]string{"X Key": "{key}", "Cookie": cookie},
			`session header "X Key"` + notSettable + newline + prefix + `session header "X Key"` + wrongBrace},
		{"host", map[string]string{"host": cookie}, `session header "Host"` + notSettable},
		{"repeated name", map[string]string{"cookie": cookie, "Cookie": cookie, "X-Key": cookie},
			`session header "Cookie" is set twice`},
		{"brace beside a reference", map[string]string{"x-key": "{cookies}}"}, `session header "X-Key"` + wrongBrace},
		{"brace alone", map[string]string{"x-key": "{k", "x-session": "k}", "Cookie": cookie},
			`session header "X-Key"` + wrongBrace + newline + prefix + `session header "X-Session"` + wrongBrace},
		{"brace and line break", map[string]string{"X-Key": "{key}\n{cookies}"},
			`session header "X-Key"` + wrongBrace + newline + prefix + `session header "X-Key"` + notValue},
		{"empty value", map[string]string{"x-key": "", "Cookie": cookie}, `session header "X-Key"` + notValue},
		{"line break", map[string]string{"X-Key": "a\n{cookies}"}, `session header "X-Key"` + notValue},
		{"leading space", map[string]string{"X-Key": " {cookies}"}, `session header "X-Key"` + notValue},
	} {
		p := problems.New(ErrInvalidConfig)
		sessionHeaders(p, secrets(tc.values))
		if err := p.Err(); !errors.Is(err, ErrInvalidConfig) || err.Error() != prefix+tc.want {
			t.Errorf("%s: sessionHeaders problems = %v, want %q", tc.name, err, prefix+tc.want)
		}
	}
}

// TestHeadersToken sets every session header with the values of the answer, the first
// one of a header named in any case, and none when one of them is missing, empty or
// cannot be a header.
func TestHeadersToken(t *testing.T) {
	headers := func(values map[string]string) []sessionHeader {
		p := problems.New(ErrInvalidConfig)
		h := sessionHeaders(p, secrets(values))
		if err := p.Err(); err != nil {
			t.Fatalf("sessionHeaders(%v) = %v, want nil", values, err)
		}
		return h
	}
	a := answerOf(`{"token":"t1","cut":"a\nb"}`, "sid=s1", "csrf=c1")
	a.Header["X-Session"], a.Header["X-Empty"] = []string{"x1", "x2"}, []string{""}
	tok, err := headersToken(headers(map[string]string{
		"Cookie": "{cookies}", "X-Csrf": "{cookie:csrf}", "X-Session": "{header:x-session}",
		"Authorization": "Token {json:token}", "Referer": "https://api.example/",
	}), a)
	if err != nil {
		t.Fatalf("headersToken = %v, want a token", err)
	}
	r := newReq(t, "GET", testAPIURL, nil)
	tok.Apply(r)
	for name, want := range map[string]string{
		"Cookie": "sid=s1; csrf=c1", "X-Csrf": "c1", "X-Session": "x1", authorization: "Token t1",
		"Referer": "https://api.example/",
	} {
		if got := r.Header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q once", name, got, want)
		}
	}
	for value, want := range map[string]string{
		"{cookie:absent}":  "the login's answer has no cookie absent",
		"{header:X-Empty}": "the login's answer has no header X-Empty",
		"{json:cut}":       `session header "X-Key" is empty or not a valid header value`,
	} {
		tok, err := headersToken(headers(map[string]string{"Cookie": "{cookies}", "X-Key": value}), a)
		if tok != nil || !errors.Is(err, ErrInvalidTokenResponse) || err.Error() != "invalid token response: "+want {
			t.Errorf("headersToken(X-Key: %s) = %v, %v, want ErrInvalidTokenResponse: %s", value, tok, err, want)
		}
	}
}

// TestHeadersTokenSize carries a session of 64 KiB, counted over all its headers, and
// refuses one of a byte more.
func TestHeadersTokenSize(t *testing.T) {
	const kib64 = 64 << 10
	p := problems.New(ErrInvalidConfig)
	headers := sessionHeaders(p, secrets(map[string]string{"X-Id": "{json:id}", "X-Key": "{json:key}"}))
	key := strings.Repeat("k", kib64-1)
	tok, err := headersToken(headers, answerOf(`{"id":"i","key":"`+key+`"}`))
	if err != nil || tok.Value.Reveal() != "i" || tok.companions[0].Value.Reveal() != key {
		t.Fatalf("headersToken of 64 KiB = %v, %v, want a token", tok, err)
	}
	tok, err = headersToken(headers, answerOf(`{"id":"ii","key":"`+key+`"}`))
	if tok != nil || !errors.Is(err, ErrInvalidTokenResponse) ||
		err.Error() != "invalid token response: a session of more than 65536 bytes" {
		t.Fatalf("headersToken of a byte more = %v, %v, want ErrInvalidTokenResponse", tok, err)
	}
}

// FuzzParsePieces finds the references of a value that a regular expression finds, but
// those with a member that is not UTF-8, and leaves the rest as it is.
func FuzzParsePieces(f *testing.F) {
	for _, seed := range []string{
		"", "plain", "{cookies}", "a={cookie:a}; b", "{header:X}{json:a.b}", "{json:a}}", "{", "{{cookies}}",
		"<{json:<}", "\xff{cookies}", "{json:a\xff}", "a}{cookies}", "{cookies", "{}", "a {cookie:a} {cookie:b} b",
		"{cookies:}{cookies:sid}{Cookie:sid}{other:sid}", "{cookie}{cookie:}{cookie:s d}{header}{header:X Token}",
		"{json}{json:}{json:.a}{json:a..b}{json:a.}{json:{a}", "{cookie:a.b}{cookie:a:b}{header:}{header:X_Y}",
		"{Header:X}{Json:a}{json:a b}", oddText + "/{cookies}" + oddText + "/", oddText + "={cookies}" + oddText + "=",
		"{" + oddText + "/", "{" + oddText + "=", "{cookiesx}{xcookies}{cookie}{cookiex:a}{xcookie:a}{cook:a}",
		"{headerx:a}{xheader:a}{head:a}{jsonx:a}{xjson:a}{js:a}{json:a:b}",
	} {
		f.Add(seed)
	}
	const name, path = "[-!#$%&'*+.^_`|~0-9A-Za-z]+", `[^{}.]+(?:\.[^{}.]+)*`
	reference := regexp.MustCompile(`\{(?:cookies|(?:cookie|header):` + name + `|json:` + path + `)\}`)
	missing := func(ref string) string {
		if !utf8.ValidString(ref) {
			return ref
		}
		kind, name, _ := strings.Cut(strings.Trim(ref, "{}"), ":")
		return map[string]string{
			"cookies": "<live cookie>", "cookie": "<cookie " + name + ">", "header": "<header " + name + ">",
			"json": "<member " + name + ">",
		}[kind]
	}
	f.Fuzz(func(t *testing.T, value string) {
		if got, want := texts(parsePieces(value)), reference.ReplaceAllStringFunc(value, missing); got != want {
			t.Fatalf("parsePieces(%q) = %q, want %q", value, got, want)
		}
	})
}
