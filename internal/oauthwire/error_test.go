package oauthwire

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Literals of the error tests: the documented 256-byte cut of an excerpt, a run
// of padding, a description and a one-byte text.
const (
	excerptBytes = 256
	padding      = 300
	downText     = "upstream down"
	oneByte      = "x"
)

// errorParts is what errorMembers returns.
type errorParts struct {
	code, description string
}

func TestErrorMembersTruncates(t *testing.T) {
	t.Parallel()
	x254, x256 := strings.Repeat(oneByte, excerptBytes-2), strings.Repeat(oneByte, excerptBytes)
	cases := []struct {
		body string
		want string
	}{
		{x256, x256},
		{x256 + "y", x256},
		{x254 + " é", x254},
		{strings.Repeat(" \u2003", padding) + downText + "\n", downText},
		{"\xff\t upstream down \xff", downText},
	}
	for _, tc := range cases {
		if _, description := errorMembers([]byte(tc.body), ""); description != tc.want {
			t.Fatalf("errorMembers(%q) description = %q, want %q", tc.body, description, tc.want)
		}
	}
	long := oneByte + strings.Repeat("é", 1<<16)
	code, description := errorMembers([]byte(`{"error":"`+long+`","error_description":"`+long+`"}`), "")
	for _, s := range []string{code, description} {
		if s != long[:excerptBytes-1] {
			t.Fatalf("JSON excerpt of %d bytes: %q, want the 255 bytes before the split rune", len(s), s)
		}
	}
}

// TestExcerptCopies pins the one allocation of an excerpt: the copy that
// frees the body.
func TestExcerptCopies(t *testing.T) {
	assertAllocs(t, 1, func() { excerpt("upstream unavailable for maintenance", "") })
}

// repeatedQuery is the query of a URL, an answer to it and what an error quotes of it.
type repeatedQuery struct{ query, body, want string }

func repeatedQueries() []repeatedQuery {
	return []repeatedQuery{
		{"key=s3cr3t", "<a href='&#x2F;in?next=%2Ft%3Fkey%3Ds3cr3t'>", "<a href='&#x2F;in"},
		{"v=1&t=2;key=s3cr3t==", "bad key=s3cr3t%3D%3D, v=1, key=?", "bad"},
		{"=s3cr3t", "bad =s3cr3t", "bad"},
		{"t=1&s3cr3t=", "bad s3cr3t=", "bad"},
		{"client&&my key=1", "no client=a, my KEY=1, key=1", "no client=a, my KEY=1, key=1"},
		{"version=1", "\ufeff \t\r\n<?xml\nversion='1'?><error>no</error>",
			"\ufeff \t\r\n<?xml\nversion='1'?><error>no</error>"},
		{"key=s3cr3t", "<?xml version='1'?><e>bad key=s3cr3t</e>", "<?xml version='1'?><e>bad"},
		{"key=s3cr3t", "<?xml version='1'?><?xsl href='/t?key=s3cr3t'?>", "<?xml version='1'?><"},
		{"s3cr3t", "<?xml-model href='/t?s3cr3t'?>", "<"},
		{"s3cr3t", "<?xml version='1'><e>/t?s3cr3t</e><?end?>", "<"},
		{"key=s3cr3t", "bad key=s3cr3t <?xml version='1'?>", "bad"},
	}
}

func TestErrorMembersRepeatedQuery(t *testing.T) {
	t.Parallel()
	for _, tc := range repeatedQueries() {
		if _, description := errorMembers([]byte(tc.body), tc.query); description != tc.want {
			t.Errorf("errorMembers(%q, %q) description = %q, want %q", tc.body, tc.query, description, tc.want)
		}
	}
}

// FuzzErrorMembers checks errorMembers against oauthError, a reference that picks the
// class of the body from the body itself, for a URL whose query the body may repeat.
func FuzzErrorMembers(f *testing.F) {
	for _, body := range []string{
		`{"error":"invalid_grant","error_description":"d"}`, `{"error":null}`, `{"ERROR":"x"}`, `{"error":"  "}`,
		"{\n\"error\": \"x\",\n\"error_description\": \"d\"\n}\n",
		`{"error":"a","error":"b"}`, "  upstream down", `{"error":"x","error_description":7}`, `{"error":"\ud800"}`,
		`{"error":"x","error_description":null}`, `{"error":7}`, `[{"error":"x"}]`,
		`{"error":"x","y":[{"k":1,"k":2}]}`, `{"error":"x","y":[{"k":1},{"k":2}]}`, `{"error":"x","y":{}}`,
		`{"error":null,"error_description":"d"}`, ` {"error_description":"a\tb","error":"x"} `, `{"error":"x"`, "",
		"\u2003down? key=s", `{"error":"x","y":` + strings.Repeat("[", 32) + strings.Repeat("]", 32) + `}`,
		oddText + "/", oddText + "=", `{"error":` + oddJSON + `/","error_description":` + oddJSON + `="}`,
		`{"error":` + oddJSON + `=","error_description":` + oddJSON + `/"}`,
	} {
		f.Add(body, "")
	}
	for _, body := range variations(f, `{"error":"invalid_grant","error_description":"d"}`) {
		f.Add(body, "")
	}
	for _, tc := range repeatedQueries() {
		f.Add(tc.body, tc.query)
	}
	for _, body := range []string{
		`{"error":"no v?","error_description":"key=s3cr3t"}`, `{"error":" key=s3cr3t","error_description":"?d"}`,
		strings.Repeat(oneByte, excerptBytes-1) + "key=s3cr3t",
	} {
		f.Add(body, "v=1&key=s3cr3t")
	}
	f.Fuzz(func(t *testing.T, body, query string) {
		code, description := errorMembers([]byte(body), query)
		if got, want := (errorParts{code, description}), oauthError(t, body, query); got != want {
			t.Fatalf("errorMembers(%q, %q) = %+v, want %+v", body, query, got, want)
		}
	})
}

// oauthError decodes with encoding/json a strict object whose error is a string
// and whose error_description is absent, null or a string into their excerpts,
// unless the code is blank; any other body gives its own excerpt.
func oauthError(t *testing.T, body, query string) errorParts {
	t.Helper()
	plain := errorParts{description: excerptOf(body, query)}
	if !strictObject(body) {
		return plain
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatalf("encoding/json decoding %q, a strict object, = %v, want nil", body, err)
	}
	var code, description *string
	if json.Unmarshal(fields[ParamError], &code) != nil || code == nil {
		return plain
	}
	if raw, ok := fields[ParamErrorDescription]; ok && json.Unmarshal(raw, &description) != nil {
		return plain
	}
	if strings.TrimSpace(*code) == "" {
		return plain
	}
	want := errorParts{code: excerptOf(*code, query)}
	if description != nil {
		want.description = excerptOf(*description, query)
	}
	return want
}

// excerptOf is the documented excerpt of an answer to a URL with query, built rune by
// rune: the valid runes that end within the first 256 bytes after its leading space,
// trimmed.
func excerptOf(s, query string) string {
	s = strings.TrimLeftFunc(s[:queryStart(s, query)], unicode.IsSpace)
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if i+n > excerptBytes {
			break
		}
		if r != utf8.RuneError || n > 1 {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return strings.TrimSpace(b.String())
}

// declared matches the XML declaration that a document may start with.
var declared = regexp.MustCompile(`^[ \t\r\n\x{feff}]*<\?xml[ \t\r\n][^>]*\?>`)

// queryStart returns where s, past an XML declaration, starts to repeat a URL with
// query, at a "?" or at the name and the "=" of a parameter, or the length of s.
func queryStart(s, query string) int {
	for i := len(declared.FindString(s)); i < len(s); i++ {
		if s[i] == '?' && query != "" {
			return i
		}
		for param := range strings.SplitSeq(strings.ReplaceAll(query, ";", "&"), "&") {
			if at := strings.IndexByte(param, '='); at >= 0 && strings.HasPrefix(s[i:], param[:at+1]) {
				return i
			}
		}
	}
	return len(s)
}
