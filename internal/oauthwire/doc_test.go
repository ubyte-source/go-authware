package oauthwire

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
)

// allocRuns is how many runs assertAllocs averages.
const allocRuns = 100

// raceEnabled reports whether the test binary runs the race detector.
func raceEnabled() bool {
	info, _ := debug.ReadBuildInfo()
	return info != nil &&
		slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: strconv.FormatBool(true)})
}

// assertAllocs fails t unless f allocates want times per run, averaged over
// allocRuns runs. The race detector changes allocation counts and drops pooled
// items, so under it f runs once, unchecked.
func assertAllocs(t *testing.T, want float64, f func()) {
	t.Helper()
	if raceEnabled() {
		f()
		return
	}
	if got := testing.AllocsPerRun(allocRuns, f); got != want {
		t.Errorf("allocs per run = %.0f, want %.0f", got, want)
	}
}

// tokenURL returns the token endpoint of the fixtures.
func tokenURL() *url.URL {
	return &url.URL{Scheme: "https", Host: "idp.example.com", Path: "/token"}
}

// errTooLarge is the error the tests pass for an oversized body.
var errTooLarge = errors.New("test: body too large")

// strictObject reports whether body passes the strict walker.
func strictObject(body string) bool {
	return jsonobj.Iterate(body, errNotOAuth, func(_, _ string) error { return nil }) == nil
}

// closeBody reads its content and counts closes, each failing with err.
type closeBody struct {
	io.Reader

	err    error
	closes int
}

func (b *closeBody) Close() error {
	b.closes++
	return b.err
}

// errClose is the error a failing closeBody returns.
var errClose = errors.New("test: close failed")

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// errSend is the failure of a transport that sends nothing.
var errSend = errors.New("test: send failed")

// testBody is the answer of the fetch and send tests, longer than the 64 bytes that a
// cut might keep.
const testBody = "An answer, longer than the 64 bytes that a cut might keep of a text"

// oddText is a text that a trim, a change of case, a repair of its UTF-8, a dropped
// control byte and a cut at 64 bytes all alter, and oddJSON the start of a JSON string
// of such a text; a test ends them in "/" or in "=".
const (
	oddText = " \x01\xffOdd bytes, and more of them than the 64 that a cut might keep of a text"
	oddJSON = `" \u0001Odd bytes, and more of them than the 64 that a cut might keep of a text`
)

const jsonNull = "null"

// variations returns the JSON object doc with one member changed at a time: left out,
// in capitals, a byte longer, and with a value of each kind.
func variations(tb testing.TB, doc string) []string {
	tb.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &members); err != nil {
		tb.Fatalf("Unmarshal(%s) = %v, want an object", doc, err)
	}
	const deepest = 31 // the object is a level of the 32
	arrays := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	docs := []string{"\ufeff" + doc, doc + "x", doc + "/", doc + "="}
	for _, value := range []string{
		"\"\xff\"", `"\ud800"`, `{"a":1,"a":1}`, "[1e400]", arrays(deepest), arrays(deepest + 1),
	} {
		docs = append(docs, `{"x":`+value+","+strings.TrimPrefix(doc, "{"))
	}
	for name, value := range members {
		var others strings.Builder
		for other, v := range members {
			if other != name {
				others.WriteString(strconv.Quote(other) + ":" + string(v) + ",")
			}
		}
		add := func(name, value string) { docs = append(docs, "{"+others.String()+strconv.Quote(name)+":"+value+"}") }
		add("left out", jsonNull)
		for _, other := range []string{strings.ToUpper(name), name + "x", " " + name, name + "/", name + "="} {
			add(other, string(value))
		}
		for _, kind := range []string{
			jsonNull, "true", "false", "0", "-1", "1.5", "1e400", `""`, `" "`, `"1"`, `"a b"`, "[]", "[null]",
			`["a",1]`, "{}", `{"a":1}`,
		} {
			add(name, kind)
		}
	}
	slices.Sort(docs)
	return docs
}
