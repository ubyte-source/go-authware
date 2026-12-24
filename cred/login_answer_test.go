package cred

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestLoginAnswerCookies keeps the cookies without their attributes, their quotes as
// the server wrote them, and none that the answer sets again, deletes or leaves empty.
func TestLoginAnswerCookies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(http.TimeFormat) }
		for _, tc := range []struct {
			name string
			set  []string
			want string
		}{
			{"attributes", []string{"sid=a1; Path=/; HttpOnly; Secure; SameSite=Lax"}, "sid=a1"},
			{"order", []string{"b=2", "a=1"}, "b=2; a=1"},
			{"replaced", []string{"sid=old; Path=/a", "csrf=c", "sid=new; Path=/a"}, "csrf=c; sid=new"},
			{"other path", []string{"sid=a; Path=/a", "sid=b; Path=/", "sid=; Path=/; Max-Age=0"}, "sid=a"},
			{"other domain", []string{"sid=a; Domain=x.example", "sid=b; Domain=y.example"}, "sid=a; sid=b"},
			{"quotes", []string{`sid="a b"`}, `sid="a b"`},
			{"deleted by age", []string{"sid=a", "csrf=c", "sid=gone; Max-Age=0"}, "csrf=c"},
			{"deleted by date", []string{"csrf=c", "sid=a; Expires=" + at(0)}, "csrf=c"},
			{"expires later", []string{"sid=a; Expires=" + at(time.Second)}, "sid=a"},
			{"no date", []string{"sid=a; Expires=0"}, "sid=a"},
			{"age before date", []string{"sid=a; Max-Age=1; Expires=" + at(-time.Hour)}, "sid=a"},
			{"left empty", []string{"csrf=c", "sid=", `x=""`}, "csrf=c"},
			{"emptied later", []string{"sid=a", "csrf=c", "sid="}, "csrf=c"},
			{"none", nil, ""},
			{"all deleted", []string{"sid=a; Max-Age=0", "csrf="}, ""},
		} {
			got, err := answerOf("", tc.set...).cookies()
			if got != tc.want || (tc.want == "") != errors.Is(err, ErrInvalidTokenResponse) {
				t.Errorf("%s: cookies() = %q, %v; want %q, or ErrInvalidTokenResponse without any", tc.name, got, err,
					tc.want)
			}
		}
	})
}

// TestExpired reads the end of a cookie in every layout of its date.
func TestExpired(t *testing.T) {
	end := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, date := range []string{
		"Fri, 02 Jan 2026 03:04:05 GMT", "Fri, 2 Jan 2026 03:04:05 GMT", "Fri, 02-Jan-2026 03:04:05 GMT",
		"Fri, 2-Jan-26 03:04:05 GMT", "Friday, 02-Jan-2026 03:04:05 UTC", "Friday, 02-Jan-26 03:04:05 GMT",
		"02 Jan 2026 03:04:05 -0000", "Fri Jan  2 03:04:05 2026",
	} {
		c, err := http.ParseSetCookie("sid=a; Expires=" + date)
		if err != nil || expired(c, end.Add(-time.Nanosecond)) || !expired(c, end) {
			t.Errorf("cookie until %q = %v, %v, want it expired from then on", date, c, err)
		}
	}
}

func TestLoginAnswerCookie(t *testing.T) {
	a := answerOf("", "sid=a0; Path=/", "sid=a1; Path=/a", `csrf="q"`, "empty=", "gone=x; Max-Age=0")
	for name, want := range map[string]string{"sid": "a1", "csrf": "q"} {
		if got, err := a.cookie(name); err != nil || got != want {
			t.Errorf("cookie(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"empty", "gone", "SID", "absent"} {
		got, err := a.cookie(name)
		if want := "invalid token response: the login's answer has no cookie " + name; got != "" ||
			!errors.Is(err, ErrInvalidTokenResponse) || err.Error() != want {
			t.Errorf("cookie(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
}

func TestLoginAnswerHeader(t *testing.T) {
	a := &loginAnswer{Header: http.Header{"X-Session-Token": {"s1", "s2"}, "X-Empty": {""}}}
	if got, err := a.header("x-session-token"); err != nil || got != "s1" {
		t.Fatalf("header(x-session-token) = %q, %v, want s1", got, err)
	}
	for _, name := range []string{"X-Empty", "X-Absent"} {
		got, err := a.header(name)
		if want := "invalid token response: the login's answer has no header " + name; got != "" ||
			!errors.Is(err, ErrInvalidTokenResponse) || err.Error() != want {
			t.Errorf("header(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
}

// memberDoc is an answer with a member of every kind.
const memberDoc = `{"id":"a\u002fb","list":["x",{"site":"no"}],"data":{"list":[[{"id":"no"}]],"site":"Alpha",` +
	`"deep":{"id":"7"},"site.id":"no"},"n":1,"none":null,"empty":"","open":{},` +
	`"last":{"in":"no"}}`

func TestLoginAnswerMember(t *testing.T) {
	for path, want := range map[string]string{"id": "a/b", "data.site": "Alpha", "data.deep.id": "7"} {
		if got, err := answerOf(memberDoc).member(path); err != nil || got != want {
			t.Errorf("member(%s) = %q, %v, want %q", path, got, err, want)
		}
	}
	for path, want := range map[string]string{
		"absent":       "the login's answer has no member absent",
		"data.absent":  "the login's answer has no member data.absent",
		"data.id":      "the login's answer has no member data.id",
		"site":         "the login's answer has no member site",
		"empty":        "the login's answer has no member empty",
		"list.site":    "the login's answer has no member list.site",
		"data.list.id": "the login's answer has no member data.list.id",
		"id.x":         "the login's answer has no member id.x",
		"id.site":      "the login's answer has no member id.site",
		"open.n":       "the login's answer has no member open.n",
		"open.in":      "the login's answer has no member open.in",
		"n":            "n is not a string",
		"none":         "none is not a string",
		"list":         "list is not a string",
		"data":         "data is not a string",
		"data.deep":    "data.deep is not a string",
	} {
		got, err := answerOf(memberDoc).member(path)
		if got != "" || !errors.Is(err, ErrInvalidTokenResponse) || err.Error() != "invalid token response: "+want {
			t.Errorf("member(%s) = %q, %v, want ErrInvalidTokenResponse: %s", path, got, err, want)
		}
	}
}

// Bounds of assertLinearCost: a call on costScale times the input may take at most
// costMargin*costScale times as long, timed as the fastest of costTrials runs in one of
// costAttempts attempts.
const (
	costScale    = 8
	costMargin   = 3
	costTrials   = 5
	costAttempts = 3
)

// fastestRun returns the time of the fastest of costTrials runs of f.
func fastestRun(f func()) time.Duration {
	var fastest time.Duration
	for trial := range costTrials {
		start := time.Now()
		f()
		if elapsed := time.Since(start); trial == 0 || elapsed < fastest {
			fastest = elapsed
		}
	}
	return fastest
}

// assertLinearCost fails t unless large, which works on costScale times the input of
// small, takes at most costMargin*costScale times as long. The race detector's overhead
// is not linear, so under it large runs once, unchecked.
func assertLinearCost(t *testing.T, small, large func()) {
	t.Helper()
	if raceEnabled() {
		large()
		return
	}
	var base, scaled time.Duration
	for range costAttempts {
		if base, scaled = fastestRun(small), fastestRun(large); scaled <= costMargin*costScale*base {
			return
		}
	}
	t.Errorf("%d times the input took %s against %s, want at most %d times as long (linear cost)",
		costScale, scaled, base, costMargin*costScale)
}

// nested returns a document whose string at the path of depth names a is n bytes long,
// and that path.
func nested(depth, n int) (doc, path string) {
	doc = strings.Repeat(`{"a":`, depth) + `"` + strings.Repeat("x", n) + `"` + strings.Repeat("}", depth)
	return doc, strings.TrimSuffix(strings.Repeat("a.", depth), ".")
}

// TestLoginAnswerMemberCostIsLinear walks the answer once, however deep the member
// lies.
func TestLoginAnswerMemberCostIsLinear(t *testing.T) {
	const size, shallow, deep = 1 << 16, 1, 32
	run := func(depth, n int) func() {
		doc, path := nested(depth, n)
		a := answerOf(doc)
		return func() {
			if got, err := a.member(path); err != nil || len(got) != n {
				t.Fatalf("member %d deep = %d bytes, %v, want %d", depth, len(got), err, n)
			}
		}
	}
	assertLinearCost(t, run(shallow, size), run(deep, costScale*size))
}

// TestLoginAnswerCookiesCostIsLinear reads each cookie once, however many there are.
func TestLoginAnswerCookiesCostIsLinear(t *testing.T) {
	const few = 256
	run := func(n int) func() {
		set := make([]string, n)
		for i := range set {
			set[i] = "c" + strconv.Itoa(i) + "=v"
		}
		a := answerOf("", set...)
		return func() {
			if got, err := a.cookies(); err != nil || strings.Count(got, "=v") != n {
				t.Fatalf("cookies() of %d = %d bytes, %v, want each", n, len(got), err)
			}
		}
	}
	assertLinearCost(t, run(few), run(costScale*few))
}

// TestLoginAnswerMemberNoObject reads no member of an answer that is not one JSON
// object without a repeated name.
func TestLoginAnswerMemberNoObject(t *testing.T) {
	for _, doc := range []string{"", "<html>", `["id"]`, `{"id":"a","id":"b"}`, `{"id":"a"} x`} {
		if got, err := answerOf(doc).member("id"); got != "" || !errors.Is(err, ErrInvalidTokenResponse) {
			t.Errorf("member(id) of %q = %q, %v, want ErrInvalidTokenResponse", doc, got, err)
		}
	}
}

func TestLoginAnswerConfirm(t *testing.T) {
	a := answerOf(`{"data":{"site":"Default"},"none":null}`)
	for _, tenant := range []string{"Default", "default", "DEFAULT"} {
		if err := a.confirm("data.site", tenant); err != nil {
			t.Errorf("confirm(data.site, %s) = %v, want nil", tenant, err)
		}
	}
	for path, want := range map[string]string{
		"data.site": "the login's answer names another tenant",
		"none":      "none is not a string",
		"absent":    "the login's answer has no member absent",
	} {
		err := a.confirm(path, "alpha")
		if err == nil || !errors.Is(err, ErrInvalidTokenResponse) || err.Error() != "invalid token response: "+want {
			t.Errorf("confirm(%s, alpha) = %v, want ErrInvalidTokenResponse: %s", path, err, want)
		}
	}
	if err := cmp.Or(a.confirm("", "alpha"), a.confirm("absent", "")); err != nil {
		t.Fatalf("confirm without a path, then without a tenant = %v, want nil", err)
	}
}

// referenceMember reads with encoding/json the string at path in doc, which the strict
// walker accepts, false when there is none or an empty one.
func referenceMember(doc, path string) (string, bool) {
	for name := range strings.SplitSeq(path, ".") {
		members, strict := strictMembers(doc)
		raw, there := members[name]
		if !strict || !there {
			return "", false
		}
		doc = string(raw)
	}
	var text string
	if json.Unmarshal([]byte(doc), &text) != nil || doc == jsonNull {
		return "", false
	}
	return text, text != ""
}

// FuzzLoginAnswerMember reads the same strings as encoding/json, and refuses every
// other answer with an error wrapping ErrInvalidTokenResponse. A name of the path that
// is empty, which no config holds, becomes an a.
func FuzzLoginAnswerMember(f *testing.F) {
	f.Add(`{"data":{"site":"Alpha"}}`, "data.site")
	f.Add(`{"id":"\u00e8\ud83d\ude00"}`, "id")
	f.Add(`{"id":null}`, "id")
	f.Add(`{"a":{"b":"x","b":"y"}}`, "a.b")
	f.Add(`{"a":{},"c":{"b":"x"}}`, "a.b")
	f.Add(`{"a":"y","c":{"b":"x"}}`, "a.b")
	f.Add(`{"a":1`, "a")
	f.Add(`[{"a":"x"}]`, "a")
	f.Add("{\"a\xff\":\"x\"}", "a\xff")
	f.Add(`{"a":{"a":{"b":"x"}}}`, "a..b")
	f.Fuzz(func(t *testing.T, doc, path string) {
		names := strings.Split(path, ".")
		for i, name := range names {
			names[i] = cmp.Or(name, "a")
		}
		path = strings.Join(names, ".")
		got, err := answerOf(doc).member(path)
		want, there := referenceMember(doc, path)
		if there != (err == nil) || got != want || err != nil && !errors.Is(err, ErrInvalidTokenResponse) {
			t.Fatalf("member(%q) of %q = %q, %v; encoding/json reads %q, %t", path, doc, got, err, want, there)
		}
	})
}
