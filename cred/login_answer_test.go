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
			{"other case", []string{"sid=a", "SID=b"}, "sid=a; SID=b"},
			{"quotes", []string{`sid="a b"`}, `sid="a b"`},
			{"deleted by age", []string{"sid=a", "csrf=c", "sid=gone; Max-Age=0; Expires=" + at(time.Hour)}, "csrf=c"},
			{"deleted by date", []string{"csrf=c", "sid=a; Expires=" + at(0)}, "csrf=c"},
			{"expires later", []string{"sid=a; Expires=" + at(time.Second)}, "sid=a"},
			{"no date", []string{"sid=a; Expires=0"}, "sid=a"},
			{"age before date", []string{"sid=a; Max-Age=1; Expires=" + at(-time.Hour)}, "sid=a"},
			{"left empty", []string{"csrf=c", "sid=", `x=""`}, "csrf=c"},
			{"emptied later", []string{"sid=a", "csrf=c", "sid="}, "csrf=c"},
			{"set after deletions", []string{"old=", "x=0; Max-Age=0", "sid=0; Max-Age=0", "sid=a"}, "sid=a"},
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
		"Fri, 2 Jan 2026 03:04:05 GMT", "Fri, 02-Jan-2026 03:04:05 GMT", "Fri, 2-Jan-26 03:04:05 GMT",
		"Friday, 02-Jan-2026 03:04:05 UTC", "Friday, 02-Jan-26 03:04:05 GMT", "02 Jan 2026 03:04:05 -0000",
		"Fri Jan  2 03:04:05 2026", "Fri,  2 Jan 2026 03:04:05 GMT", "Fri,02 Jan 2026 03:04:05 GMT",
	} {
		c, err := http.ParseSetCookie("sid=a; Expires=" + date)
		if err != nil || expired(c, end.Add(-time.Nanosecond)) || !expired(c, end) {
			t.Errorf("cookie until %q = %v, %v, want it expired from then on", date, c, err)
		}
	}
}

func TestLoginAnswerCookie(t *testing.T) {
	a := answerOf("", "sid=a0; Path=/", "sid=a1; Path=/a", "sid=; Path=/b", `csrf="q"`, "gone=x; Max-Age=0")
	for name, want := range map[string]string{"sid": "a1", "csrf": "q"} {
		if got, err := a.cookie(name); err != nil || got != want {
			t.Errorf("cookie(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
	for _, name := range append(near("sid"), "gone") {
		got, err := a.cookie(name)
		if want := "invalid token response: the login's answer has no cookie " + name; got != "" ||
			!errors.Is(err, ErrInvalidTokenResponse) || err.Error() != want {
			t.Errorf("cookie(%s) = %q, %v, want %q", name, got, err, want)
		}
	}
}

// TestLoginAnswerConfirm takes the tenant back in any letter case, and refuses every
// other text near it.
func TestLoginAnswerConfirm(t *testing.T) {
	for i, other := range near(testTenant) {
		for _, pair := range [][2]string{{testTenant, other}, {other, testTenant}} {
			err := answerOf(`{"site":"`+pair[0]+`"}`).confirm("site", pair[1])
			if want := i < 2; (err == nil) != want || err != nil && !errors.Is(err, ErrInvalidTokenResponse) {
				t.Errorf("confirm(%q) of an answer that names %q = %v, want it taken: %t", pair[1], pair[0], err, want)
			}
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

// TestLoginAnswerMemberCostIsLinear reads a member in time linear in the answer,
// however deep it lies.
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

// memberDoc is an answer with a member of every kind.
const memberDoc = `{"id":"a\u002fb","list":["x",{"site":"no"}],"data":{"list":[[{"id":"no"}]],"site":"Alpha",` +
	`"deep":{"id":"7"},"site.id":"no"},"n":1,"none":null,"empty":"","open":{},` +
	`"last":{"in":"no"}}`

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
	for _, doc := range []string{"", "<html>", `{"a":"x"} y`} {
		f.Add(doc, "a")
	}
	for _, doc := range variations(f, `{"id":"x"}`) {
		f.Add(doc, "id")
	}
	for _, path := range []string{
		"id", "data.site", "data.deep.id", "data.id", "site", "empty", "list.site", "data.list.id", "id.site",
		"open.in", "n", "list", "data", "data.deep",
	} {
		f.Add(memberDoc, path)
	}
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
