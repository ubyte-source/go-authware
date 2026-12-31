package authware

import (
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestCapabilityAllow(t *testing.T) {
	always := NewCapability(func(*Identity) bool { return true })
	if always.Allow(nil) {
		t.Fatal("Allow(nil) = true, want false")
	}
	if !always.Allow(scoped()) {
		t.Fatal("Allow = false, want the true of fn")
	}
	if (Capability{}).Allow(scoped()) || NewCapability(nil).Allow(scoped()) {
		t.Fatal("Allow without a check = true, want false")
	}
}

// TestCapabilityDenial gives each capability a denial of its own, built once but for
// the zero Capability; that of a scope capability names its scopes.
func TestCapabilityDenial(t *testing.T) {
	var last *authError
	want := authError{class: ErrInsufficientScope, msg: "capability not satisfied", status: http.StatusForbidden}
	for i, c := range []Capability{{}, NewCapability(func(*Identity) bool { return false }), HasMode(ModeNone)} {
		e := c.denial()
		if *e != want || e == last || (c.denial() == e) != (i > 0) {
			t.Fatalf("denial %d = %+v, want %+v, one of its own, built once but for the zero Capability", i, *e, want)
		}
		last = e
	}
	e := HasAllScopes(testRead, testWrite).denial()
	scope := testRead + " " + testWrite
	if e.status != http.StatusForbidden || e.code != codeInsufficientScope || e.scope != scope {
		t.Fatalf("denial = %+v, want a 403 insufficient_scope naming %q", e, scope)
	}
}

func TestHasAnyScope(t *testing.T) {
	scopes := []string{testRead, testWrite, scopeA}
	c := HasAnyScope(scopes...)
	scopes[0] = testAdmin
	for scope, want := range map[string]bool{testRead: true, testWrite: true, scopeA: true, testAdmin: false} {
		if got := c.Allow(scoped(testScopeMemory, scope, scopeB)); got != want {
			t.Errorf("HasAnyScope.Allow(%s between others) = %t, want %t after the slice edit", scope, got, want)
		}
	}
	if got, want := c.denial().scope, testRead+" "+testWrite+" "+scopeA; got != want {
		t.Fatalf("denial scope = %q, want %q", got, want)
	}
	if HasAnyScope().Allow(scoped(testRead)) {
		t.Fatal("HasAnyScope().Allow = true, want false")
	}
}

func TestHasAllScopes(t *testing.T) {
	scopes := []string{testRead, testWrite, scopeA}
	c := HasAllScopes(scopes...)
	scopes[0] = testAdmin
	allowed := []bool{c.Allow(scoped(testRead, testWrite, scopeA)), c.Allow(scoped(testRead, testWrite, testWrite)),
		c.Allow(scoped(testAdmin, testWrite, scopeA))}
	if !slices.Equal(allowed, []bool{true, false, false}) {
		t.Fatalf("HasAllScopes.Allow(read write a, read write write, admin write a) = %v, want [true false false] "+
			"after the slice edit", allowed)
	}
	allowed = []bool{HasAllScopes().Allow(scoped()), HasAllScopes("").Allow(scoped(testRead))}
	if !slices.Equal(allowed, []bool{true, false}) {
		t.Fatalf(`HasAllScopes().Allow(no scope), HasAllScopes("").Allow(read) = %v, want [true false]`, allowed)
	}
}

func TestHasClaim(t *testing.T) {
	const name = "c"
	values := []struct {
		label string
		c     Capability
	}{
		{"empty", HasClaim(name, "")}, {"'0'", HasClaim(name, "0")}, {"'false'", HasClaim(name, "false")},
		{"'null'", HasClaim(name, jsonNull)}, {"int 0", HasClaim(name, int64(0))}, {"int 1", HasClaim(name, int64(1))},
		{"int 2^53", HasClaim(name, int64(1<<53))}, {"int 2^53+1", HasClaim(name, int64(1<<53+1))},
		{"int max", HasClaim(name, int64(math.MaxInt64))}, {"0.0", HasClaim(name, 0.0)}, {"0.5", HasClaim(name, 0.5)},
		{"1.0", HasClaim(name, 1.0)}, {"1e20", HasClaim(name, 1e20)}, {"infinity", HasClaim(name, math.Inf(1))},
		{"date", HasClaim(name, float64(testUnix+hourSeconds))},
		{"false", HasClaim(name, false)}, {"true", HasClaim(name, true)},
		{"'[0]'", HasClaim(name, "[0]")}, {"'{}'", HasClaim(name, "{}")},
	}
	for claims, want := range map[string]string{
		`{}`: "", `{"c":null}`: "", `{"c":[0]}`: "", `{"c":{}}`: "", `{"c":""}`: "empty", `{"c":"0"}`: "'0'",
		`{"c":"\u0030"}`: "'0'", `{"c":"false"}`: "'false'", `{"c":"null"}`: "'null'", `{"c":0}`: "int 0, 0.0",
		`{"c":0.5}`: "0.5", `{"c":1}`: "int 1, 1.0", `{"c":1.0}`: "1.0", `{"c":10e-1}`: "1.0",
		`{"c":9007199254740993}`:      "int 2^53+1",
		`{"c":100000000000000000000}`: "1e20", `{"c":` + longDate() + `}`: "date", `{"c":1e400}`: "",
		`{"c":false}`: "false", `{"c":true}`: "true",
	} {
		var equal []string
		for _, v := range values {
			if v.c.Allow(&Identity{claims: claims}) {
				equal = append(equal, v.label)
			}
		}
		if got := strings.Join(equal, ", "); got != want {
			t.Errorf("the claim of %s equals %q, want %q", claims, got, want)
		}
	}
	const url = " \x01https://Team.example/of-a-name-past-the-64-bytes-that-a-cut-might-keep/"
	long := strings.Repeat(testTeam, 64)
	for _, team := range append(near(long), long) {
		id := &Identity{claims: mustJSON(t, map[string]string{url: team})}
		if got := HasClaim(url, long).Allow(id); got != (team == long) {
			t.Errorf("HasClaim(%q, %s).Allow(%q) = %t, want %t", url, long, team, got, team == long)
		}
	}
}

func BenchmarkHasClaim(b *testing.B) {
	id := benchIdentity()
	for _, tc := range []struct {
		name string
		c    Capability
	}{
		{"string", HasClaim("team", benchTeam)},
		{"int64", HasClaim("lvl", int64(5))},
	} {
		b.Run(tc.name, func(b *testing.B) {
			if !tc.c.Allow(id) {
				b.Fatalf("HasClaim(%s).Allow = false, want true", tc.name)
			}
			b.ReportAllocs()
			for b.Loop() {
				tc.c.Allow(id)
			}
		})
	}
}

// TestCapabilityAllowAllocs admits an identity through each kind of
// capability without allocating.
func TestCapabilityAllowAllocs(t *testing.T) {
	id := scoped(testRead)
	for name, c := range map[string]Capability{
		"scope": HasAnyScope(testRead), "all scopes": HasAllScopes(testRead), "mode": HasMode(ModeOAuth),
		"subject": HasSubject(testUser), "string claim": HasClaim(claimTeam, testTeam),
		"int64 claim": HasClaim(claimLvl, int64(5)),
	} {
		assertAllocs(t, 0, func() {
			if !c.Allow(id) {
				t.Fatalf("%s capability Allow = false, want true", name)
			}
		})
	}
}

func TestHasMode(t *testing.T) {
	oauth, bearer := scoped(), &Identity{mode: ModeBearer, subject: testUser}
	isOAuth := HasMode(ModeOAuth)
	allowed := []bool{isOAuth.Allow(oauth), HasMode(ModeBearer).Allow(oauth), isOAuth.Allow(bearer),
		HasMode(ModeAPIKey).Allow(bearer), HasMode("").Allow(bearer)}
	if !slices.Equal(allowed, []bool{true, false, false, false, false}) {
		t.Fatalf("HasMode = %v for an oauth identity asked for oauth and bearer, and a bearer one asked for oauth, "+
			"apikey and no mode, want true for the first alone", allowed)
	}
}

func TestHasSubject(t *testing.T) {
	c := HasSubject(testUser)
	if !c.Allow(scoped()) {
		t.Errorf("HasSubject(%s).Allow(%s) = false, want true", testUser, testUser)
	}
	for _, subject := range near(testUser) {
		if c.Allow(&Identity{subject: subject}) {
			t.Errorf("HasSubject(%s).Allow(%q) = true, want false", testUser, subject)
		}
	}
}
