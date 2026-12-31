package authware

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// claimsIdentity returns an OAuth identity carrying the JSON object claims.
func claimsIdentity(claims string) *Identity {
	return &Identity{mode: ModeOAuth, subject: testUser, scopes: []string{testRead}, claims: claims}
}

// TestIdentityConcurrent reads one identity in several goroutines at once, each of
// which edits its copy of the scopes: near names of a scope grant none.
func TestIdentityConcurrent(t *testing.T) {
	scopes, cert := append(near(testRead), testWrite), &x509.Certificate{}
	id := scoped(slices.Clone(scopes)...)
	id.peer = cert
	want := map[string]any{claimTeam: testTeam, claimLvl: int64(5), claimRatio: 0.5, claimOn: true}
	atOnce(func() {
		clear(id.Scopes())
		text, _ := id.ClaimString(claimTeam)
		whole, _ := id.ClaimInt64(claimLvl)
		number, _ := id.ClaimFloat64(claimRatio)
		on, _ := id.ClaimBool(claimOn)
		got := map[string]any{claimTeam: text, claimLvl: whole, claimRatio: number, claimOn: on}
		if claims := maps.Collect(id.Claims()); !maps.Equal(got, want) || !maps.Equal(claims, want) {
			t.Errorf("claims read one by one = %v, by Claims = %v, want %v", got, claims, want)
		}
		if team, _ := id.Claim(claimTeam); team != testTeam {
			t.Errorf("Claim(%s) = %v, want %s", claimTeam, team, testTeam)
		}
		if id.Subject() != testUser || id.Mode() != ModeOAuth || id.PeerCertificate() != cert ||
			!slices.Equal(id.Scopes(), scopes) || !id.HasScope(testWrite) || id.HasScope(testRead) {
			t.Errorf("identity = %+v, want %s of mode oauth with the certificate and the scopes %q", id, testUser,
				scopes)
		}
	})
}

func TestIdentityNilReceiver(t *testing.T) {
	var id *Identity
	if id.Subject() != "" || id.Mode() != "" || id.Scopes() != nil || id.HasScope(testRead) ||
		id.PeerCertificate() != nil {
		t.Fatalf("accessors of a nil Identity = %q %q %v %t %v, want zero values", id.Subject(), id.Mode(),
			id.Scopes(), id.HasScope(testRead), id.PeerCertificate())
	}
	if v, ok := id.Claim(claimSub); ok || v != nil {
		t.Fatalf("Claim of a nil Identity = %#v, %v, want nil, false", v, ok)
	}
	for name := range id.Claims() {
		t.Fatalf("Claims of a nil Identity yielded %q, want no claim", name)
	}
}

// claimRead is what a claim accessor returns: the value and whether it is there.
type claimRead[T any] struct {
	claimValue T
	claimFound bool
}

func claimReadOf[T any](v T, found bool) claimRead[T] { return claimRead[T]{v, found} }

// TestIdentityClaimKinds reads each kind of claim with every accessor: as its own type
// alone, but an integer, which is a float64 too.
func TestIdentityClaimKinds(t *testing.T) {
	type reads struct {
		text    claimRead[string]
		integer claimRead[int64]
		float   claimRead[float64]
		boolean claimRead[bool]
	}
	const kilo = 1000
	for claims, want := range map[string]reads{
		`{"c":"x\u0041"}`: {text: claimRead[string]{"xA", true}}, `{"c":""}`: {text: claimRead[string]{"", true}},
		`{"c":"7"}`: {text: claimRead[string]{"7", true}}, `{"c":"true"}`: {text: claimRead[string]{"true", true}},
		`{"c":-7}`:   {integer: claimRead[int64]{-7, true}, float: claimRead[float64]{-7, true}},
		`{"c":1}`:    {integer: claimRead[int64]{1, true}, float: claimRead[float64]{1, true}},
		`{"c":1.0}`:  {float: claimRead[float64]{1, true}},
		`{"c":1.5}`:  {float: claimRead[float64]{1.5, true}},
		`{"c":1e3}`:  {float: claimRead[float64]{kilo, true}},
		`{"c":1e20}`: {float: claimRead[float64]{1e20, true}},
		`{"c":9007199254740993}`: {integer: claimRead[int64]{1<<53 + 1, true},
			float: claimRead[float64]{1 << 53, true}},
		`{"c":9223372036854775808}`: {float: claimRead[float64]{1 << 63, true}},
		`{"c":` + longDate() + `}`:  {float: claimRead[float64]{testUnix + hourSeconds, true}},
		`{"c":true}`:                {boolean: claimRead[bool]{true, true}},
		`{"c":false}`:               {boolean: claimRead[bool]{false, true}},
		`{"c":1e400}`:               {}, `{"c":null}`: {}, `{"c":["x"]}`: {}, `{"c":{"c":"x"}}`: {},
		`{"C":"x"}`: {}, `{}`: {},
	} {
		id := claimsIdentity(claims)
		got := reads{claimReadOf(id.ClaimString("c")), claimReadOf(id.ClaimInt64("c")),
			claimReadOf(id.ClaimFloat64("c")), claimReadOf(id.ClaimBool("c"))}
		if got != want {
			t.Errorf("the claim of %s is read as %+v, want %+v", claims, got, want)
		}
	}
}

// TestIdentityClaims yields each claim as Claim returns it, a null as nil and an object
// as its JSON text.
func TestIdentityClaims(t *testing.T) {
	id := claimsIdentity(`{"a":1,"b\u0063":"x","c":true,"n":null,"o":{"k":1}}`)
	want := map[string]any{"a": int64(1), "bc": "x", "c": true, "n": nil, "o": `{"k":1}`}
	if got := maps.Collect(id.Claims()); !reflect.DeepEqual(got, want) {
		t.Fatalf("Claims = %v, want %v", got, want)
	}
	for name, value := range want {
		if v, ok := id.Claim(name); !ok || v != value {
			t.Errorf("Claim(%s) = %#v, %t, want %#v, true", name, v, ok, value)
		}
	}
	if v, ok := id.Claim("missing"); ok || v != nil {
		t.Errorf("Claim(missing) = %#v, %t, want nil, false", v, ok)
	}
}

// TestIdentityClaimsBreak yields no claim past a break of its caller, from the first
// again each time, and none of an identity without a token.
func TestIdentityClaimsBreak(t *testing.T) {
	claims := claimsIdentity(`{"a":1,"b\u0063":"x","c":true}`).Claims()
	for range 2 {
		var names []string
		for name := range claims {
			names = append(names, name)
			if name == "bc" {
				break
			}
		}
		if !slices.Equal(names, []string{"a", "bc"}) {
			t.Fatalf("Claims names up to a break at bc = %v, want [a bc]", names)
		}
	}
	for name := range (&Identity{mode: ModeBearer, subject: testUser}).Claims() {
		t.Fatalf("Claims of an identity without a token yielded %q, want no claim", name)
	}
}

// claimsAllocs is the cost of a walk of Claims over scoped's scopedClaims claims:
// the boxed string and float; small integers and booleans box for free.
const (
	claimsAllocs = 2
	scopedClaims = 4
)

// TestIdentityAccessorsAllocs pins the cost of each accessor: Scopes copies
// the scopes, Claim boxes a string value, and the others allocate nothing.
func TestIdentityAccessorsAllocs(t *testing.T) {
	id := scoped(testRead)
	var (
		text   string
		scopes []string
		value  any
		ok     bool
	)
	assertAllocs(t, 0, func() { text = id.Subject() })
	assertAllocs(t, 0, func() { text = string(id.Mode()) })
	assertAllocs(t, 1, func() { scopes = id.Scopes() })
	assertAllocs(t, 0, func() { ok = id.HasScope(testRead) })
	assertAllocs(t, 0, func() { ok = id.PeerCertificate() == nil })
	assertAllocs(t, 1, func() { value, ok = id.Claim(claimTeam) })
	assertAllocs(t, 0, func() { text, ok = id.ClaimString(claimTeam) })
	assertAllocs(t, 0, func() { _, ok = id.ClaimInt64(claimLvl) })
	assertAllocs(t, 0, func() { _, ok = id.ClaimFloat64(claimRatio) })
	assertAllocs(t, 0, func() { _, ok = id.ClaimBool(claimOn) })
	walked := 0
	assertAllocs(t, claimsAllocs, func() {
		walked = 0
		for range id.Claims() {
			walked++
		}
	})
	if text != testTeam || !ok || value != testTeam || !slices.Equal(scopes, []string{testRead}) ||
		walked != scopedClaims {
		t.Fatalf("accessors = %q, %v, %v, %v, %d claims; want %s, true, %s, [%s], %d", text, ok, value, scopes,
			walked, testTeam, testTeam, testRead, scopedClaims)
	}
}

// benchAccessor benchmarks read on benchIdentity after checking that it returns
// expected.
func benchAccessor[T any](b *testing.B, name string, read func() T, expected T) {
	b.Helper()
	b.Run(name, func(b *testing.B) {
		if got := read(); !reflect.DeepEqual(got, expected) {
			b.Fatalf("%s of benchIdentity() = %v, want %v", name, got, expected)
		}
		b.ReportAllocs()
		for b.Loop() {
			read()
		}
	})
}

// BenchmarkIdentity reads each accessor of an OAuth identity.
func BenchmarkIdentity(b *testing.B) {
	id := benchIdentity()
	benchAccessor(b, "Subject", id.Subject, benchUser)
	benchAccessor(b, "Mode", id.Mode, ModeOAuth)
	benchAccessor(b, "Scopes", id.Scopes, []string{benchRead})
	benchAccessor(b, "HasScope", func() bool { return id.HasScope(benchRead) }, true)
	benchAccessor(b, "PeerCertificate", id.PeerCertificate, nil)
	benchAccessor(b, "Claim", func() claimRead[any] { return claimReadOf(id.Claim("team")) },
		claimRead[any]{benchTeam, true})
	benchAccessor(b, "ClaimString", func() claimRead[string] { return claimReadOf(id.ClaimString("team")) },
		claimRead[string]{benchTeam, true})
	benchAccessor(b, "ClaimInt64", func() claimRead[int64] { return claimReadOf(id.ClaimInt64("lvl")) },
		claimRead[int64]{5, true})
	benchAccessor(b, "ClaimFloat64", func() claimRead[float64] { return claimReadOf(id.ClaimFloat64("ratio")) },
		claimRead[float64]{0.5, true})
	benchAccessor(b, "ClaimBool", func() claimRead[bool] { return claimReadOf(id.ClaimBool("on")) },
		claimRead[bool]{true, true})
	benchAccessor(b, "Claims", func() map[string]any { return maps.Collect(id.Claims()) },
		map[string]any{"lvl": int64(5), "ratio": 0.5, "team": benchTeam, "on": true})
}

// TestIdentityFromContext returns the identity a context was given last, none after a
// nil one.
func TestIdentityFromContext(t *testing.T) {
	first, last := &Identity{mode: ModeNone}, &Identity{mode: ModeBearer, subject: testUser}
	one := WithIdentity(t.Context(), first)
	two := WithIdentity(one, last)
	for ctx, want := range map[context.Context]*Identity{
		t.Context(): nil, one: first, two: last, WithIdentity(two, nil): nil,
	} {
		if id, ok := IdentityFromContext(ctx); id != want || ok != (want != nil) {
			t.Errorf("IdentityFromContext(%v) = %+v, %t, want %+v", ctx, id, ok, want)
		}
	}
}

// FuzzDecodeClaimValue checks every JSON value that claims validation accepts,
// without surrounding space, against encoding/json: strings, booleans and null
// decode alike, an int64 wins over a float64, and anything else is JSON text.
func FuzzDecodeClaimValue(f *testing.F) {
	seeds := []string{`"hello"`, `"\ud800"`, `"\ufffd"`, "\"\ufffd\"", `"\ud83d\ude00"`, `123`, `-0`, `-9.9`, `-0.0`,
		`1.0`, `1e3`, `9007199254740993`, `18446744073709551615`, `99999999999999999999`, `1e400`, `true`, `false`,
		jsonNull, `{"a":1}`, `[1]`, longDate()}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if !json.Valid([]byte(raw)) || !utf8.ValidString(raw) || hasLoneSurrogate(raw) ||
			len(strings.TrimSpace(raw)) != len(raw) {
			return
		}
		if got, want := decodeClaimValue(raw), referenceClaimValue(t, raw); !sameValue(got, want) {
			t.Fatalf("decodeClaimValue(%s) = %#v, want %#v", raw, got, want)
		}
	})
}

// sameValue reports whether got equals want, a float64 bit for bit, so the
// sign of zero counts.
func sameValue(got, want any) bool {
	if g, ok := got.(float64); ok {
		w, isFloat := want.(float64)
		return isFloat && math.Float64bits(g) == math.Float64bits(w)
	}
	return got == want
}

// referenceClaimValue decodes raw with encoding/json to a string, int64, float64,
// bool or nil, else returns raw.
func referenceClaimValue(t *testing.T, raw string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("Decode(%s) = %v, want a JSON value", raw, err)
	}
	switch v := v.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
		if f, ok := nearestFloat(raw); ok {
			return f
		}
		return raw
	case map[string]any, []any:
		return raw
	}
	return v
}

// ExampleIdentityFromContext reads the identity WithIdentity stored in the request
// context.
func ExampleIdentityFromContext() {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, pathRoot, http.NoBody)
	user := scoped("orders.read")
	user.subject, user.claims = "user", `{"team":"platform-engineering"}`
	r = r.WithContext(WithIdentity(r.Context(), user))
	id, ok := IdentityFromContext(r.Context())
	fmt.Println(ok, id.Subject(), id.Mode(), id.Scopes(), id.HasScope("orders.read"))
	team, ok := id.ClaimString("team")
	fmt.Println(team, ok)
	// Output:
	// true user oauth [orders.read] true
	// platform-engineering true
}
