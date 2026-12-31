package authware

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Literals of the claims tests: scopeA as a JSON string written as a unicode
// escape, and a fraction of a second.
const (
	escapedScopeA = `"\u0061"`
	quarter       = time.Second / 4
)

// Documented spellings of claims the subject and marker checks read.
const (
	testClaimAzp    = "azp"
	testClaimRoles  = "roles"
	testClaimAtHash = "at_hash"
	testClaimNonce  = "nonce"
)

// testPolicy accepts testClaims at testUnix with a skew of policySkew seconds.
func testPolicy() *claimPolicy {
	return &claimPolicy{iss: testIssuerURL, audience: testMCPServer, skew: policySkew * time.Second}
}

// TestClaimPolicyValidateClaimsWideSkew grants a skew of an hour whole, to an exp
// before now and to an nbf and an iat after it, all of them within a second.
func TestClaimPolicyValidateClaimsWideSkew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(testUnix, 0)))
		p := testPolicy()
		p.skew = time.Hour
		edge := mustJSON(t, claimsWith(map[string]any{claimExp: testUnix - hourSeconds + 0.5,
			testClaimNbf: testUnix + hourSeconds + 0.5, claimIat: testUnix + hourSeconds + 0.5}))
		time.Sleep(time.Second / 2)
		if c, err := p.validateClaims(edge); err != nil {
			t.Fatalf("validateClaims(times an hour off) = %+v, %v; want nil under a skew of an hour", c, err)
		}
	})
}

// TestClaimPolicyValidateClaimsExact refuses an issuer, and an audience alone or in an
// array, near the one of the policy.
func TestClaimPolicyValidateClaimsExact(t *testing.T) {
	refused := func(claim string, value any, want error) {
		payload := mustJSON(t, claimsWith(map[string]any{claim: value}))
		if c, err := testPolicy().validateClaims(payload); !errors.Is(err, want) {
			t.Errorf("validateClaims(%s: %q) = %+v, %v, want %v", claim, value, c, err, want)
		}
	}
	for _, iss := range near(testIssuerURL) {
		refused(claimIss, iss, errIssuer)
	}
	for _, aud := range append(near(testMCPServer), "") {
		refused(claimAud, aud, errAudience)
		refused(claimAud, []string{aud}, errAudience)
	}
}

// TestClaimPolicyValidateClaimsNamesTheClaim compares the whole refusal of each claim
// that holds a boolean, of no audience, and of a scope and a subject out of form.
func TestClaimPolicyValidateClaimsNamesTheClaim(t *testing.T) {
	t.Parallel()
	const noString, noTime = " is not a string", " is not a time"
	const noStrings = " is neither a string nor an array of strings"
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Unix(testUnix, 0)))
		refused := func(claim string, value any, want error, text string) {
			members := map[string]any{claimSub: nil, testClaimAzp: "z", claimScope: nil}
			members[claim] = value
			_, err := testPolicy().validateClaims(mustJSON(t, claimsWith(members)))
			if !errors.Is(err, want) || err.Error() != text {
				t.Errorf("validateClaims(%s: %#v) = %v, want %s", claim, value, err, text)
			}
		}
		for claim, not := range map[string]string{
			claimIss: noString, claimSub: noString, claimClientID: noString, testClaimAzp: noString,
			claimScope: noString, claimExp: noTime, testClaimNbf: noTime, claimIat: noTime, claimAud: noStrings,
			claimScp: noStrings,
		} {
			refused(claim, true, errMalformedClaims, "malformed JWT claims: "+claim+not)
		}
		refused(claimAud, nil, errAudience, "invalid token audience: no aud")
		refused(claimScope, "a\tb", errMalformedClaims, "malformed JWT claims: a scope is not a scope token")
		refused(claimSub, " ", errMalformedClaims, "malformed JWT claims: the subject is not a header value")
	})
}

func TestNumericDate(t *testing.T) {
	tests := []struct {
		raw  string
		want time.Time
		err  error
	}{
		{"0", time.Unix(0, 0), nil},
		{"1.25", time.Unix(1, 0).Add(quarter), nil},
		{"9007199254740992", time.Unix(1<<53, 0), nil},
		{longDate(), time.Unix(testUnix+hourSeconds, 0), nil},
		{"9007199254740994", time.Time{}, errExpTime},
		{"-0.5", time.Time{}, errExpTime},
		{`"1"`, time.Time{}, errExpTime},
		{"", time.Time{}, errExpTime},
	}
	for _, tc := range tests {
		got, err := numericDate(tc.raw, errExpTime)
		if !errors.Is(err, tc.err) || !got.Equal(tc.want) {
			t.Errorf("numericDate(%s) = %v, %v; want %v, %v", tc.raw, got, err, tc.want, tc.err)
		}
	}
}

// FuzzClaimPolicyValidateClaims checks every payload against
// referenceClaims: the subject and scopes of claims testPolicy accepts at
// testUnix, else the class of the refusal.
func FuzzClaimPolicyValidateClaims(f *testing.F) {
	for _, members := range []map[string]any{
		{}, {claimAud: []string{testMCPServer}, claimScp: []string{"x"}},
		{claimScope: " a  b a ", claimScp: []string{"c"}},
		{testClaimNonce: "n", testClaimRoles: []string{"r"}, testClaimNbf: 0, claimIat: 1.5},
		{claimScp: []string{"a b", "", "c"}, testClaimNbf: testUnix + policySkew, claimIat: testUnix + policySkew + 1},
		{testClaimNonce: "n", claimCHash: "h"}, {claimSub: "", claimClientID: "c", testClaimAzp: 7}, {claimSub: nil},
		{claimSub: "", testClaimAzp: ""}, {claimSub: " u"}, {claimSub: "a\tb", claimScope: "a\tb"},
		{claimSub: "", claimClientID: "c\n"}, {claimSub: "u\t"}, {claimSub: "u\x7f"}, {claimSub: "u\x00u"},
		{claimScope: `a"`}, {claimScope: `a\`}, {claimScope: "a\r\nb"}, {claimScope: "caf\u00e9"},
		{claimScope: "a \x7f"}, {claimScope: nil, claimScp: "\x01"},
		{claimScope: nil, claimScp: []string{`a"`, scopeA}}, {claimScope: nil, claimScp: []string{"x y", "z"}},
		{claimExp: testUnix - policySkew, testClaimNbf: testUnix + policySkew, claimIat: testUnix + policySkew,
			claimClientID: "c", testClaimAzp: "z", testClaimNonce: "n", claimAud: []string{"x", testMCPServer},
			claimScp: scopeA},
		{claimExp: testUnix - policySkew - 0.5}, {testClaimNbf: testUnix + policySkew + 0.25},
		{claimExp: testUnix - policySkew - 1, claimAud: []any{testMCPServer, 1}}, {claimExp: json.Number(longDate())},
		{claimExp: int64(1 << 53)}, {testClaimNbf: int64(1 << 53)}, {claimIat: int64(1 << 53)},
		{claimExp: int64(1 << 36)}, {testClaimNbf: int64(1 << 36)}, {claimAud: []any{testMCPServer, true}},
		{claimExp: 1, claimSub: 1}, {claimCHash: "h", claimIss: 1},
		{claimExp: 1, testClaimNbf: testUnix + hourSeconds, claimIat: testUnix + hourSeconds},
	} {
		f.Add(mustJSON(f, claimsWith(members)))
	}
	for _, c := range []map[string]any{
		claimsWith(map[string]any{testClaimNbf: testUnix, claimIat: testUnix, claimScp: []string{"x"}}),
		claimsWith(map[string]any{claimSub: nil, claimClientID: "c", claimScope: nil, claimScp: []string{"x"},
			testClaimNonce: "n"}),
		claimsWith(map[string]any{claimSub: nil, testClaimAzp: "z", claimScope: nil, testClaimNonce: "n",
			testClaimRoles: []string{"r"}}),
		{testClaimAtHash: "h"}, {claimCHash: "h"}, {testClaimNonce: "n"},
		claimsWith(map[string]any{testClaimNonce: "n"}),
	} {
		for _, doc := range variations(f, mustJSON(f, c)) {
			f.Add(doc)
		}
	}
	f.Add(mustJSON(f, testClaims()) + "x")
	inArrays := claimsWith(map[string]any{claimAud: []string{testMCPServer}, claimScp: []string{"a/b"}})
	f.Add(spelledOut(mustJSON(f, inArrays)))
	f.Add(strings.TrimSuffix(mustJSON(f, testClaims()), "}") + `,"s` + escape('u') + `b":"b"}`)
	f.Add(strings.TrimSuffix(mustJSON(f, testClaims()), "}") + `,"x":{"a":1,"a":1}}`)
	f.Add(strings.TrimSuffix(mustJSON(f, testClaims()), "}") + `,"x":1e400,"y":[{"a":-1E+999}]}`)
	f.Fuzz(func(t *testing.T, payload string) {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(time.Unix(testUnix, 0)))
			c, err := testPolicy().validateClaims(payload)
			want, wantErr := referenceClaims(payload)
			if !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) || c.subject != want.subject ||
				!slices.Equal(c.scopes, want.scopes) {
				t.Fatalf("validateClaims(%q) = %+v, %v; want %+v, %v", payload, c, err, want, wantErr)
			}
		})
	})
}

// TestRawClaimsSubject returns the first non-empty of sub, client_id and azp,
// and no subject with the refusal of the first fault of the claims it reads.
func TestRawClaimsSubject(t *testing.T) {
	tests := []struct {
		name               string
		sub, clientID, azp string
		want               string
		err                error
	}{
		{"sub before claims that are no string", `"u"`, `1`, `1`, "u", nil},
		{"azp", "", `""`, `"z"`, "z", nil},
		{"client_id number", "", `1`, `"z"`, "", errClientIDNotString},
		{"blank sub", `" "`, `"c"`, "", "", errSubjectValue},
		{"azp space last", "", "", `"z "`, "", errSubjectValue},
		{"none", "", `""`, "", "", errMissingSubject},
	}
	for _, tc := range tests {
		got, err := (&rawClaims{sub: tc.sub, clientID: tc.clientID, azp: tc.azp}).subject()
		if got != tc.want || !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) {
			t.Errorf("%s: subject = %q, %v, want %q, %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}

// TestRawClaimsScopes returns the tokens the claims grant, and no token with
// the refusal of the first fault of scope or scp, past which it reads nothing.
func TestRawClaimsScopes(t *testing.T) {
	tests := []struct {
		name       string
		scope, scp string
		want       []string
		err        error
	}{
		{"none", "", "", nil, nil},
		{"scope", `" a  b "`, `"c"`, []string{scopeA, scopeB}, nil},
		{"scope number", `1`, `"c"`, nil, errScopeNotString},
		{"scp string", "", `"\u0061 b"`, []string{scopeA, scopeB}, nil},
		{"scp array", "", `["","a","","b c",""]`, []string{scopeA, scopeB, "c"}, nil},
		{"text after scp", "", `"a"x`, nil, errScopeType},
		{"scope bad token", `"a\tb"`, `"c"`, nil, errScopeToken},
		{"scp string bad token", "", `"a\tb"`, nil, errScopeToken},
		{"scp bad token before a number", "", `["a","d\te",2]`, nil, errScopeToken},
		{"scp number before a bad token", "", `["a",2,"d\te"]`, nil, errScopeType},
	}
	for _, tc := range tests {
		got, err := (&rawClaims{scope: tc.scope, scp: tc.scp}).scopes()
		if !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: scopes = %#v, %v, want %#v, %v", tc.name, got, err, tc.want, tc.err)
		}
	}
	refused := &rawClaims{scp: `["é","a"]`}
	assertAllocs(t, 0, func() {
		if _, err := refused.scopes(); !errors.Is(err, errScopeToken) {
			t.Fatalf("scopes(bad token first) = %v, want errScopeToken", err)
		}
	})
}

func TestHoldsString(t *testing.T) {
	tests := []struct {
		raw       string
		found, ok bool
	}{
		{escapedScopeA, true, true},
		{`["b","a"]`, true, true},
		{`["a","b"]`, true, true},
		{`"b a"`, false, true},
		{`["a",[]]`, false, false},
		{`["a",{}]`, false, false},
	}
	for _, tc := range tests {
		if found, ok := holdsString(tc.raw, scopeA); found != tc.found || ok != tc.ok {
			t.Errorf("holdsString(%s, a) = %v, %v, want %v, %v", tc.raw, found, ok, tc.found, tc.ok)
		}
	}
}
