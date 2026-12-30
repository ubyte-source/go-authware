package authware

import (
	"errors"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// rewritePolicies returns the policies of an Entra facade and of one without a scope
// prefix.
func rewritePolicies() (entra, bare paramPolicy) {
	return newParamPolicy(&FacadeConfig{ClientID: testFacadeClient, ScopePrefix: testScopePrefix},
		[]string{testScopeMemory}), newParamPolicy(&FacadeConfig{ClientID: testFacadeClient}, nil)
}

// clientRequest is a request of a facade client: the rewrite it goes through, the names
// of the parameters it relays, its scope and the one asked upstream, % the qualifier;
// an empty scope stands for none.
type clientRequest struct {
	rewrite              func(*paramPolicy, url.Values) (url.Values, bool)
	relayed, scope, want string
}

func clientRequests() []clientRequest {
	const (
		authorization = "response_type redirect_uri state code_challenge code_challenge_method nonce prompt login_hint"
		exchange      = "grant_type code redirect_uri code_verifier"
		refresh       = "grant_type refresh_token"
		opening       = "openid offline_access "
		long          = "memory:Read/of-a-name-past-the-64-bytes-that-a-cut-might-keep-of-a-text="
		several, own  = "openid  memory profile openid memory " + long, "%memory profile %" + long
	)
	return []clientRequest{
		{(*paramPolicy).authorize, authorization, "", opening + "%memory"},
		{(*paramPolicy).authorize, authorization, "  ", opening + "%memory"},
		{(*paramPolicy).authorize, authorization, several, opening + own},
		{(*paramPolicy).token, exchange, "", ""},
		{(*paramPolicy).token, exchange, several, "openid " + own},
		{(*paramPolicy).token, refresh, "", ""},
		{(*paramPolicy).token, refresh, several, "openid " + own},
	}
}

// setGiven sets key to value unless value is empty.
func setGiven(v url.Values, key, value string) {
	if value != "" {
		v.Set(key, value)
	}
}

// TestParamPolicyRelays rewrites requests that carry every parameter: under any prefix
// and upstream resource it relays the parameters of the request alone, names the client
// and the resource of the facade, and asks for each scope once.
func TestParamPolicyRelays(t *testing.T) {
	for _, settings := range []FacadeConfig{
		{}, {ScopePrefix: testScopePrefix}, {UpstreamResource: testUpstreamRes},
		{ScopePrefix: testScopePrefix, UpstreamResource: testUpstreamRes + "="},
	} {
		settings.ClientID = testFacadeClient
		p := newParamPolicy(&settings, []string{testScopeMemory})
		for _, tc := range clientRequests() {
			in, want := smuggled(), url.Values{oauthwire.ParamClientID: {testFacadeClient}}
			for name := range strings.FieldsSeq(tc.relayed) {
				in.Set(name, " a "+name+" ")
				want.Set(name, " a "+name+" ")
			}
			in.Set(oauthwire.ParamClientID, "dcr-id")
			in.Set(oauthwire.ParamResource, testMCPResource)
			setGiven(in, oauthwire.ParamScope, tc.scope)
			setGiven(want, oauthwire.ParamScope, strings.ReplaceAll(tc.want, "%", p.qualifier))
			setGiven(want, oauthwire.ParamResource, settings.UpstreamResource)
			if got, ok := tc.rewrite(&p, in); !ok || !maps.EqualFunc(got, want, slices.Equal) {
				t.Errorf("%v rewritten under %+v = %v, %v; want %v, true", in, settings, got, ok, want)
			}
		}
		if !slices.Equal(p.defaults, []string{testScopeMemory}) {
			t.Errorf("defaults after the requests = %v, want [%s]", p.defaults, testScopeMemory)
		}
	}
}

func TestParamPolicyRewriteRefusesOtherResources(t *testing.T) {
	entra, bare := rewritePolicies()
	rewrites := map[string]func(url.Values) (url.Values, bool){
		"authorize": entra.authorize, "token": entra.token,
		"authorize without prefix": bare.authorize, "token without prefix": bare.token,
	}
	for _, scope := range []string{"memory api://other/memory", "memory\temail", "urn:x", "URN:",
		"https://graph.microsoft.com/.default", testScopePrefix + "x/memory"} {
		for name, rewrite := range rewrites {
			if got, ok := rewrite(url.Values{oauthwire.ParamScope: {scope}}); ok || got != nil {
				t.Errorf("%s(%q) = %v, %v; want nil, false", name, scope, got, ok)
			}
		}
	}
}

func TestParamPolicyQualify(t *testing.T) {
	entra, _ := rewritePolicies()
	const qualified = testScopePrefix + "/" + testScopeMemory
	for _, tc := range []struct {
		in   []string
		want string
		ok   bool
	}{
		{[]string{qualified, testScopeMemory}, qualified, true},
		{[]string{"openid", "profile", "x", testScopeMemory}, "openid profile " + testScopePrefix + "/x " + qualified,
			true},
		{[]string{"api://other/memory", testScopeMemory}, "", false},
	} {
		if got, ok := entra.qualify(tc.in); got != tc.want || ok != tc.ok {
			t.Errorf("qualify(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// qualifyScopes is the length of the shorter list of
// TestParamPolicyQualifyCostIsLinear.
const qualifyScopes = 1 << 10

// distinctScopes returns n distinct bare scopes.
func distinctScopes(n int) []string {
	scopes := make([]string, n)
	for i := range scopes {
		scopes[i] = "s" + strconv.Itoa(i)
	}
	return scopes
}

func TestParamPolicyQualifyCostIsLinear(t *testing.T) {
	p := newParamPolicy(&FacadeConfig{ScopePrefix: testScopePrefix}, nil)
	short, long := distinctScopes(qualifyScopes), distinctScopes(costScale*qualifyScopes)
	for _, scopes := range [][]string{short, long} {
		if got, ok := p.qualify(scopes); !ok || len(strings.Fields(got)) != len(scopes) {
			t.Fatalf("qualify(%d distinct scopes) = %d scopes, %v; want all, true", len(scopes),
				len(strings.Fields(got)), ok)
		}
	}
	run := func(scopes []string) func() {
		return func() {
			if _, ok := p.qualify(scopes); !ok {
				t.Fatalf("qualify(%d distinct scopes) = false, want true", len(scopes))
			}
		}
	}
	assertLinearCost(t, run(short), run(long))
}

func TestParamPolicyQualifyScope(t *testing.T) {
	entra := newParamPolicy(&FacadeConfig{ScopePrefix: testScopePrefix}, nil)
	bare := newParamPolicy(&FacadeConfig{}, nil)
	plain := newParamPolicy(&FacadeConfig{ScopePrefix: "app"}, nil)
	const graph, qualified = "https://graph.microsoft.com/.default", testScopePrefix + "/" + testScopeMemory
	for _, tc := range []struct {
		policy paramPolicy
		in     string
		want   string
		ok     bool
	}{
		{entra, "orders/x:read", testScopePrefix + "/orders/x:read", true},
		{entra, "address", testScopePrefix + "/address", true},
		{entra, qualified, qualified, true},
		{entra, graph, "", false},
		{entra, "api://memory-appx/memory", "", false},
		{entra, testScopePrefix, "", false},
		{entra, strings.ToUpper(qualified), "", false},
		{entra, testScopePrefix + `/a"b`, "", false},
		{entra, "urn:x", "", false},
		{entra, "", "", false},
		{bare, "turn:x", "turn:x", true},
		{bare, "://x", "", false},
		{bare, "http://x/y", "", false},
		{bare, "Urn:x", "", false},
		{bare, "urn", "urn", true},
		{plain, "read", "app/read", true},
		{plain, "app/read", "app/read", true},
		{plain, "my-app/read", "app/my-app/read", true},
	} {
		if got, ok := tc.policy.qualifyScope(tc.in); got != tc.want || ok != tc.ok {
			t.Errorf("qualifyScope(%q) with qualifier %q = %q, %v; want %q, %v", tc.in, tc.policy.qualifier, got, ok,
				tc.want, tc.ok)
		}
	}
	for i := range byteValues {
		s := "a" + string([]byte{byte(i)}) + "b"
		for _, p := range []paramPolicy{entra, bare} {
			if got, ok := p.qualifyScope(s); ok != scopeToken(s) || ok && got != p.qualifier+s {
				t.Errorf("qualifyScope(%q) with qualifier %q = %q, %v; want it qualified if a scope token", s,
					p.qualifier, got, ok)
			}
		}
	}
}

// TestOIDCScope takes each OpenID Connect scope as it is written, and no text near it.
func TestOIDCScope(t *testing.T) {
	for _, scope := range oidcScopes() {
		if !oidcScope(scope) || slices.ContainsFunc(near(scope), oidcScope) {
			t.Errorf("oidcScope(%s) = %t, want true for it alone among %q", scope, oidcScope(scope), near(scope))
		}
	}
}

func TestParseParams(t *testing.T) {
	for raw, want := range map[string]error{
		"":                          nil,
		"grant_type=a&grant_type=b": errInvalidParams,
		"grant%5Ftype=client_credentials&grant_type=authorization_code": errInvalidParams,
		"a=&a":     errInvalidParams,
		"a=%zz":    errInvalidParams,
		"a=1;b=2":  errInvalidParams,
		"a=1&&b=2": nil,
	} {
		vals, err := parseParams(raw)
		if !errors.Is(err, want) || (err == nil) != (vals != nil) {
			t.Errorf("parseParams(%q) = %v, %v; want %v", raw, vals, err, want)
		}
	}
	if _, err := parseParams("a=%zz"); !errors.Is(err, url.EscapeError("%zz")) {
		t.Fatalf("parseParams(a=%%zz) = %v, want the escape error wrapped", err)
	}
	vals, err := parseParams("login_hint=x%20y&scope=memory")
	if err != nil || vals.Get("login_hint") != "x y" || vals.Get(oauthwire.ParamScope) != testScopeMemory {
		t.Fatalf("parseParams = %v, %v; want login_hint \"x y\", scope memory", vals, err)
	}
}
