package cred

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ubyte-source/go-jsonfast"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// The media types of the bodies.
const (
	jsonType = "application/json"
	formType = "application/x-www-form-urlencoded"
	textType = "text/plain"
)

// TestLoginConfigCheckBodyRefused refuses a body that is no JSON although no header
// names another type, and one that has no place for the tenant.
func TestLoginConfigCheckBodyRefused(t *testing.T) {
	const (
		noJSON   = "login body is not JSON, and no login header names another type"
		noObject = "tenant member tenant: the login body has no strict JSON object to hold it"
		noForm   = "login body is not a form without control characters, and a login header names that type"
	)
	deepest := strings.Repeat("[", jsonfast.MaxDepth) + strings.Repeat("]", jsonfast.MaxDepth)
	for _, tc := range []struct{ kind, body, member, want string }{
		{jsonType, deepest, "", ""},
		{jsonType, "[" + deepest + "]", "", noJSON},
		{textType, "100%;\n", "", ""},
		{"application/graphql", `{"user":"u""}`, "", ""},
		{jsonType, `{"user":"u""}`, "", noJSON},
		{"Application/JSON ; charset=utf-8", `{"user":"u""}`, "", noJSON},
		{jsonType, `["u"]`, "tenant", noObject},
		{jsonType, `{"user":"u","user":"v"}`, "tenant", noObject},
		{jsonType, `{"user":"u"}`, "params.db",
			"tenant member params.db: the login body has no strict JSON object to hold it"},
		{jsonType, `{"tenant":"a"}`, "tenant", "tenant member tenant: the login body has it already"},
		{formType, "user=u;", "", noForm},
		{formType, "user=u&password=p\n", "tenant", noForm},
		{formType, "user=%zz", "tenant", noForm + newline +
			"cred: invalid config: tenant member tenant: the login body is not a form that can hold it"},
		{formType, "tenant=a", "tenant", "tenant member tenant: the login body has it already"},
	} {
		c := loginConfig(nil)
		c.Body, c.TenantMember = secret.New(tc.body), tc.member
		c.Headers = secrets(map[string]string{"content-type": tc.kind})
		if err := c.Validate(); (err == nil) != (tc.want == "") ||
			err != nil && (!errors.Is(err, ErrInvalidConfig) || err.Error() != "cred: invalid config: "+tc.want) {
			t.Errorf("Validate() of the %s body %s = %v, want only %q", tc.kind, tc.body, err, tc.want)
		}
		c.Headers = nil
		if err := c.Validate(); tc.want != "" && !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate() of the body %s without a header = %v, want ErrInvalidConfig", tc.body, err)
		}
	}
}

// TestLoginConfigCheckBody takes a login without a body, and a form once a header names
// that type.
func TestLoginConfigCheckBody(t *testing.T) {
	typed := map[string]string{"content-type": "application/x-www-form-urlencoded"}
	for body, headers := range map[string]map[string]string{"": nil, "user=u&password=p": typed} {
		c := loginConfig(nil)
		c.Body, c.Headers, c.TenantMember = secret.New(body), secrets(headers), ""
		if err := c.Validate(); err != nil {
			t.Errorf("Validate() of the body %q with %v = %v, want nil", body, headers, err)
		}
	}
}

// TestLoginConfigCheckCredentials refuses credentials that are no text, that no
// reference names or that one names in vain, and quotes none of them.
func TestLoginConfigCheckCredentials(t *testing.T) {
	const (
		noText = " is not UTF-8 text without control characters"
		noRef  = "neither the body nor a header of the login refers to "
		noUser = "the login needs {username}, which has no value"
		noPass = "the login needs {password}, which has no value"
		value  = ", which has a value"
		noJSON = "login body is not JSON, and no login header names another type"
		noForm = "login body is not a form without control characters, and a login header names that type"
		other  = "login body refers to a credential, and is neither JSON nor a form"
	)
	for _, tc := range []struct{ kind, body, header, user, password, want string }{
		{jsonType, `{"user":"{username}"}`, "h", "", "", noUser},
		{jsonType, `{"password":"{password}"}`, "h", "", "", noPass},
		{jsonType, `{"user":"{username}"}`, "{password}", "", "p", noUser},
		{jsonType, `{"user":"{username}"}`, "={password}.", "u", "", noPass},
		{jsonType, "{}", "Basic {basic}", "", "", noUser + "|" + noPass},
		{formType, "key={basic}", "h", "u", "", noPass},
		{jsonType, "{}", "h", "u", "", noRef + "{username}" + value},
		{jsonType, "{}", "h", "", "p", noRef + "{password}" + value},
		{jsonType, `{"user":"{username}"}`, "h", "u\x7f", "", "the value of {username}" + noText},
		{jsonType, `{"password":"{password}"}`, "h", "", "p\n", "the value of {password}" + noText},
		{jsonType, "{}", "h", "\xff", "\u0085",
			"the value of {username}" + noText + "|" + noRef + "{username}" + value + "|" +
				"the value of {password}" + noText + "|" + noRef + "{password}" + value},
		{jsonType, "{}", "Basic {basic}", "u:1", "p",
			"the value of {username} has a colon, which HTTP Basic cannot send"},
		{jsonType, `{"user":{username}}`, "h", "1", "", noJSON},
		{formType, "user=%{username}", "h", "41dmin", "", noForm},
		{textType, "user={username}", "h", "u", "", other},
		{textType, "password={password}", "h", "", "p", other},
		{textType, "key={basic}", "h", "u", "p", other},
		{jsonType, "{}", "{password}", "", "p ", `login header "X-Key" is empty or not a valid header value`},
		{jsonType, `{"user":"{username}"}`, "k {password}", "u:1", " p", ""},
		{textType, `{"user":"{username}"}`, "h", "u", "", ""},
		{textType, "{user}", "{Username}", "", "", ""},
	} {
		c := loginConfig(nil)
		c.Headers = secrets(map[string]string{"content-type": tc.kind, "x-key": "k" + tc.header})
		c.Body, c.Username, c.Password, c.TenantMember = secret.New(tc.body), tc.user, secret.New(tc.password), ""
		var got string
		err := c.Validate()
		if err != nil {
			got = strings.ReplaceAll(strings.TrimPrefix(err.Error(), "cred: invalid config: "),
				newline+"cred: invalid config: ", "|")
		}
		if got != tc.want || errors.Is(err, ErrInvalidConfig) != (tc.want != "") {
			t.Errorf("Validate() of the %s body %s, the header %s, %q and %q = %v, want only %q", tc.kind, tc.body,
				tc.header, tc.user, tc.password, err, tc.want)
		}
	}
}

// TestLoginConfigReferences puts the credentials in the place of their references, each
// written for where it stands and none read again for references.
func TestLoginConfigReferences(t *testing.T) {
	const basic = "dSIxOntwYXNzd29yZH1cICYrJcOpPg==" // of the user and the password below
	for kind, body := range map[string][2]string{
		jsonType: {`{"as":"<{username}> {user}","p":"{password}","key":"{basic}"}`,
			`{"as":"<u\"1> {user}","p":"{password}\\ &+%é>","key":"` + basic + `"}`},
		formType: {"as=%3C{username}%3E&p={password}&key={basic}",
			"as=%3Cu%221%3E&p=%7Bpassword%7D%5C+%26%2B%25%C3%A9%3E&key=dSIxOntwYXNzd29yZH1cICYrJcOpPg%3D%3D"},
	} {
		cfg := loginConfig(nil)
		cfg.Username, cfg.Password, cfg.Body = `u"1`, secret.New(`{password}\ &+%é>`), secret.New(body[0])
		cfg.Headers = secrets(map[string]string{
			"content-type": kind, "authorization": "Basic {basic}", "x-login": "{username}/{password} {user}",
		})
		want := sentLogin{method: "POST", address: loginURL, payload: body[1], fields: http.Header{
			"Accept": {jsonType}, "Content-Type": {kind}, authorization: {"Basic " + basic},
			"X-Login": {`u"1/{password}\ &+%é> {user}`},
		}}
		sent, _, err := loginTo(t, mustLogin(t, cfg), "", http.StatusOK, http.Header{"Set-Cookie": {"sid=s1"}}, "")
		if err != nil || !reflect.DeepEqual(sent, want) {
			t.Errorf("%s: login = %+v, %v, want %+v", kind, sent, err, want)
		}
	}
}

// TestLoginBodyText names the tenant in the member of the config, or in the parameter
// of a form, and leaves the body of a login without one as it is.
func TestLoginBodyText(t *testing.T) {
	for _, tc := range []struct{ kind, body, member, tenant, want string }{
		{jsonType, ` ["user"]`, "", "", ` ["user"]`},
		{jsonType, ` {"user":"u"}`, "site", "", ` {"user":"u"}`},
		{jsonType, `{"user":"u"}`, "site", "alpha", `{"user":"u","site":"alpha"}`},
		{textType, `{"user":"u"}`, "site", "alpha", `{"user":"u","site":"alpha"}`},
		{jsonType, " { \"a\" : [1, 2] }\n", "site", "alpha", `{"a":[1, 2],"site":"alpha"}`},
		{jsonType, `{}`, `s"te`, "alpha", `{"s\"te":"alpha"}`},
		{jsonType, `{"user":"u"}`, "site", `a","admin":"1`, `{"user":"u","site":"a\",\"admin\":\"1"}`},
		{jsonType, `{"id":1,"params":{"user":"u","in":{}},"x":{"params":2}}`, "params.in.db", "alpha",
			`{"id":1,"x":{"params":2},"params":{"user":"u","in":{"db":"alpha"}}}`},
		{formType, "user=%75+&a", "", "", "user=%75+&a"},
		{formType, "user=u", "site", "", "user=u"},
		{formType, "user=u", "site", "alpha", "user=u&site=alpha"},
		{formType, "", "a&b.c", "a&admin=1 é", "a%26b.c=a%26admin%3D1+%C3%A9"},
	} {
		cfg := loginConfig(nil)
		cfg.Body, cfg.TenantMember = secret.New(tc.body), tc.member
		cfg.Headers = secrets(map[string]string{"content-type": tc.kind})
		b := mustLogin(t, cfg).body
		takes := tc.member != ""
		if got := b.text(tc.tenant); got != tc.want || b.takesTenant() != takes {
			t.Errorf("body %q of %s to %q = %s, taking a tenant: %t, want %s and %t", tc.body, tc.kind, tc.tenant, got,
				b.takesTenant(), tc.want, takes)
		}
	}
}

func TestSplitForm(t *testing.T) {
	for _, tc := range []struct {
		body, want string
		err        error
	}{
		{"", "site=", nil},
		{"user=u", "user=u&site=", nil},
		{"user=u&Site=a&site.a=b", "user=u&Site=a&site.a=b&site=", nil},
		{"site=a", "", errHasMember},
		{"user=u&si%74e", "", errHasMember},
		{"user=%zz", "", errNoForm},
		{"user=u;site=a", "", errNoForm},
	} {
		before, after, err := splitForm(tc.body, "site")
		if before != tc.want || after != "" || !errors.Is(err, tc.err) {
			t.Errorf("splitForm(%q) = %q, %q, %v, want %q, nothing after it and %v", tc.body, before, after, err,
				tc.want, tc.err)
		}
	}
}

// FuzzLoginBody writes any credentials and tenant in JSON and in a form, from which
// encoding/json and net/url read them as they are.
func FuzzLoginBody(f *testing.F) {
	f.Add("u", "p", "alpha")
	f.Add(`a"b\`, "{username}{password}{basic}", "&=+%")
	f.Add("\u00e9", " p ", "\u2028\x00")
	f.Add("u", "p\n", "alpha")
	f.Add("\xff", "p", "alpha")
	clean := regexp.MustCompile(`^\P{Cc}+$`)
	f.Fuzz(func(t *testing.T, user, password, tenant string) {
		tenant = "t" + strings.ToValidUTF8(tenant, "\ufffd")
		want := map[string]string{"user": "<" + user + ">", "password": password, "tenant": tenant}
		var refused error
		if !utf8.ValidString(user+" "+password) || !clean.MatchString(user) || !clean.MatchString(password) {
			refused = ErrInvalidConfig
		}
		for kind, body := range map[string]string{
			jsonType: `{"user":"<{username}>","password":"{password}"}`,
			formType: "user=%3C{username}%3E&password={password}",
		} {
			cfg := loginConfig(nil)
			cfg.Headers = secrets(map[string]string{"content-type": kind})
			cfg.Body, cfg.Username, cfg.Password = secret.New(body), user, secret.New(password)
			e, err := cfg.endpoint()
			if !errors.Is(err, refused) {
				t.Fatalf("endpoint of %q and %q in %s = %v, want %v", user, password, kind, err, refused)
			}
			if err != nil {
				continue
			}
			if got := membersOf(t, kind, e.body.text(tenant)); !maps.Equal(got, want) {
				t.Fatalf("%s body = %q, want %q", kind, got, want)
			}
		}
	})
}

// membersOf returns the members of the login body, all strings, of the type kind.
func membersOf(t *testing.T, kind, body string) map[string]string {
	t.Helper()
	members := make(map[string]string)
	if kind == jsonType {
		if err := json.Unmarshal([]byte(body), &members); err != nil {
			t.Fatalf("json.Unmarshal(%q) = %v, want the members", body, err)
		}
		return members
	}
	params, err := url.ParseQuery(body)
	if err != nil {
		t.Fatalf("url.ParseQuery(%q) = %v, want the parameters", body, err)
	}
	for name, values := range params {
		members[name] = strings.Join(values, "|")
	}
	return members
}

func TestSplitBody(t *testing.T) {
	const body = `{"user":"u","params":{"db":"d","list":[{}],"none":null}}`
	for _, tc := range []struct {
		doc, path string
		want      error
	}{
		{body, "site", nil},
		{body, "params.site", nil},
		{body, "user", errHasMember},
		{body, "params", errHasMember},
		{body, "params.db", errHasMember},
		{body, "params.none", errHasMember},
		{body, "absent.site", errNoObject},
		{body, "user.site", errNoObject},
		{body, "params.list.site", errNoObject},
		{body, "params.none.site", errNoObject},
		{`{"user":"u","user":"v"}`, "site", errNoObject},
		{`["user"]`, "site", errNoObject},
		{"", "site", errNoObject},
	} {
		before, after, err := splitBody(tc.doc, tc.path)
		if !errors.Is(err, tc.want) || (before == "") != (tc.want != nil) || (after == "") != (tc.want != nil) {
			t.Errorf("splitBody(%s, %s) = %q, %q, %v, want %v and no text with an error", tc.doc, tc.path, before,
				after, err, tc.want)
		}
	}
}

// membersAt returns, read with encoding/json, the members of the object that holds the
// member at path in doc, and the name of that member; false when no object can.
func membersAt(doc, path string) (members map[string]json.RawMessage, name string, ok bool) {
	names := strings.Split(path, ".")
	for _, object := range names[:len(names)-1] {
		if members, ok = strictMembers(doc); !ok {
			return nil, "", false
		}
		doc = string(members[object])
	}
	members, ok = strictMembers(doc)
	return members, names[len(names)-1], ok
}

// FuzzSplitBody puts a tenant in every body that has the object for it and not the
// member, as encoding/json reads them, and leaves the other members of the object
// alone.
func FuzzSplitBody(f *testing.F) {
	f.Add(`{"user":"u","password":"p"}`, "tenant", "alpha")
	f.Add(`{}`, `a"b`, "x\u2028\\\"\x00")
	f.Add(` {"nested":{"tenant":"other"}} `, "nested.db", "\u00e9")
	f.Add(`{"a":1,"a":2}`, "b", "alpha")
	f.Add(`{"a":null}`, "a", "alpha")
	f.Add(`{"":{}}`, ".{", "")
	f.Add(`{}`, "\xff", "\xff")
	f.Fuzz(func(t *testing.T, body, path, tenant string) {
		path, tenant = strings.ToValidUTF8(path, "\ufffd"), "t"+strings.ToValidUTF8(tenant, "\ufffd")
		members, name, ok := membersAt(body, path)
		var want error
		if _, held := members[name]; held {
			want = errHasMember
		}
		if !ok {
			want = errNoObject
		}
		before, after, err := splitBody(body, path)
		if !errors.Is(err, want) {
			t.Fatalf("splitBody(%q, %q) = %v, want %v", body, path, err, want)
		}
		if err == nil {
			b := loginBody{spell: jsonfast.EscapeString, before: secret.New(before), after: secret.New(after)}
			checkNamed(t, b.text(tenant), path, tenant, members)
		}
	})
}

// checkNamed fails t unless the object that holds the member at path in payload has it
// with the value tenant, and beside it the members others.
func checkNamed(t *testing.T, payload, path, tenant string, others map[string]json.RawMessage) {
	t.Helper()
	members, name, strict := membersAt(payload, path)
	var named string
	if !strict || json.Unmarshal(members[name], &named) != nil || named != tenant {
		t.Fatalf("payload = %q, want the tenant %q at %q", payload, tenant, path)
	}
	delete(members, name)
	if !maps.EqualFunc(members, others, slices.Equal) {
		t.Fatalf("payload = %q, want the other members of the object as they were: %q", payload, others)
	}
}
