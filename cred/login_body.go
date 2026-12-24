package cred

import (
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ubyte-source/go-jsonfast"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/internal/problems"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// loginBody is the body of the logins, the references in it replaced.
type loginBody struct {
	// spell returns a text as a value in the body writes it.
	spell func(text string) string
	// whole is the body of a login without a tenant, before and after the text around the
	// name of a tenant in that of any other, both empty when none can be named.
	whole, before, after secret.Value
}

func (b *loginBody) takesTenant() bool { return !b.before.IsZero() }

// text returns the body of a login to tenant, or of one without any when it is empty.
func (b *loginBody) text(tenant string) string {
	if tenant == "" {
		return b.whole.Reveal()
	}
	return b.before.Reveal() + b.spell(tenant) + b.after.Reveal()
}

// The references of a login to its credentials; basicRef stands for both of them, as
// HTTP Basic sends them.
const (
	usernameRef = "{username}"
	passwordRef = "{password}"
	basicRef    = "{basic}"
)

// references returns what puts the credentials of c, as spell writes them, in the place
// of the references to them.
func (c *LoginConfig) references(spell func(text string) string) *strings.Replacer {
	password := c.Password.Reveal()
	return strings.NewReplacer(usernameRef, spell(c.Username), passwordRef, spell(password),
		basicRef, spell(basicCredentials(c.Username, password)))
}

// checkCredentials records in p why the login cannot send the credentials of c.
func (c *LoginConfig) checkCredentials(p *problems.List) {
	login := slices.AppendSeq([]secret.Value{c.Body}, maps.Values(c.Headers))
	checkCredential(p, login, usernameRef, c.Username)
	checkCredential(p, login, passwordRef, c.Password.Reveal())
	if refer(login, basicRef) && strings.Contains(c.Username, ":") {
		p.Addf("the value of %s has a colon, which HTTP Basic cannot send", usernameRef)
	}
}

// checkCredential records in p the value of ref when it is not clean text, when it is
// empty and the texts of login need it, or when it is set and none of them does.
func checkCredential(p *problems.List, login []secret.Value, ref, value string) {
	if !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		p.Addf("the value of %s is not UTF-8 text without control characters", ref)
	}
	needed := refer(login, ref, basicRef)
	switch {
	case needed && value == "":
		p.Addf("the login needs %s, which has no value", ref)
	case !needed && value != "":
		p.Addf("neither the body nor a header of the login refers to %s, which has a value", ref)
	}
}

// refer reports whether one of texts holds one of refs.
func refer(texts []secret.Value, refs ...string) bool {
	return slices.ContainsFunc(texts, func(text secret.Value) bool {
		return slices.ContainsFunc(refs, func(ref string) bool { return strings.Contains(text.Reveal(), ref) })
	})
}

const notMemberPath = "%s %q is not member names joined by dots"

// body returns the body of a login of the media type kind, or records in p why it is no
// body of that type or has no place for a credential or a tenant.
func (c *LoginConfig) body(p *problems.List, kind string) loginBody {
	c.checkBody(p, kind)
	spell, split := jsonfast.EscapeString, splitBody
	if kind == oauthwire.FormContentType {
		spell, split = url.QueryEscape, splitForm
	}
	whole := c.references(spell).Replace(c.Body.Reveal())
	b := loginBody{spell: spell, whole: secret.New(whole)}
	switch {
	case c.TenantMember == "":
	case !isMemberPath(c.TenantMember):
		p.Addf(notMemberPath, "tenant member", c.TenantMember)
	default:
		before, after, err := split(whole, c.TenantMember)
		if err != nil {
			p.Wrap("tenant member "+c.TenantMember, err)
		}
		b.before, b.after = secret.New(before), secret.New(after)
	}
	return b
}

// checkBody records in p a body that is no JSON or no form although its media type kind
// says so, or that is neither although it holds a reference.
func (c *LoginConfig) checkBody(p *problems.List, kind string) {
	body := c.Body.Reveal()
	switch {
	case kind == oauthwire.FormContentType && !isForm(body):
		p.Addf("login body is not a form without control characters, and a login header names that type")
	case kind == oauthwire.FormContentType || body == "" || jsonfast.ValidUTF8(body, jsonfast.MaxDepth):
	case kind == oauthwire.JSONContentType:
		p.Addf("login body is not JSON, and no login header names another type")
	case refer([]secret.Value{c.Body}, usernameRef, passwordRef, basicRef):
		p.Addf("login body refers to a credential, and is neither JSON nor a form")
	}
}

// isForm reports whether body is a form, which holds no control character: a line break
// after it would end up in its last value.
func isForm(body string) bool {
	_, err := url.ParseQuery(body)
	return err == nil && !strings.ContainsFunc(body, unicode.IsControl)
}

// The reasons why no tenant fits in a login body.
var (
	errNoObject  = errors.New("the login body has no strict JSON object to hold it")
	errNoForm    = errors.New("the login body is not a form that can hold it")
	errHasMember = errors.New("the login body has it already")
)

// splitBody returns the JSON object doc as the text before and after what the string at
// path will hold, a new member: path is member names joined by dots, all but the last
// naming objects of doc.
func splitBody(doc, path string) (before, after string, err error) {
	name, rest, nested := strings.Cut(path, ".")
	var own string
	var cut int
	text := jsonfast.Build(func(b *jsonfast.Builder) {
		b.BeginObject()
		err = jsonobj.Iterate(doc, errNoObject, func(member, value string) error {
			if member == name {
				own = value
			} else {
				b.AddRawJSONField(member, []byte(value))
			}
			return nil
		})
		if nested {
			b.AddRawJSONField(name, nil)
			cut = b.Len()
		} else {
			b.AddStringField(name, "")
			cut = b.Len() - 1
		}
		b.EndObject()
	})
	switch {
	case err != nil:
		return "", "", err
	case !nested && own != "":
		return "", "", errHasMember
	case nested:
		if before, after, err = splitBody(own, rest); err != nil {
			return "", "", err
		}
	}
	return string(text[:cut]) + before, after + string(text[cut:]), nil
}

// splitForm returns the form body as the text before the value of a new parameter name,
// the last one, after which nothing comes.
func splitForm(body, name string) (before, after string, err error) {
	params, err := url.ParseQuery(body)
	switch {
	case err != nil:
		return "", "", errNoForm
	case params.Has(name):
		return "", "", errHasMember
	case body != "":
		body += "&"
	}
	return body + url.QueryEscape(name) + "=", "", nil
}
