package cred

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// loginAnswer is a 2xx answer to a login. A value it lacks fails with an error that
// wraps ErrInvalidTokenResponse.
type loginAnswer oauthwire.Answer

// cookies returns every live cookie as a Cookie header sends them back.
func (a *loginAnswer) cookies() (string, error) {
	live := a.liveCookies()
	pairs := make([]string, len(live))
	for i, c := range live {
		value := c.Value
		if c.Quoted {
			value = `"` + value + `"`
		}
		pairs[i] = c.Name + "=" + value
	}
	return required(strings.Join(pairs, "; "), "live cookie")
}

// cookie returns the value of the live cookie name, without the quotes around it.
func (a *loginAnswer) cookie(name string) (string, error) {
	var value string
	for _, c := range a.liveCookies() {
		if c.Name == name {
			value = c.Value
		}
	}
	return required(value, "cookie "+name)
}

// liveCookies returns the cookies net/http reads in the answer, in the order they come,
// but for the empty and the expired ones and for each before another of the same name,
// domain and path.
func (a *loginAnswer) liveCookies() []*http.Cookie {
	type identity struct{ name, domain, path string }
	set := (&http.Response{Header: a.Header}).Cookies()
	last := make(map[identity]*http.Cookie, len(set))
	for _, c := range set {
		last[identity{c.Name, c.Domain, c.Path}] = c
	}
	now := time.Now()
	return slices.DeleteFunc(set, func(c *http.Cookie) bool {
		return c.Value == "" || expired(c, now) || last[identity{c.Name, c.Domain, c.Path}] != c
	})
}

// expired reports whether c is past its Max-Age or, without one, its Expires, which
// counts when one of these layouts reads it behind any weekday.
func expired(c *http.Cookie, now time.Time) bool {
	switch {
	case c.MaxAge > 0:
		return false
	case c.MaxAge < 0:
		return true
	}
	date := c.RawExpires
	if _, rest, named := strings.Cut(date, ", "); named {
		date = rest
	}
	for _, layout := range [...]string{
		"2 Jan 2006 15:04:05 MST", "2-Jan-2006 15:04:05 MST", "2-Jan-06 15:04:05 MST", time.ANSIC,
	} {
		if end, err := time.Parse(layout, date); err == nil {
			return !now.Before(end)
		}
	}
	return false
}

func (a *loginAnswer) header(name string) (string, error) {
	return required(a.Header.Get(name), "header "+name)
}

// memberWalk finds the value at names, each a member of the one before, in one walk
// over the tokens of a JSON object.
type memberWalk struct {
	names []string
	// depth counts the open objects and arrays, and met the names whose object is open.
	depth, met int
	// found is the value, or its opener.
	found string
}

// take reads the next token, which starts the member name unless this is empty.
func (w *memberWalk) take(name, token string) {
	at := w.depth == w.met+1 && name == w.names[w.met]
	last := w.met == len(w.names)-1
	switch {
	case at && last:
		w.found = token
	case at && token == "{":
		w.met++
	}
	switch token {
	case "{", "[":
		w.depth++
	case "}", "]":
		w.depth--
		w.met = min(w.met, w.depth-1)
	}
}

// member returns the string at path, member names joined by dots, in the JSON object
// of the body.
func (a *loginAnswer) member(path string) (string, error) {
	w := memberWalk{names: strings.Split(path, ".")}
	err := jsonobj.Walk(string(a.Body), jsonobj.Refusal(ErrInvalidTokenResponse), w.take)
	var value string
	if err == nil && w.found != "" {
		value, err = jsonobj.String(path, w.found, ErrInvalidTokenResponse)
	}
	if err != nil {
		return "", err
	}
	return required(value, "member "+path)
}

// confirm refuses an answer whose string at path does not name tenant; without a path
// or a tenant there is nothing to refuse.
func (a *loginAnswer) confirm(path, tenant string) error {
	if path == "" || tenant == "" {
		return nil
	}
	named, err := a.member(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(named, tenant) {
		return fmt.Errorf("%w: the login's answer names another tenant", ErrInvalidTokenResponse)
	}
	return nil
}

// required returns value, or for an empty one the error of an answer without what.
func required(value, what string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%w: the login's answer has no %s", ErrInvalidTokenResponse, what)
	}
	return value, nil
}
