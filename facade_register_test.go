package authware

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// urisOpen starts a registration naming its redirect URIs.
const urisOpen = `{"redirect_uris":[`

// claudeRegistrations returns the registrations of claude.ai and of Claude Code.
func claudeRegistrations() []string {
	return []string{
		`{"client_name":"claude.ai","grant_types":["authorization_code","refresh_token"],` +
			`"response_types":["code"],"token_endpoint_auth_method":"none",` +
			`"redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`,
		`{"client_name":"Claude Code (memory)","redirect_uris":["` + testLoopbackURI + `"],` +
			`"grant_types":["authorization_code","refresh_token"],"response_types":["code"],` +
			`"token_endpoint_auth_method":"none"}`,
	}
}

// register posts body, under its declared length, to the registration endpoint of a
// facade.
func register(t *testing.T, body string, declared int) *httptest.ResponseRecorder {
	t.Helper()
	f := testFacade(t, facadeConfig(newFakeIDP(t)))
	r := newReq(t, http.MethodPost, pathRegister, strings.NewReader(body))
	r.ContentLength = int64(declared)
	r.Header.Set("Content-Type", testTypeJSON)
	return serve(http.HandlerFunc(f.serveRegister), r)
}

// TestFacadeServeRegister answers the public client of the facade, whatever a
// registration asks for beside its redirect URIs.
func TestFacadeServeRegister(t *testing.T) {
	const uris = `"redirect_uris":["https://claude.ai:8443/ab","http://127.0.0.1/cb"]}`
	body := `{"client_id":"c","client_secret":"s","client_secret_expires_at":0,"grant_types":["implicit"],` +
		`"response_types":["token"],"token_endpoint_auth_method":"client_secret_post",` +
		strings.Replace(uris, "/ab", "/a"+escape('b'), 1)
	w := register(t, body, len(body))
	want := `{"client_id":"` + testFacadeClient + `","token_endpoint_auth_method":"none",` +
		`"grant_types":["authorization_code","refresh_token"],"response_types":["code"],` + uris
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Type") != testTypeJSON || w.Body.String() != want {
		t.Fatalf("register = %d %v %s, want 201 no-store JSON %s", w.Code, w.Header(), w.Body, want)
	}
}

// TestFacadeServeRegisterBodyLimit pins the 64 KiB body bound: a valid body padded to
// exactly the limit registers, one byte more is refused, of a declared length or not.
func TestFacadeServeRegisterBodyLimit(t *testing.T) {
	const limit = 64 << 10
	const refusal = `{"error":"invalid_client_metadata","error_description":"unreadable or oversized body"}`
	valid := `{"redirect_uris":["https://claude.ai/cb"]}`
	for size, want := range map[int]int{limit: http.StatusCreated, limit + 1: http.StatusBadRequest} {
		for _, declared := range []int{size, -1} {
			w := register(t, valid+strings.Repeat(" ", size-len(valid)), declared)
			if w.Code != want || (w.Body.String() == refusal) != (want == http.StatusBadRequest) {
				t.Errorf("register of %d bytes, declared %d = %d %.90s, want %d (%s when refused)", size, declared,
					w.Code, w.Body, want, refusal)
			}
		}
	}
}

// referenceRedirectURIs returns the redirect URIs that the registration body
// names, or errClientMetadata for what is no strict JSON object and
// errRedirectURIs for a missing, empty or invalid redirect_uris.
func referenceRedirectURIs(body string) ([]string, error) {
	var uris []string
	err := strictMembers(body, func(name string, value json.RawMessage) error {
		if name != "redirect_uris" {
			return nil
		}
		list, ok := stringValues(value)
		if !ok || slices.ContainsFunc(list, func(u string) bool { return !referenceRedirectURI(u) }) {
			return errRedirectURIs
		}
		uris = list
		return nil
	})
	switch {
	case errors.Is(err, errNotStrict):
		return nil, errClientMetadata
	case err != nil:
		return nil, err
	case len(uris) == 0:
		return nil, errRedirectURIs
	}
	return uris, nil
}

// FuzzFacadeServeRegister checks that a strict reader reads back every answer, given
// without a log or a request to the issuer: the client with the redirect URIs of the
// reference for a body it accepts, and else the error of the refusal.
func FuzzFacadeServeRegister(f *testing.F) {
	for _, registration := range claudeRegistrations() {
		f.Add([]byte(registration))
	}
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb","http://[::1]:1/x"],"x":{"y":[1]}}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/c` + escape('b') + `"]}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb"],"REDIRECT_URIS":["https://b.example/cb"]}`))
	f.Add([]byte(`{"redirect_uris":["http://evil.example/cb"],"x":` + "\xff}"))
	f.Add([]byte(`{"x":` + "\"\\ud800\"" + `,"redirect_uris":[]}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb"],"x":{"y":1,"y":1}}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb"],"x":1e400,"y":[{"a":-1E+999}]}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb"],"x":` + strings.Repeat("[", maxNesting) +
		strings.Repeat("]", maxNesting) + `}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb","https://a.example/cb"]}`))
	for _, doc := range variations(f, `{"redirect_uris":["https://a.example/cb"]}`) {
		f.Add([]byte(doc))
	}
	f.Add([]byte(`{"redirect_uris":"https://a.example/cb"}`))
	f.Add([]byte(`{"x":{"redirect_uris":["https://a.example/cb"]}}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb",null]}`))
	f.Add([]byte(`{"redirect_uris":["https://a.example/cb","https://a.example/cb#"]}`))
	f.Add([]byte(`{"redirect_uris":["https://` + "\x9f" + `"]}`))
	for _, redirect := range redirectCases() {
		f.Add([]byte(mustJSON(f, map[string]any{"redirect_uris": []string{redirect.uri}})))
	}
	f.Add([]byte(urisOpen + `"https://a.example/c\u00e9?q=\"<>&\u2028","http://[::1]:1/\ud83d\ude00"]}`))
	f.Add([]byte(urisOpen + `"https://a.example/cb","https://a.example/cb","http://a.example/cb"]}`))
	f.Add([]byte(urisOpen + `"https://a.example/cb"],"x":` + "\xff}"))
	f.Add([]byte(urisOpen + `"https://a.example/cb"],"redirect_uris":["https://b.example/cb"]}`))
	f.Add([]byte(urisOpen + `"https://a.example/cb"]} true`))
	f.Add([]byte(urisOpen + `"https://a.example/cb"]`))
	f.Add([]byte(urisOpen + `]}`))
	f.Add([]byte(jsonEmptyArray))
	f.Add([]byte(nil))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, body []byte) {
		idp := newFakeIDP(t)
		fac := testFacade(t, silent(t, facadeConfig(idp)))
		w := serve(http.HandlerFunc(fac.serveRegister), newReq(t, http.MethodPost, pathRegister, bytes.NewReader(body)))
		status, want := referenceRegistration(body)
		if got := readBack(t, w.Body.Bytes()); w.Code != status || !slices.Equal(got, want) ||
			w.Header().Get("Cache-Control") != "no-store" || idp.discoveries.Load() != 0 {
			t.Fatalf("register(%q) = %d %v %s after %d discoveries, read back as %q, want %d %q uncached after none",
				body, w.Code, w.Header(), w.Body, idp.discoveries.Load(), got, status, want)
		}
	})
}

// referenceRegistration returns the status and the tokens of the answer to the
// registration body: the client with the redirect URIs of referenceRedirectURIs, or
// the error of a body too large, of no strict object or of invalid redirect URIs.
func referenceRegistration(body []byte) (status int, answer []json.Token) {
	uris, err := referenceRedirectURIs(string(body))
	refusal := func(code, description string) (int, []json.Token) {
		return http.StatusBadRequest, object(
			textMember(oauthwire.ParamError, code), textMember(oauthwire.ParamErrorDescription, description))
	}
	switch {
	case len(body) > maxFacadeBodyBytes:
		return refusal(codeInvalidClientMetadata, descUnreadableBody)
	case errors.Is(err, errRedirectURIs):
		return refusal("invalid_redirect_uri",
			"redirect_uris must be a non-empty array of https or loopback http URLs")
	case err != nil:
		return refusal(codeInvalidClientMetadata, "client metadata must be a JSON object")
	}
	return http.StatusCreated, object(
		textMember(oauthwire.ParamClientID, testFacadeClient),
		textMember("token_endpoint_auth_method", authMethodNone),
		arrayMember("grant_types", grantAuthorizationCode, oauthwire.GrantRefreshToken),
		arrayMember("response_types", responseTypeCode), arrayMember("redirect_uris", uris...))
}
