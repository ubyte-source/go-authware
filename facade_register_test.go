package authware

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
)

// TestFacadeServeRegisterBodyLimit pins the 64 KiB body bound: a valid body padded to
// exactly the limit registers, one byte more is refused, of a declared length or not.
func TestFacadeServeRegisterBodyLimit(t *testing.T) {
	const limit = 64 << 10
	const refusal = `{"error":"invalid_client_metadata","error_description":"unreadable or oversized body"}`
	valid, f := `{"redirect_uris":["https://claude.ai/cb"]}`, testFacade(t, facadeConfig(newFakeIDP(t)))
	for size, want := range map[int]int{limit: http.StatusCreated, limit + 1: http.StatusBadRequest} {
		for _, declared := range []int{size, -1} {
			r := newReq(t, http.MethodPost, pathRegister, strings.NewReader(valid+strings.Repeat(" ", size-len(valid))))
			r.ContentLength = int64(declared)
			w := serve(http.HandlerFunc(f.serveRegister), r)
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
	for _, body := range []string{
		"", "[]",
		`{"client_id":"c","client_secret":"s","client_secret_expires_at":0,"grant_types":["implicit"],` +
			`"response_types":["token"],"token_endpoint_auth_method":"client_secret_post",` +
			`"redirect_uris":["https://a.example/cb","http://[::1]:1/x"],"x":{"y":[1]}}`,
		`{"redirect_uris":["https://a.example/c\u00e9?q=\"<>&\u2028","http://[::1]:1/\ud83d\ude00"]}`,
		`{"redirect_uris":["https://a.example/cb","https://a.example/cb"]}`,
		`{"redirect_uris":["https://a.example/cb","https://a.example/cb#","https://a.example/cb"]}`,
		`{"redirect_uris":["https://a.example/cb",null]}`,
		`{"redirect_uris":"https://a.example/cb"}`,
		`{"redirect_uris":["https://a.example/cb"],"REDIRECT_URIS":["https://b.example/cb"]}`,
		`{"redirect_uris":["https://a.example/cb"],"redirect_uris":["https://b.example/cb"]}`,
		`{"redirect_uris":["https://a.example/cb"]`,
		`{"redirect_uris":["https://` + "\x9f" + `"]}`,
		`{"redirect_uris":["http://a.example/cb"],"x":` + "\xff}",
		`{"x":"\ud800","redirect_uris":[]}`,
		`{"x":{"redirect_uris":["https://a.example/cb"]}}`,
	} {
		f.Add([]byte(body))
	}
	for _, doc := range variations(f, `{"redirect_uris":["https://a.example/cb"]}`) {
		f.Add([]byte(doc))
	}
	for _, redirect := range redirectCases() {
		f.Add([]byte(mustJSON(f, map[string]any{"redirect_uris": []string{redirect.uri}})))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		idp := newFakeIDP(t)
		fac := testFacade(t, silent(t, facadeConfig(idp)))
		w := serve(http.HandlerFunc(fac.serveRegister), newReq(t, http.MethodPost, pathRegister, bytes.NewReader(body)))
		status, want := referenceRegistration(body)
		if got := readBack(t, w.Body.Bytes()); w.Code != status || !slices.Equal(got, want) ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get(headerContentType) != testTypeJSON ||
			idp.discoveries.Load() != 0 {
			t.Fatalf("register(%q) = %d %v %s after %d discoveries, read back as %q, want %d JSON %q uncached after "+
				"none", body, w.Code, w.Header(), w.Body, idp.discoveries.Load(), got, status, want)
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
