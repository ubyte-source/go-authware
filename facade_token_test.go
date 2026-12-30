package authware

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// Header names and sizes of the token tests.
const (
	headerPragma = "Pragma"
	kib          = 1 << 10
	mib          = 1 << 20
)

// tokenRequest returns a token request of body, whose query and Basic credentials count
// for nothing.
func tokenRequest(tb testing.TB, body, contentType string) *http.Request {
	tb.Helper()
	r := newReq(tb, http.MethodPost, testMCPOrigin+pathToken+"?grant_type=password", strings.NewReader(body))
	r.SetBasicAuth("evil", "evil")
	if contentType != "" {
		r.Header.Set(headerContentType, contentType)
	}
	return r
}

func postToken(tb testing.TB, f *facade, body, contentType string) *httptest.ResponseRecorder {
	tb.Helper()
	return serveStale(f.serveToken, tokenRequest(tb, body, contentType), headerContentType, headerCacheControl,
		headerPragma)
}

// refreshGrant returns a refresh request for testRefreshToken.
func refreshGrant() url.Values {
	return url.Values{
		oauthwire.ParamGrantType: {oauthwire.GrantRefreshToken}, oauthwire.ParamRefreshToken: {testRefreshToken},
	}
}

// forwarded returns params as the provider expects them relayed: without
// the client resource and authenticated as the facade client.
func forwarded(params url.Values) url.Values {
	out := maps.Clone(params)
	out.Del(oauthwire.ParamResource)
	out.Set(oauthwire.ParamClientID, testFacadeClient)
	out.Set(oauthwire.ParamClientSecret, testFacadeSecret)
	return out
}

// TestFacadeServeToken relays a grant as a form under the client_id and the secret of
// the facade, and under no secret, even one the client sent, for a public client.
func TestFacadeServeToken(t *testing.T) {
	const form = oauthwire.FormContentType
	exchange, refresh := codeExchange(), refreshGrant()
	for name, tc := range map[string]struct {
		secret            secret.Value
		body, contentType string
		want              url.Values
	}{
		"form charset": {secret.New(testFacadeSecret), exchange.Encode(), strings.ToUpper(form) + "; charset=UTF-8",
			forwarded(exchange)},
		"public client": {secret.Value{}, with(with(refresh, oauthwire.ParamClientSecret, "evil"),
			oauthwire.ParamResource, testMCPResource).Encode(), form,
			with(refresh, oauthwire.ParamClientID, testFacadeClient)},
		"public client code": {secret.Value{}, exchange.Encode(), form, without(exchange, oauthwire.ParamResource)},
		"secret with escapes": {secret.New("a+b%41"), refresh.Encode(), form,
			with(with(refresh, oauthwire.ParamClientID, testFacadeClient), oauthwire.ParamClientSecret, "a+b%41")},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newFakeIDP(t)
			cfg := facadeConfig(idp)
			cfg.OAuth.Facade.ClientSecret = tc.secret
			w := postToken(t, testFacade(t, cfg), tc.body, tc.contentType)
			uncached := http.Header{headerContentType: {testTypeJSON}, "Cache-Control": {"no-store"},
				headerPragma: {"no-cache"}}
			if w.Code != http.StatusOK || w.Body.String() != testTokenReply ||
				!maps.EqualFunc(w.Header(), uncached, slices.Equal) {
				t.Fatalf("token = %d %v %s, want 200 uncached %s", w.Code, w.Header(), w.Body, testTokenReply)
			}
			got := idp.received()
			if len(got) != 1 || !maps.EqualFunc(got[0].form, tc.want, slices.Equal) || got[0].contentType != form ||
				got[0].basicAuth {
				t.Fatalf("provider received %+v, want one form request %v without Basic auth", got, tc.want)
			}
		})
	}
}

// TestFacadeServeTokenBodyLimit relays a grant padded to exactly 64 KiB and its answer
// of 1 MiB, whole, and refuses a grant one byte longer.
func TestFacadeServeTokenBodyLimit(t *testing.T) {
	const limit, answered = 64 << 10, 1 << 20
	type outcome struct {
		body            string
		status, relayed int
	}
	valid, answer := refreshGrant().Encode()+"&pad=", strings.Repeat(verifierLetter, answered)
	for size, want := range map[int]outcome{
		limit: {answer, http.StatusOK, 1},
		limit + 1: {`{"error":"invalid_request","error_description":"unreadable or oversized body"}`,
			http.StatusBadRequest, 0},
	} {
		idp := newFakeIDP(t)
		idp.answer = func(w http.ResponseWriter, _ *http.Request) { writeBody(t, w, answer) }
		r := tokenRequest(t, valid+strings.Repeat(verifierLetter, size-len(valid)), oauthwire.FormContentType)
		r.ContentLength = -1 // sent in chunks
		w := serve(http.HandlerFunc(testFacade(t, facadeConfig(idp)).serveToken), r)
		if got := (outcome{w.Body.String(), w.Code, len(idp.received())}); got != want {
			t.Errorf("token of %d bytes = %d with %d bytes, %.90s, %d relayed; want %d with %d, %.90s, %d relayed",
				size, got.status, len(got.body), got.body, got.relayed, want.status, len(want.body), want.body,
				want.relayed)
		}
	}
}

// TestFacadeServeTokenRejects refuses a token request without asking the provider
// anything.
func TestFacadeServeTokenRejects(t *testing.T) {
	const (
		form, bad    = oauthwire.FormContentType, codeInvalidRequest
		descType     = "content type must be application/x-www-form-urlencoded"
		descVerifier = "code_verifier is missing or malformed"
	)
	exchange, refresh := codeExchange(), refreshGrant()
	valid := exchange.Encode()
	for name, tc := range map[string]struct{ body, contentType, code, desc string }{
		"no content type": {valid, "", bad, descType},
		"json":            {`{"grant_type":"authorization_code"}`, testTypeJSON, bad, descType},
		"type cut":        {valid, strings.TrimSuffix(form, "d"), bad, descType},
		"type longer":     {valid, form + "x", bad, descType},
		"type preceded":   {valid, "x" + form, bad, descType},
		"type misspelled": {valid, strings.Replace(form, "www", "wwx", 1), bad, descType},
		"multipart":       {valid, "multipart/form-data; boundary=b", bad, descType},
		"bad parameter":   {valid, form + "; charset", bad, descType},
		"repeated client": {valid + "&client_id=other", form, bad, descMalformedParams},
		"semicolon":       {valid + "&x=1;y=2", form, bad, descMalformedParams},
		"device code": {"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code", form,
			unsupportedGrant, "grant_type must be authorization_code or refresh_token"},
		"no verifier": {without(exchange, paramCodeVerifier).Encode(), form, bad, descVerifier},
		"http redirect": {with(exchange, paramRedirectURI, "http://evil.example/cb").Encode(), form, bad,
			descBadRedirectURI},
		"empty redirect": {with(refresh, paramRedirectURI, "").Encode(), form, bad, descBadRedirectURI},
		"other api scope": {with(refresh, oauthwire.ParamScope, "memory api://other/memory").Encode(), form,
			testInvalidScope, "scope is malformed or names another resource"},
	} {
		idp := newFakeIDP(t)
		w := postToken(t, testFacade(t, facadeConfig(idp)), tc.body, tc.contentType)
		if code, desc := oauthRefusal(t, w); w.Code != http.StatusBadRequest || code != tc.code || desc != tc.desc ||
			len(idp.received()) != 0 || idp.discoveries.Load() != 0 ||
			w.Header().Get(headerPragma) != oauthwire.PragmaNoCache {
			t.Errorf("%s: token = %d %s after %d discoveries, %d relayed; want 400 %s %q no-cache, nothing "+
				"sent upstream", name, w.Code, w.Body, idp.discoveries.Load(), len(idp.received()), tc.code, tc.desc)
		}
	}
}

// TestFacadeServeTokenUpstreamFailures answers 503 when the provider redirects the
// relay, which is not followed, and when discovery fails, which the issuer logs.
func TestFacadeServeTokenUpstreamFailures(t *testing.T) {
	var elsewhere atomic.Int32
	evil := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) })
	redirect := func(status int) func(*fakeIDP) {
		return func(idp *fakeIDP) {
			idp.answer = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://evil.example/steal", status)
			}
		}
	}
	const relayFailed = "authware: token relay failed"
	for name, tc := range map[string]struct {
		setup func(*fakeIDP)
		msg   string
		cause error
	}{
		"found":              {redirect(http.StatusFound), relayFailed, errUpstreamStatus},
		"see other":          {redirect(http.StatusSeeOther), relayFailed, errUpstreamStatus},
		"temporary redirect": {redirect(http.StatusTemporaryRedirect), relayFailed, errUpstreamStatus},
		"discovery": {func(idp *fakeIDP) {
			idp.doc = func() (int, string) { return http.StatusNotFound, "" }
		}, "authware: metadata fetch failed", errDiscovery},
	} {
		synctest.Test(t, func(t *testing.T) {
			idp := newFakeIDP(t)
			tc.setup(idp)
			var logs logCapture
			cfg := facadeConfig(idp)
			cfg.HTTPClient = &http.Client{Transport: hostTransport{testIDPHost: idp, "evil.example": evil}}
			cfg.ErrorLog = slog.New(&logs)
			w := postToken(t, testFacade(t, cfg), codeExchange().Encode(), oauthwire.FormContentType)
			synctest.Wait()
			if !unavailableAnswer(t, w) || elsewhere.Load() != 0 || !logs.warned(tc.msg, tc.cause) {
				t.Errorf("%s: token = %d %v %s after %d requests elsewhere, logged %+v; want the 503 to retry in 30s, "+
					"none elsewhere and %q", name, w.Code, w.Header(), w.Body, elsewhere.Load(), logs.logged(), tc.msg)
			}
		})
	}
}

// TestFacadeServeTokenPassesTheContext discovers, relays and warns of an oversized
// answer under the context of the request.
func TestFacadeServeTokenPassesTheContext(t *testing.T) {
	idp := newFakeIDP(t)
	idp.answer = func(w http.ResponseWriter, _ *http.Request) {
		writeBody(t, w, string(make([]byte, mib+1)))
	}
	var sends atomic.Int32
	logs := &logCapture{}
	cfg := facadeConfig(idp)
	cfg.HTTPClient.Transport, cfg.ErrorLog = markCounting(&sends, cfg.HTTPClient.Transport), slog.New(logs)
	r := tokenRequest(t, codeExchange().Encode(), oauthwire.FormContentType).WithContext(marked(t))
	w := serve(http.HandlerFunc(testFacade(t, cfg).serveToken), r)
	if got := logs.logged(); w.Code != http.StatusServiceUnavailable || sends.Load() != 2 ||
		len(got) != 1 || !got[0].inMarked || !errors.Is(got[0].err, errBodyTooLarge) {
		t.Fatalf("token = %d after %d marked requests, logged %+v; want 503 after the discovery and the relay, "+
			"warned of errBodyTooLarge under the request's context", w.Code, sends.Load(), got)
	}
}

// onTokenPost answers the token request of cfg with rt and fails tb when another comes;
// it sends every other request through the transport cfg had.
func onTokenPost(tb testing.TB, cfg *Config, rt roundTripFunc) {
	tb.Helper()
	routes, asked := cfg.HTTPClient.Transport, false
	cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			return routes.RoundTrip(r)
		}
		if asked {
			tb.Error("token request sent again, want it sent once")
		}
		asked = true
		return rt(r)
	})}
}

// TestFacadeServeTokenStalls stalls the upstream token endpoint: the relay
// gives up after exactly FetchTimeout, or at once when the client leaves.
func TestFacadeServeTokenStalls(t *testing.T) {
	for name, tc := range map[string]struct {
		want  time.Duration
		leave bool
	}{"timeout": {want: wantFetchTimeout}, "client gone": {leave: true}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				cfg := facadeConfig(newFakeIDP(t))
				onTokenPost(t, cfg, func(r *http.Request) (*http.Response, error) {
					if tc.leave {
						cancel()
					}
					return stall(r)
				})
				f := testFacade(t, cfg)
				r := tokenRequest(t, codeExchange().Encode(), oauthwire.FormContentType).WithContext(ctx)
				start := time.Now()
				w := serve(http.HandlerFunc(f.serveToken), r)
				if elapsed := time.Since(start); !unavailableAnswer(t, w) || elapsed != tc.want {
					t.Fatalf("token = %d %v %s after %v, want the 503 to retry in 30s after %v", w.Code, w.Header(),
						w.Body, elapsed, tc.want)
				}
			})
		})
	}
}

var errClientLeft = errors.New("test: client left")

// TestFacadeServeTokenCanceledByClient logs at debug a relay that failed because its
// client left, and at warn one the upstream failed, also after the client left, or
// canceled while the client stayed, each in a context that does not end.
func TestFacadeServeTokenCanceledByClient(t *testing.T) {
	for name, tc := range map[string]struct {
		leave error
		cause error
		level slog.Level
	}{
		"client left with a cause":     {leave: errClientLeft, cause: errClientLeft, level: slog.LevelDebug},
		"client left, cause dropped":   {leave: errClientLeft, cause: context.Canceled, level: slog.LevelDebug},
		"upstream failed, client left": {leave: context.Canceled, cause: errUpstream, level: slog.LevelWarn},
		"upstream canceled":            {cause: context.Canceled, level: slog.LevelWarn},
	} {
		ctx, cancel := context.WithCancelCause(marked(t))
		var logs logCapture
		cfg := facadeConfig(newFakeIDP(t))
		cfg.ErrorLog = slog.New(&logs)
		onTokenPost(t, cfg, func(*http.Request) (*http.Response, error) {
			if tc.leave != nil {
				cancel(tc.leave)
			}
			return nil, tc.cause
		})
		r := tokenRequest(t, refreshGrant().Encode(), oauthwire.FormContentType).WithContext(ctx)
		w := serve(http.HandlerFunc(testFacade(t, cfg).serveToken), r)
		cancel(nil)
		got := logs.logged()
		if !unavailableAnswer(t, w) || len(got) != 1 || got[0].level != tc.level || !got[0].inMarked ||
			got[0].msg != "authware: token relay failed" || !errors.Is(got[0].err, tc.cause) {
			t.Errorf("%s: token = %d %v %s, logged %+v; want the 503 to retry in 30s and one token relay record at "+
				"%v of %v in a marked context that has not ended", name, w.Code, w.Header(), w.Body, got, tc.level,
				tc.cause)
		}
	}
}

// TestFacadeServeTokenPastDeadline warns of a relay whose request passed its
// deadline, which is no cancellation.
func TestFacadeServeTokenPastDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var logs logCapture
		cfg := facadeConfig(newFakeIDP(t))
		cfg.ErrorLog = slog.New(&logs)
		onTokenPost(t, cfg, stall)
		r := tokenRequest(t, refreshGrant().Encode(), oauthwire.FormContentType).WithContext(ctx)
		w := serve(http.HandlerFunc(testFacade(t, cfg).serveToken), r)
		if !unavailableAnswer(t, w) || !logs.warned("authware: token relay failed", context.DeadlineExceeded) {
			t.Fatalf("token past its deadline = %d %v %s, logged %+v; want the 503 to retry in 30s and the relay "+
				"warned of %v", w.Code, w.Header(), w.Body, logs.logged(), context.DeadlineExceeded)
		}
	})
}

func TestValidVerifier(t *testing.T) {
	for v, want := range map[string]bool{
		strings.Repeat(verifierLetter, minVerifier):                                true,
		strings.Repeat(verifierAlphabet, maxVerifier/len(verifierAlphabet)) + "ab": true,
		strings.Repeat(verifierLetter, maxVerifier+1):                              false,
		strings.Repeat(verifierLetter, minVerifier-1):                              false,
		strings.Repeat(verifierLetter, minVerifier-1) + "+":                        false,
		"%" + strings.Repeat(verifierLetter, minVerifier-1):                        false,
		strings.Repeat(verifierLetter, minVerifier-1) + "ł":                        false,
	} {
		if got := validVerifier(v); got != want {
			t.Errorf("validVerifier(%q) = %v, want %v", v, got, want)
		}
	}
}

// writeRecorder passes each write to its ResponseWriter and keeps the failures.
type writeRecorder struct {
	http.ResponseWriter

	failed []error
}

func (w *writeRecorder) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	if err != nil {
		w.failed = append(w.failed, err)
		return n, fmt.Errorf("write response: %w", err)
	}
	return n, nil
}

// TestWriteUpstreamAnswerNoContentOverHTTP2 relays a 204 through an HTTP/2 server,
// which refuses any write after a 204: the client gets the 204 and no write fails.
func TestWriteUpstreamAnswerNoContentOverHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := writeRecorder{ResponseWriter: w}
		writeUpstreamAnswer(&rec, oauthwire.Answer{Header: http.Header{}, Status: http.StatusNoContent})
		if r.ProtoMajor != 2 || rec.failed != nil {
			t.Errorf("relay of 204 over HTTP/%d: writes failed with %v; want HTTP/2 and none", r.ProtoMajor,
				rec.failed)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext(%s) = %v, want nil", srv.URL, err)
	}
	ans, err := oauthwire.Send(srv.Client(), req, errBodyTooLarge)
	if err != nil || ans.Status != http.StatusNoContent {
		t.Errorf("relay of 204 = %d, %v; want 204", ans.Status, err)
	}
}

// TestFacadePost returns the zero answer beside the failure to send a request, beside a
// status it refuses and beside a 204 with a body.
func TestFacadePost(t *testing.T) {
	for _, tc := range []struct {
		upstream roundTripFunc
		want     error
		text     string
	}{
		{func(*http.Request) (*http.Response, error) { return nil, errUpstream }, errUpstream,
			`send request: Post "` + testIDPToken + `": test: upstream failed`},
		{answerWith(http.StatusInternalServerError, ""), errUpstreamStatus,
			"upstream answered neither 2xx nor 4xx: status 500"},
		{answerWith(http.StatusNoContent, "0"), errBodyNotAllowed, "upstream answered 204 with a body"},
	} {
		cfg := facadeConfig(newFakeIDP(t))
		onTokenPost(t, cfg, tc.upstream)
		f := testFacade(t, cfg)
		up, err := f.endpoints(t.Context())
		if err != nil {
			t.Fatalf("endpoints = %v, want the upstream endpoints", err)
		}
		if ans, err := f.post(t.Context(), up.tokenURL, url.Values{}); !reflect.ValueOf(ans).IsZero() ||
			err == nil || !errors.Is(err, tc.want) || err.Error() != tc.text {
			t.Errorf("post = %+v, %v; want the zero answer, %s", ans, err, tc.text)
		}
	}
}

// verifierPattern matches a PKCE code verifier of 43 to 128 unreserved
// characters.
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// acceptedTokenForm is the oracle of the relay: it returns the form the
// provider must receive for body, else the OAuth error code of the refusal,
// the grant checked before the redirect_uri and the scope.
func acceptedTokenForm(body string) (want url.Values, code string) {
	in, code := tokenGrant(body)
	if code != "" {
		return nil, code
	}
	if in.Has("redirect_uri") && !referenceRedirectURI(in.Get("redirect_uri")) {
		return nil, codeInvalidRequest
	}
	want = url.Values{formClientID: {testFacadeClient}, oauthwire.ParamClientSecret: {testFacadeSecret},
		oauthwire.ParamResource: {testUpstreamRes}}
	for _, k := range []string{"grant_type", "code", "redirect_uri", "code_verifier", "refresh_token"} {
		if v, ok := in[k]; ok {
			want[k] = v
		}
	}
	if in.Has("scope") {
		scope, ok := referenceUpstreamScope(nil, spaceFields(in.Get("scope")))
		if !ok {
			return nil, testInvalidScope
		}
		want.Set("scope", scope)
	}
	return want, ""
}

// unsupportedGrant is the OAuth error code of a grant the facade does not relay.
const unsupportedGrant = "unsupported_grant_type"

// tokenGrant decodes body, a form of unique parameters at most maxFormBytes
// long carrying a refresh grant or a code grant with a valid verifier, or
// returns the OAuth error code of its refusal.
func tokenGrant(body string) (in url.Values, code string) {
	in, err := url.ParseQuery(body)
	if err != nil || len(body) > maxFormBytes {
		return nil, codeInvalidRequest
	}
	for _, v := range in {
		if len(v) != 1 {
			return nil, codeInvalidRequest
		}
	}
	switch in.Get("grant_type") {
	case "authorization_code":
		if !verifierPattern.MatchString(in.Get("code_verifier")) {
			return nil, codeInvalidRequest
		}
	case "refresh_token":
	default:
		return nil, unsupportedGrant
	}
	return in, ""
}

// The longest PKCE verifier, letters of its alphabet, the last informational, success,
// redirect and client error statuses and the largest token request form.
const (
	maxVerifier       = 128
	verifierLetter    = "a"
	verifierAlphabet  = "Z9-._~"
	lastInformational = 199
	lastSuccess       = 299
	lastRedirect      = 399
	lastClientError   = 499
	maxFormBytes      = 64 * kib
)

// addTokenSeeds seeds f with token requests: each grant, with what a client can smuggle
// beside it, the refused ones and one with each form of redirect_uri.
func addTokenSeeds(f *testing.F) {
	f.Helper()
	for _, seed := range []string{
		codeExchange().Encode(),
		with(with(codeExchange(), oauthwire.ParamClientID, "dcr-id"), oauthwire.ParamScope, testScopeMemory).Encode(),
		codeExchange().Encode() + "&" + smuggled().Encode(),
		refreshGrant().Encode() + "&" + smuggled().Encode(),
		"grant_type=refresh_token&refresh_token=r&scope=memory+openid&resource=x",
		"grant_type=refresh_token&refresh_token=r&scope=memory%3Aread+api%3A%2F%2Fmemory-app%2Fx",
		"grant_type=refresh_token&refresh_token=r&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default",
		"grant_type=refresh_token&refresh_token=r&scope=urn%3Aother",
		"grant_type=refresh_token&refresh_token=r&scope=memory%0AMail.Read",
		"grant_type=refresh_token&refresh_token=r&scope=api%3A%2F%2Fmemory-app%2F%22",
		"grant%5Ftype=client_credentials&grant_type=authorization_code",
		"grant_type=refresh_token&refresh_token=r&client%5Fid=evil&client%5Fsecret=evil",
		"grant_type=refresh_token&refresh_token=%zz",
		"grant_type=refresh_token&refresh_token=r&redirect_uri=not%20a%20uri",
		"grant_type=refresh_token&refresh_token=r&scope=memory%2Bx%2Cy",
		"grant_type=+refresh_token+&refresh_token=r",
		"grant_type=password&redirect_uri=http%3A%2F%2Fevil.example%2Fcb",
		"grant_type=client_credentials&scope=urn%3Aother",
		"grant_type=refresh_token&scope=&code_verifier=x",
		without(codeExchange(), oauthwire.ParamGrantType).Encode(),
		without(refreshGrant(), oauthwire.ParamGrantType).Encode(),
		with(codeExchange(), oauthwire.ParamGrantType, "Authorization_Code").Encode(),
		with(codeExchange(), paramCodeVerifier, " "+codeExchange().Get(paramCodeVerifier)+" ").Encode(),
		without(with(codeExchange(), paramCodeVerifier, strings.Repeat(verifierLetter, maxVerifier)),
			paramRedirectURI).Encode(),
		"",
	} {
		f.Add(seed)
	}
	for _, redirect := range redirectCases() {
		f.Add(with(codeExchange(), paramRedirectURI, redirect.uri).Encode())
	}
}

// FuzzFacadeServeToken relays arbitrary form bodies and logs none: a body is forwarded
// exactly when the oracle accepts it, as the form the oracle builds.
func FuzzFacadeServeToken(f *testing.F) {
	addTokenSeeds(f)
	f.Fuzz(func(t *testing.T, body string) {
		idp := newFakeIDP(t)
		cfg := silent(t, facadeConfig(idp))
		cfg.OAuth.Facade.UpstreamResource = testUpstreamRes
		w := postToken(t, testFacade(t, cfg), body, oauthwire.FormContentType)
		want, code := acceptedTokenForm(body)
		got := idp.received()
		switch {
		case code != "" && (w.Code != http.StatusBadRequest || len(got) != 0 || oauthErrorCode(t, w) != code):
			t.Fatalf("token(%q) = %d %s, provider received %v; want 400 %s and nothing relayed", body, w.Code,
				w.Body, got, code)
		case code == "" && (w.Code != http.StatusOK || len(got) != 1 ||
			!maps.EqualFunc(got[0].form, want, slices.Equal)):
			t.Fatalf("token(%q) = %d, provider received %v; want 200 and the one form %v", body, w.Code, got, want)
		}
	})
}

// relayFailure is the oracle of the token relay: the cause the facade warns of
// for an upstream answer of status and body, or nil when it relays the answer.
func relayFailure(status int, body string) error {
	success := status >= http.StatusOK && status <= lastSuccess
	clientError := status >= http.StatusBadRequest && status <= lastClientError
	switch {
	case len(body) > mib:
		return errBodyTooLarge
	case !success && !clientError:
		return errUpstreamStatus
	case status == http.StatusNoContent && body != "":
		return errBodyNotAllowed
	}
	return nil
}

// FuzzFacadeServeTokenUpstreamAnswer draws a grant and the status, body and presence of
// the headers of its answer, asked for once: one the oracle accepts is relayed uncached
// with its type and challenges alone; any other gives a 503 and a warning of its cause.
func FuzzFacadeServeTokenUpstreamAnswer(f *testing.F) {
	for _, status := range []int{
		0, http.StatusContinue - 1, http.StatusSwitchingProtocols, lastInformational, http.StatusOK,
		http.StatusNoContent, lastSuccess, http.StatusMultipleChoices, lastRedirect, http.StatusBadRequest,
		http.StatusUnauthorized, http.StatusTooManyRequests, lastClientError, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout,
	} {
		for _, body := range []string{testTokenReply + "\n", ""} {
			f.Add(status, body, true, true)
			f.Add(status, body, true, false)
			f.Add(status, body, false, true)
			f.Add(status, body, false, false)
		}
	}
	challenges := []string{testRealm, testRealm + "="}
	const answered = "application/json;charset=UTF-8"
	received := http.Header{headerContentType: {answered}, "Www-Authenticate": challenges,
		"Set-Cookie": {"upstream=1"}, "Cache-Control": {"max-age=3600"}, "Retry-After": {"120"}}
	uncached := http.Header{headerContentType: nil, "Cache-Control": {"no-store"}, headerPragma: {"no-cache"}}
	relayed := uncached.Clone()
	relayed[headerContentType], relayed["Www-Authenticate"] = []string{answered}, challenges
	headers := map[bool][2]http.Header{true: {received, relayed}, false: {{}, uncached}}
	grants := map[bool]url.Values{true: codeExchange(), false: refreshGrant()}
	f.Fuzz(func(t *testing.T, status int, body string, described, exchange bool) {
		sent, want := headers[described][0].Clone(), headers[described][1]
		var logs logCapture
		cfg := facadeConfig(newFakeIDP(t))
		cfg.ErrorLog = slog.New(&logs)
		onTokenPost(t, cfg, func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: sent, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		w := postToken(t, testFacade(t, cfg), grants[exchange].Encode(), oauthwire.FormContentType)
		if cause := relayFailure(status, body); cause != nil {
			if !unavailableAnswer(t, w) || !logs.warned("authware: token relay failed", cause) {
				t.Fatalf("upstream %d with %d bytes = %d %v %s, logged %+v; want the 503 to retry in 30s and the "+
					"relay warned of %v", status, len(body), w.Code, w.Header(), w.Body, logs.logged(), cause)
			}
			return
		}
		if w.Code != status || w.Body.String() != body || !maps.EqualFunc(w.Header(), want, slices.Equal) ||
			len(logs.logged()) != 0 {
			t.Fatalf("upstream %d %q = %d %q %v, logged %+v; want its status and body relayed under %v, nothing "+
				"logged", status, body, w.Code, w.Body, w.Header(), logs.logged(), want)
		}
	})
}
