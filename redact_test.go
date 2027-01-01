package authware

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/netguard"
)

const leaked = "TOPSECRET"

// headerValuer logs as a group holding an Authorization attribute.
type headerValuer struct{}

// LogValue returns a group carrying a bearer token and a path.
func (headerValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String(headerAuthorization, "Bearer "+leaked), slog.String("path", "/x"))
}

// nestedValuer resolves to another LogValuer.
type nestedValuer struct{}

func (nestedValuer) LogValue() slog.Value { return slog.AnyValue(headerValuer{}) }

// The message, keys and header names the redactor tests log.
const (
	logMessage   = "m"
	logKey       = "v"
	logRequest   = "req"
	headerCookie = "Cookie"
	headerID     = "X-Id"
)

// redactedLog returns what log writes through a redactor, without the credential it
// logs, and leaves nothing of it on the logger for the next record.
func redactedLog(t *testing.T, log func(*slog.Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(NewRedactor(slog.NewTextHandler(&buf, nil), SensitiveHeaders()...))
	log(logger)
	out := buf.String()
	if strings.Contains(out, leaked) {
		t.Fatalf("log = %s, want no %s in it", out, leaked)
	}
	logger.Info("next")
	if next := strings.TrimPrefix(buf.String(), out); !strings.HasSuffix(next, "level=INFO msg=next\n") {
		t.Fatalf("next record of the logger = %s, want no attribute", next)
	}
	return out
}

// TestNewRedactor logs a credential under every sensitive name, in either
// case, at every depth, and values that carry one: each logs masked.
func TestNewRedactor(t *testing.T) {
	header := http.Header{headerCookie: {leaked}}
	cases := map[string]func(*slog.Logger){
		"nested": func(l *slog.Logger) {
			l.Info(logMessage, slog.Group("g", slog.Any(logRequest, nestedValuer{}), slog.Any("h", header)))
		},
		"with attrs": func(l *slog.Logger) {
			l.With(slog.Any(logRequest, headerValuer{}), slog.Any("h", header)).Info(logMessage)
		},
	}
	n := slog.Int("n", 1)
	for _, name := range SensitiveHeaders() {
		for _, key := range []string{name, strings.ToLower(name)} {
			attr := slog.String(key, leaked)
			cases[key+" top level"] = func(l *slog.Logger) { l.Info(logMessage, n, attr) }
			cases[key+" list"] = func(l *slog.Logger) { l.Info(logMessage, slog.Any(key, []string{leaked})) }
			cases[key+" group"] = func(l *slog.Logger) { l.Info(logMessage, slog.Group(logRequest, n, attr)) }
			cases[key+" of a group"] = func(l *slog.Logger) {
				l.Info(logMessage, slog.Group(key, slog.String("s", leaked)))
			}
			cases[key+" with group"] = func(l *slog.Logger) { l.WithGroup("g").Info(logMessage, attr) }
			cases[key+" group then attrs"] = func(l *slog.Logger) { l.WithGroup("g").With(n, attr).Info(logMessage) }
		}
	}
	for name, log := range cases {
		t.Run(name, func(t *testing.T) {
			if out := redactedLog(t, log); !strings.Contains(out, redactedValue) {
				t.Fatalf("log = %s, want %s in it", out, redactedValue)
			}
		})
	}
}

// TestNewRedactorPassesTheContext asks the inner handler about the context and the
// level of each record, and hands it that context.
func TestNewRedactorPassesTheContext(t *testing.T) {
	inner := &logCapture{onlyMarked: true}
	logger := slog.New(NewRedactor(inner))
	logger.InfoContext(marked(t), logMessage)
	logger.InfoContext(t.Context(), logMessage)
	logger.ErrorContext(marked(t), logMessage)
	if got := inner.logged(); len(got) != 1 || !got[0].inMarked {
		t.Fatalf("records = %+v, want the info one logged under the marked context", got)
	}
}

// TestNewRedactorCopiesTheKeys masks the names it was given, in a logger made from it
// too, even after the caller reuses their slice, for several goroutines at once.
func TestNewRedactorCopiesTheKeys(t *testing.T) {
	var out strings.Builder
	keys := []string{"tenant_key"}
	logger := slog.New(NewRedactor(slog.NewTextHandler(&out, nil), keys...))
	keys[0] = "other_key"
	attr := slog.String("tenant_key", leaked)
	logger = logger.With(attr).WithGroup("g")
	header := slog.Any("h", http.Header{"Tenant_key": {leaked}})
	atOnce(func() { logger.Info(logMessage, attr, header) })
	if strings.Contains(out.String(), leaked) ||
		strings.Count(out.String(), "tenant_key="+redactedValue) != 2*callers {
		t.Fatalf("log after the caller reused its keys = %s, want tenant_key masked in each record", out.String())
	}
}

// TestNewRedactorValues logs every value that can carry credentials under a
// key that is not sensitive: each renders without them.
func TestNewRedactorValues(t *testing.T) {
	const account, path = "Svc-of-a-name-past-the-64-bytes-that-a-cut-might-keep-of-a-text=",
		"/T-of-a-path-past-the-64-bytes-that-a-cut-might-keep-of-a-text/"
	secretURL := &url.URL{
		Scheme: netguard.SchemeHTTPS, User: url.UserPassword(account, leaked), Host: "idp.example", Path: path,
	}
	header := http.Header{headerAuthorization: {"Bearer " + leaked}, headerID: {"7"}}
	queryURL, err := url.Parse("https://api.example/cb?code=" + leaked + "&access%5Ftoken=" + leaked +
		"&Client_Secret=c=" + leaked + "&x-api-key=" + leaked + "&state=s&%zz=v&&k")
	if err != nil {
		t.Fatalf("Parse(query URL) = %v, want nil", err)
	}
	queryReq := newReq(t, http.MethodGet, "https://api.example/cb?id_token="+leaked+"&code_verifier="+leaked+
		"&password="+leaked+"&api_key="+leaked+"&client_assertion="+leaked+"&x=1", http.NoBody)
	req := newReq(t, http.MethodPost, "https://"+account+":"+leaked+"@api.example"+path, http.NoBody)
	req.Header = header.Clone()
	resp := &http.Response{StatusCode: http.StatusTeapot, Header: http.Header{"Set-Cookie": {leaked}}, Request: req}
	for name, tc := range map[string]struct {
		value any
		want  string
	}{
		"header":     {header, `v="map[Authorization:[***] X-Id:[7]]"`},
		"header ref": {&header, `v="map[Authorization:[***] X-Id:[7]]"`},
		"map": {map[string][]string{headerCookie: {leaked}, "cookie": {leaked}, "location": {"/cb?code=" + leaked}},
			`v="map[Cookie:[***] cookie:[***] location:[/cb?code=***]]"`},
		"url":          {secretURL, `v="https://` + account + ":xxxxx@idp.example" + path + `"`},
		"url value":    {*secretURL, `v="https://` + account + ":xxxxx@idp.example" + path + `"`},
		"userinfo":     {secretURL.User, `v="` + account + `:xxxxx"`},
		"user no pass": {url.User(account), `v="` + account + "\"\n"},
		"empty pass":   {url.UserPassword("bob@corp:x", ""), "v=bob%40corp%3Ax:xxxxx\n"},
		"pass no user": {url.URL{Scheme: netguard.SchemeHTTPS, User: url.UserPassword("", leaked), Host: "idp.example"},
			"v=https://:xxxxx@idp.example\n"},
		"url query": {queryURL,
			`v="https://api.example/cb?code=***&access%5Ftoken=***&Client_Secret=***&x-api-key=***&state=s&%zz=v&&k"`},
		"values": {url.Values{"client_secret": {leaked}, "refresh_token": {leaked, leaked}, "s": {"1"}},
			`v="map[client_secret:[***] refresh_token:[*** ***] s:[1]]"`},
		"url values": {queryURL.Query(),
			`v="map[Client_Secret:[***] access_token:[***] code:[***] k:[] state:[s] x-api-key:[***]]"`},
		"request values": {queryReq.URL.Query(), `v="map[api_key:[***] client_assertion:[***] code_verifier:[***] ` +
			`id_token:[***] password:[***] x:[1]]"`},
		"request query": {queryReq, `v.url="https://api.example/cb?id_token=***&code_verifier=***&password=***` +
			`&api_key=***&client_assertion=***&x=1"`},
		"request":     {req, `v.method=POST v.url="https://` + account + ":xxxxx@api.example" + path + `"`},
		"request hdr": {req, `v.header="map[Authorization:[***] X-Id:[7]]"`},
		"response": {resp, `v.status=418 v.url="https://` + account + ":xxxxx@api.example" + path +
			`" v.header=map[Set-Cookie:[***]]`},
		"bare response": {&http.Response{StatusCode: http.StatusNoContent}, "v.status=204 v.header=map[]"},
		"valuer":        {headerValuer{}, "v.Authorization=*** v.path=/x"},
		"numbers":       {[]int{7, 8}, `v="[7 8]"`},
	} {
		out := redactedLog(t, func(l *slog.Logger) { l.Info(logMessage, slog.Any(logKey, tc.value)) })
		if !strings.Contains(out, tc.want) || strings.Contains(out, leaked) {
			t.Errorf("%s: log = %s, want %q in it and no secret", name, out, tc.want)
		}
	}
}

// TestNewRedactorMasksCopies leaves in what the caller logged the credentials it held.
func TestNewRedactorMasksCopies(t *testing.T) {
	header := func() http.Header { return http.Header{headerCookie: {leaked}, "Location": {"/cb?code=" + leaked}} }
	values, pointed, params := header(), header(), url.Values{paramCode: {leaked}}
	link := &url.URL{RawQuery: "code=" + leaked, Fragment: "code=" + leaked}
	req, resp := &http.Request{URL: link, Header: header()}, &http.Response{Header: header()}
	attrs, group := []slog.Attr{slog.String("cookie", leaked)}, []slog.Attr{slog.String("cookie", leaked)}
	held := func() string {
		return fmt.Sprint(values, pointed, params, link, req.Header, resp.Header, attrs, group)
	}
	before := held()
	redactedLog(t, func(l *slog.Logger) {
		grouped := slog.Attr{Key: logRequest, Value: slog.GroupValue(group...)}
		slog.New(l.Handler().WithAttrs(attrs)).Info(logMessage, slog.Any("a", values), slog.Any("b", &pointed),
			slog.Any("c", map[string][]string(values)), slog.Any("d", params), slog.Any("e", link), slog.Any("f", req),
			slog.Any("g", resp), grouped)
	})
	if after := held(); after != before {
		t.Fatalf("values after the log = %s, want as before %s", after, before)
	}
}

// TestNewRedactorSeveralValues masks each attribute of a record and of a logger,
// whatever comes before it, and renders the nil values as they are.
func TestNewRedactorSeveralValues(t *testing.T) {
	attrs := []any{
		slog.String("cookie", leaked), slog.Any(logKey, headerValuer{}),
		slog.Any("h", http.Header{headerAuthorization: {leaked}}), slog.Any("a", (*url.URL)(nil)),
		slog.Any("b", (*http.Request)(nil)), slog.Any("c", (*http.Response)(nil)),
		slog.Any("d", (*http.Header)(nil)), slog.Any("e", (*url.Userinfo)(nil)), slog.String("cookie", leaked),
	}
	const want = `cookie=*** v.Authorization=*** v.path=/x h=map[Authorization:[***]] a="" b=<nil> c=<nil> d=<nil> ` +
		`e="" cookie=***`
	for name, log := range map[string]func(*slog.Logger){
		"record": func(l *slog.Logger) { l.Info(logMessage, attrs...) },
		"logger": func(l *slog.Logger) { l.With(attrs...).Info(logMessage) },
	} {
		if out := redactedLog(t, log); !strings.Contains(out, want) {
			t.Errorf("log of the attributes of a %s = %s, want %s", name, out, want)
		}
	}
}

// TestNewRedactorLocations logs a URL with credentials in its fragment and a redirect
// whose URL-valued headers carry them, one in the query of a fragment: each renders
// without them, and a header that carries no URL as it is.
func TestNewRedactorLocations(t *testing.T) {
	fragmentURL, err := url.Parse("https://u:" + leaked + "@app.example/cb?state=s#access_token=a%26" + leaked +
		"&id_token=" + leaked + "&token_type=Bearer")
	if err != nil {
		t.Fatalf("Parse(fragment URL) = %v, want nil", err)
	}
	redirect := &http.Response{StatusCode: http.StatusFound, Header: http.Header{
		"Location":         {"https://app.example/cb?code=" + leaked + "&state=s", "http://bad host/?code=" + leaked},
		"Content-Location": {"/x#access_token=" + leaked, "/#/a?b?access_token=" + leaked + "&c=1"},
		"Referer":          {"https://u:" + leaked + "@r.example/?password=" + leaked},
	}}
	for name, tc := range map[string]struct {
		log  func(*slog.Logger)
		want string
	}{
		"url fragment": {func(l *slog.Logger) { l.Info(logMessage, slog.Any(logKey, fragmentURL)) },
			`v="https://u:xxxxx@app.example/cb?state=s#access_token=***&id_token=***&token_type=Bearer"`},
		"redirect": {func(l *slog.Logger) { l.Info(logMessage, slog.Any(logKey, redirect)) },
			`v.header="map[Content-Location:[/x#access_token=*** /#/a?b?access_token=***&c=1] ` +
				`Location:[https://app.example/cb?code=***&state=s ***] ` +
				`Referer:[https://u:xxxxx@r.example/?password=***]]"`},
		"no location": {func(l *slog.Logger) {
			l.Info(logMessage, slog.Any(logKey, http.Header{headerID: {"?code=7"}}))
		}, `v="map[X-Id:[?code=7]]"`},
	} {
		if out := redactedLog(t, tc.log); !strings.Contains(out, tc.want) {
			t.Errorf("%s: log = %s, want %q in it", name, out, tc.want)
		}
	}
}

// TestNewRedactorNoValue masks no parameter without a value and none whose name does
// not decode, an empty name among those to mask, so any other URL logs as it is
// spelled.
func TestNewRedactorNoValue(t *testing.T) {
	for raw, want := range map[string]string{
		"https://api.example/a%2Fb":              "v=https://api.example/a%2Fb",
		"https://api.example/x#a%2Fb":            "v=https://api.example/x#a%2Fb",
		"https://api.example/x?":                 "v=https://api.example/x?",
		"mailto:ops@example.com":                 "v=mailto:ops@example.com",
		"https://api.example/x?%zz=v":            `v="https://api.example/x?%zz=v"`,
		"https://api.example/x?code&&=" + leaked: `v="https://api.example/x?code&&=***"`,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%s) = %v, want nil", raw, err)
		}
		var out strings.Builder
		slog.New(NewRedactor(slog.NewTextHandler(&out, nil), "code", "")).Info(logMessage, slog.Any(logKey, u))
		if !strings.HasSuffix(out.String(), want+"\n") {
			t.Errorf("log of %s = %s, want %s at its end", raw, &out, want)
		}
	}
}

// TestNewRedactorRecord passes a record through: behind the redactor, a JSON handler
// writes what it writes for the record itself, its groups and attributes included,
// those of a name near a sensitive one among them.
func TestNewRedactorRecord(t *testing.T) {
	name := " Name\x7f past the 64 bytes that a cut might keep of a text\xff="
	var pcs [1]uintptr
	runtime.Callers(1, pcs[:])
	record := slog.NewRecord(time.Unix(testUnix, 1).UTC(), slog.LevelError, name, pcs[0])
	record.AddAttrs(slog.String(name, name))
	for _, other := range near(headerCookie)[2:] {
		record.AddAttrs(slog.String(other, name), slog.Group(name, slog.String(other, name)))
	}
	opts := &slog.HandlerOptions{AddSource: true}
	var got, want bytes.Buffer
	inner := slog.NewJSONHandler(&got, opts)
	for _, h := range []slog.Handler{NewRedactor(inner), slog.NewJSONHandler(&want, opts)} {
		h = h.WithGroup(name).WithAttrs([]slog.Attr{slog.Group(name, slog.Int(name, 1))})
		if err := h.Handle(t.Context(), record); err != nil {
			t.Fatalf("Handle = %v, want nil", err)
		}
	}
	if got.String() != want.String() {
		t.Fatalf("record through the redactor = %q, want %q", got.String(), want.String())
	}
}

// failedWrites fails every write with errWrite.
type failedWrites struct{}

var errWrite = errors.New("test: write failed")

func (failedWrites) Write([]byte) (int, error) { return 0, errWrite }

// TestNewRedactorHandleFails returns the failure of the inner handler.
func TestNewRedactorHandleFails(t *testing.T) {
	h := NewRedactor(slog.NewTextHandler(failedWrites{}, nil))
	if err := h.Handle(t.Context(), slog.Record{}); !errors.Is(err, errWrite) {
		t.Fatalf("Handle = %v, want the failure of the inner handler", err)
	}
}

// TestRedactHeader masks in place, without allocating, every value of the headers named
// in any case, or of SensitiveHeaders when the caller names none, and of no header of a
// near name.
func TestRedactHeader(t *testing.T) {
	const kept = "kept"
	cookies, credentials, others := make([]string, 2), make([]string, 1), []string{kept}
	for authorization, keys := range map[string][]string{redactedValue: {}, "c": {"COOKIE"}} {
		h := http.Header{strings.ToLower(headerCookie): cookies, headerAuthorization: credentials}
		for _, name := range near(headerCookie)[2:] {
			h[name] = others
		}
		assertAllocs(t, 0, func() {
			cookies[0], cookies[1], credentials[0] = "a", "b", "c"
			RedactHeader(h, keys...)
		})
		if !slices.Equal(cookies, []string{redactedValue, redactedValue}) || credentials[0] != authorization ||
			others[0] != kept {
			t.Errorf("RedactHeader(%q) = %q, want both cookies masked, %q for the credentials and the others %s", keys,
				h, authorization, kept)
		}
	}
	if h := RedactHeader(nil); h != nil {
		t.Errorf("RedactHeader(nil) = %v, want nil", h)
	}
}

func BenchmarkRedactHeader(b *testing.B) {
	h := http.Header{headerAuthorization: {"Bearer t"}, headerCookie: {"c"}, "Accept": {"*/*"}}
	if got := RedactHeader(h); got.Get(headerAuthorization) != redactedValue || got.Get("Accept") != "*/*" {
		b.Fatalf("RedactHeader = %v, want Authorization masked and Accept kept", got)
	}
	b.ReportAllocs()
	for b.Loop() {
		RedactHeader(h)
	}
}

// Allocations of the redacted copies: a header of two names, the query of a
// URL, and a request or a response with its URL and header.
const (
	maskedHeaderAllocs  = 3
	maskedQueryAllocs   = 3
	maskedMessageAllocs = 6
)

// TestNewRedactorHandleAllocs passes records to a handler that discards them:
// plain attributes cost nothing, the others their masked copy or rendering.
func TestNewRedactorHandleAllocs(t *testing.T) {
	h := NewRedactor(slog.DiscardHandler, SensitiveHeaders()...)
	link, err := url.Parse("https://api.example/cb?code=" + leaked + "&state=s")
	if err != nil {
		t.Fatalf("Parse(callback URL) = %v, want nil", err)
	}
	upper, err := url.Parse("https://api.example/cb?Code=" + leaked + "&State=s")
	if err != nil {
		t.Fatalf("Parse(upper-case callback URL) = %v, want nil", err)
	}
	for _, tc := range []struct {
		attr   slog.Attr
		allocs float64
	}{
		{slog.String(headerAuthorization, "Bearer t"), 0},
		{slog.String("method", "GET"), 0},
		{slog.Any("header", http.Header{headerAuthorization: {"Bearer t"}, headerID: {"7"}}), maskedHeaderAllocs},
		{slog.Any("url", link), 2},
		{slog.Any("upper_url", upper), 2},
		{slog.Any("query", link.Query()), maskedQueryAllocs},
		{slog.Any("request", &http.Request{Method: http.MethodGet, URL: link, Header: http.Header{headerID: {"7"}}}),
			maskedMessageAllocs},
		{slog.Any("response", &http.Response{StatusCode: http.StatusFound, Header: http.Header{headerID: {"7"}},
			Request: &http.Request{URL: link}}), maskedMessageAllocs},
	} {
		record := slog.NewRecord(time.Time{}, slog.LevelInfo, logRequest, 0)
		record.AddAttrs(tc.attr)
		t.Run(tc.attr.Key, func(t *testing.T) {
			assertAllocs(t, tc.allocs, func() {
				if err := h.Handle(t.Context(), record); err != nil {
					t.Fatalf("Handle = %v, want nil", err)
				}
			})
		})
	}
}

func TestSensitiveHeaders(t *testing.T) {
	want := []string{headerAuthorization, "Proxy-Authorization", headerCookie, "Set-Cookie", "X-Api-Key",
		"X-Auth-Token"}
	s := SensitiveHeaders()
	if !slices.Equal(s, want) {
		t.Fatalf("SensitiveHeaders() = %q, want %q", s, want)
	}
	s[0] = "changed"
	if got := SensitiveHeaders()[0]; got != headerAuthorization {
		t.Fatalf("SensitiveHeaders()[0] = %q after caller write, want %q", got, headerAuthorization)
	}
}

// TestRedactorWithGroup masks in an open group what it masks outside one and, in a
// group of a sensitive name, every attribute at any depth but an empty one, which
// stays out of the record.
func TestRedactorWithGroup(t *testing.T) {
	var buf bytes.Buffer
	h := NewRedactor(slog.NewTextHandler(&buf, nil))
	if got := h.WithGroup(""); got != h {
		t.Fatalf("WithGroup(\"\") = %v, want the receiver %v", got, h)
	}
	slog.New(h.WithGroup("g")).Info(logMessage, slog.String("cookie", leaked), slog.String("user", "u1"))
	slog.New(h.WithGroup("cookie")).With(slog.String("s", leaked)).WithGroup("g").LogAttrs(t.Context(),
		slog.LevelInfo, logMessage, slog.Attr{}, slog.String("", leaked), slog.Any("none", nil))
	for _, want := range []string{" g.cookie=*** g.user=u1\n", " cookie.s=*** \"cookie.g.\"=*** cookie.g.none=***\n"} {
		if out := buf.String(); !strings.Contains(out, want) {
			t.Errorf("log = %s, want%s in it", out, want)
		}
	}
}

func ExampleNewRedactor() {
	noTime := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	logger := slog.New(NewRedactor(slog.NewTextHandler(os.Stdout, noTime)))
	logger.Info("request", slog.String("authorization", "Bearer secret"), slog.String("path", "/api"))
	// Output: level=INFO msg=request authorization=*** path=/api
}

func ExampleRedactHeader() {
	h := http.Header{headerAuthorization: {"Bearer secret"}, "Accept": {"*/*"}}
	fmt.Println(RedactHeader(h))
	// Output: map[Accept:[*/*] Authorization:[***]]
}

func BenchmarkNewRedactor(b *testing.B) {
	var out bytes.Buffer
	log := slog.New(NewRedactor(slog.NewTextHandler(&out, nil), SensitiveHeaders()...))
	record := func() {
		out.Reset()
		log.LogAttrs(b.Context(), slog.LevelInfo, logRequest, slog.String("method", "GET"),
			slog.String(headerAuthorization, "Bearer secret"))
	}
	record()
	if got := out.String(); !strings.HasSuffix(got, " method=GET Authorization=***\n") {
		b.Fatalf("record = %q, want the method and a masked Authorization", got)
	}
	b.ReportAllocs()
	for b.Loop() {
		record()
	}
}
