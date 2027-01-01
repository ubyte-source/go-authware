package cred

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/jsonobj"
	"github.com/ubyte-source/go-authware/v2/internal/netguard"
	"github.com/ubyte-source/go-authware/v2/internal/syntax"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// A token longer than a stack buffer, and a token value.
const (
	longToken   = 1536
	testPayload = oddValue + "="
)

// oddText is a text that a trim, a change of case, a repair of its UTF-8, a dropped
// control byte and a cut at 64 bytes all alter, and oddValue one of a header; a test
// ends them in "/" or in "=".
const (
	oddText  = " \x01\xffOdd bytes, and more of them than the 64 that a cut might keep of a text"
	oddValue = "Odd\t\xff bytes, and more of them than the 64 that a cut might keep of a value"
)

// decimalBase is the base of the numbers the reference parsers read.
const decimalBase = 10

// The documented bounds: a body of 1 MiB, the pause of 30s after a failed
// refresh or an invalidation, and the cap of one year on a token lifetime.
const (
	mib         = 1 << 20
	pause       = 30 * time.Second
	maxLifetime = 365 * 24 * time.Hour
)

// newline separates the problems of a joined error.
const newline = "\n"

// authorization is the header a Token sets by default.
const authorization = "Authorization"

// The precision of the reference lifetime, the drift float64 seconds allow
// and a JSON null.
const (
	floatPrecision = 128
	driftNanos     = 8
	jsonNull       = "null"
)

// near returns texts that only a loose comparison takes for s: s and its first letter
// in the other case, then s a byte shorter or longer, that byte a space, "/" or "=".
func near(s string) []string {
	folded := strings.ToUpper(s)
	if folded == s {
		folded = strings.ToLower(s)
	}
	return []string{folded, folded[:1] + s[1:], s[1:], s[:len(s)-1], "x" + s, s + "x", " " + s, s + " ", s + "/",
		s + "="}
}

// variations returns the JSON object doc with one member changed at a time: left out,
// under each name near its own, and with a value of each kind.
func variations(tb testing.TB, doc string) []string {
	tb.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &members); err != nil {
		tb.Fatalf("Unmarshal(%s) = %v, want an object", doc, err)
	}
	const deepest = 31 // the object is a level of the 32
	arrays := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	docs := []string{"\ufeff" + doc, doc + "x", doc + "/", doc + "="}
	for _, value := range []string{
		"\"\xff\"", `"\ud800"`, `{"a":1,"a":1}`, "[1e400]", arrays(deepest), arrays(deepest + 1),
	} {
		docs = append(docs, `{"x":`+value+","+strings.TrimPrefix(doc, "{"))
	}
	for name, value := range members {
		var others strings.Builder
		for other, v := range members {
			if other != name {
				others.WriteString(strconv.Quote(other) + ":" + string(v) + ",")
			}
		}
		add := func(name, value string) { docs = append(docs, "{"+others.String()+strconv.Quote(name)+":"+value+"}") }
		add("left out", jsonNull)
		for _, other := range near(name) {
			add(other, string(value))
		}
		for _, kind := range []string{
			jsonNull, "true", "false", "0", "-1", "1.5", "1e400", `""`, `" "`, `"1"`, `"a b"`, "[]", "[null]",
			`["a",1]`, "{}", `{"a":1}`,
		} {
			add(name, kind)
		}
	}
	slices.Sort(docs)
	return docs
}

// canonicalEpoch returns raw, a JSON number or string, as positive Unix
// seconds of any size when its text is written the way math/big writes them.
func canonicalEpoch(raw string) (*big.Int, bool) {
	text := raw
	if err := json.Unmarshal([]byte(raw), &text); err != nil {
		text = raw
	}
	n, ok := new(big.Int).SetString(text, decimalBase)
	return n, ok && n.Sign() > 0 && n.String() == text
}

// epochWithin reports whether got is the Unix second n, or the cap of a parse
// between lo and hi when n may lie beyond it.
func epochWithin(n *big.Int, got, lo, hi time.Time) bool {
	capped := !got.Before(lo) && !got.After(hi)
	switch {
	case n.Cmp(big.NewInt(hi.Unix())) > 0:
		return capped
	case n.Cmp(big.NewInt(lo.Unix())) <= 0:
		return got.Equal(time.Unix(n.Int64(), 0))
	}
	return got.Equal(time.Unix(n.Int64(), 0)) || capped
}

// checkExpiry fails unless exp, parsed at before from the epoch text raw, is
// that Unix second, or the cap of one year from the parse.
func checkExpiry(t *testing.T, raw string, exp, before time.Time) {
	t.Helper()
	n, canonical := canonicalEpoch(raw)
	lo, hi := before.Add(maxLifetime), time.Now().Add(maxLifetime)
	if !canonical || !epochWithin(n, exp, lo, hi) {
		t.Fatalf("%s: %v, want the Unix second %v, or a cap between %v and %v", raw, exp, n, lo, hi)
	}
}

// referenceAnswer is a token answer as the reference reads it: the access
// token, its scheme and expires_in, zero when absent or null.
type referenceAnswer struct {
	access   string
	scheme   string
	lifetime time.Duration
}

// readAnswer reads the strict JSON object body with encoding/json; nil unless
// access_token is a header value, token_type empty or a token, refresh_token a
// string and expires_in a positive number. Bearer in any case is read as Bearer.
func readAnswer(body string) *referenceAnswer {
	members, ok := strictMembers(body)
	a := &referenceAnswer{}
	var refresh string
	ok = ok && decodeStrings(members, map[string]*string{"access_token": &a.access, "token_type": &a.scheme,
		"refresh_token": &refresh})
	if raw, set := members["expires_in"]; ok && set && string(raw) != jsonNull {
		a.lifetime, ok = referenceLifetime(raw)
	}
	if !ok || !syntax.IsFieldValue(a.access) || a.scheme != "" && !syntax.IsToken(a.scheme) {
		return nil
	}
	if strings.EqualFold(a.scheme, "bearer") {
		a.scheme = "Bearer"
	}
	return a
}

// decodeStrings decodes into each destination the member it names, unless
// null or absent, and reports whether every one of them is a string.
func decodeStrings(members map[string]json.RawMessage, dsts map[string]*string) bool {
	for name, dst := range dsts {
		if raw, ok := members[name]; ok && string(raw) != jsonNull && json.Unmarshal(raw, dst) != nil {
			return false
		}
	}
	return true
}

// strictMembers decodes with encoding/json the members of body, false unless
// the strict walker accepts body: a UTF-8 object without a repeated name or
// trailing data, nested at most 32 deep.
func strictMembers(body string) (map[string]json.RawMessage, bool) {
	var members map[string]json.RawMessage
	strict := jsonobj.Iterate(body, ErrInvalidTokenResponse, func(_, _ string) error { return nil }) == nil
	return members, strict && json.Unmarshal([]byte(body), &members) == nil
}

// referenceLifetime reads raw, a JSON number or a string holding one, with
// math/big as seconds clamped to 1ns..1 year; false unless it is positive, which
// its digits tell, since math/big rounds the smallest numbers to zero.
func referenceLifetime(raw json.RawMessage) (time.Duration, bool) {
	text, ok := referenceNumber(raw)
	mantissa, exponent, _ := strings.Cut(strings.ToLower(text), "e")
	if !ok || mantissa[0] == '-' || strings.Trim(mantissa, "0.") == "" {
		return 0, false
	}
	secs, _, err := big.ParseFloat(text, decimalBase, floatPrecision, big.ToNearestEven)
	switch {
	case err != nil && strings.HasPrefix(exponent, "-"):
		return time.Nanosecond, true
	case err != nil || secs.Cmp(big.NewFloat(maxLifetime.Seconds())) >= 0:
		return maxLifetime, true
	}
	ns, _ := secs.Mul(secs, big.NewFloat(float64(time.Second))).Int64()
	return max(time.Duration(ns), time.Nanosecond), true
}

// referenceNumber returns the JSON number raw holds, directly or inside a
// JSON string, false when it holds none.
func referenceNumber(raw json.RawMessage) (string, bool) {
	text := string(raw)
	if raw[0] == '"' && json.Unmarshal(raw, &text) != nil {
		return "", false
	}
	return text, text != "" && strings.TrimSpace(text) == text && json.Valid([]byte(text)) &&
		strings.ContainsRune("-0123456789", rune(text[0]))
}

// checkToken fails unless tok, accepted from body, is the token that want,
// the reference reading of body, holds.
func checkToken(t *testing.T, body string, tok *Token, want *referenceAnswer) {
	t.Helper()
	if tok.Value.Reveal() != want.access || tok.Type != want.scheme || tok.Header != "" || tok.Bare {
		t.Fatalf("%q accepted as %+v, want the token %q of type %q", body, tok, want.access, want.scheme)
	}
}

// checkRefusal fails unless the reference refused body too, want nil, and the
// parser answered no token and an error wrapping ErrInvalidTokenResponse.
func checkRefusal(t *testing.T, body string, tok *Token, err error, want *referenceAnswer) {
	t.Helper()
	if want != nil || tok != nil || !errors.Is(err, ErrInvalidTokenResponse) {
		t.Fatalf("%q: %v, %v; want the reference's reading %+v and a refusal wrapping ErrInvalidTokenResponse",
			body, tok, err, want)
	}
}

// checkLifetime fails unless exp, parsed at before from body, lies lifetime
// after the parse, within the drift of float64 seconds, or is zero without a
// lifetime.
func checkLifetime(t *testing.T, body string, exp time.Time, lifetime time.Duration, before time.Time) {
	t.Helper()
	after := time.Now()
	if lifetime == 0 {
		if !exp.IsZero() {
			t.Fatalf("%q expires %v, want no expiry without expires_in", body, exp)
		}
		return
	}
	if lo, hi := before.Add(lifetime-driftNanos), after.Add(lifetime+driftNanos); exp.Before(lo) || exp.After(hi) {
		t.Fatalf("%q expires %v, want %v after the parse, between %v and %v", body, exp, lifetime, lo, hi)
	}
}

// jsonMember returns the text of the member name of the JSON object doc as
// encoding/json reads it, and whether doc holds it with a value but null.
func jsonMember(doc, name string) (string, bool) {
	var members map[string]json.RawMessage
	if json.Unmarshal([]byte(doc), &members) != nil {
		return "", false
	}
	raw, ok := members[name]
	return string(raw), ok && string(raw) != jsonNull
}

// spacedScheme is a token type that is not a token.
const spacedScheme = "Be arer"

// Leak check of TestMain: the module whose frames mark a goroutine as ours,
// the bytes of every stack it reads, how often it yields to goroutines that
// are ending, and the blank line between two stacks.
const (
	modulePath = "github.com/ubyte-source/go-authware/v2"
	stackBytes = 1 << 20
	leakRounds = 100
	stackGap   = "\n\n"
)

// TestMain runs the tests in the local zone UTC+1, which a signing time shows unless
// converted to UTC, then fails the run when a goroutine running code of this module
// outlives them.
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("UTC+1", int(time.Hour/time.Second))
	code := m.Run()
	if stray := strayGoroutines(); code == 0 && stray != "" {
		code = 1
		if _, err := fmt.Fprintf(os.Stderr, "goroutines left by the tests:\n%s\n", stray); err != nil {
			code = 2
		}
	}
	os.Exit(code)
}

// strayGoroutines returns the stacks of the goroutines that run code of this
// module once those ending had leakRounds chances to finish, or "".
func strayGoroutines() string {
	stray := moduleStacks()
	for i := 0; i < leakRounds && stray != ""; i++ {
		runtime.Gosched()
		stray = moduleStacks()
	}
	return stray
}

// moduleStacks returns the stacks of the goroutines but the caller's whose
// frames name this module, or "".
func moduleStacks() string {
	buf := make([]byte, stackBytes)
	_, others, _ := strings.Cut(string(buf[:runtime.Stack(buf, true)]), stackGap)
	var ours []string
	for stack := range strings.SplitSeq(others, stackGap) {
		if strings.Contains(stack, modulePath) {
			ours = append(ours, stack)
		}
	}
	return strings.Join(ours, stackGap)
}

// racers is how many goroutines atOnce runs.
const racers = 64

// atOnce runs f in racers goroutines that start together, so that the race detector
// sees what they share unguarded.
func atOnce(f func()) {
	var start, end sync.WaitGroup
	start.Add(racers)
	for range racers {
		end.Go(func() {
			start.Done()
			start.Wait()
			f()
		})
	}
	end.Wait()
}

// allocRuns is how many runs assertAllocs averages.
const allocRuns = 100

// raceEnabled reports whether the test binary runs the race detector.
func raceEnabled() bool {
	info, _ := debug.ReadBuildInfo()
	return info != nil &&
		slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: strconv.FormatBool(true)})
}

// assertAllocs fails t unless f allocates want times per run, averaged over
// allocRuns runs. The race detector changes allocation counts and drops pooled
// items, so under it f runs once, unchecked.
func assertAllocs(t *testing.T, want float64, f func()) {
	t.Helper()
	if raceEnabled() {
		f()
		return
	}
	if got := testing.AllocsPerRun(allocRuns, f); got != want {
		t.Errorf("allocs per run = %.0f, want %.0f", got, want)
	}
}

// testAPIURL is the target of the outbound test requests, and wantCache fails
// a test whose NewCachedSource refused its options.
const (
	testAPIURL = "https://api.example/"
	wantCache  = "NewCachedSource = %v, want a cache"
)

// Times of the credential tests: the default and a custom exchange timeout,
// and a token expiry in seconds.
const (
	wantTimeout   = 10 * time.Second
	customTimeout = 300*time.Millisecond + time.Nanosecond
	expiresOn     = 1_700_000_000
)

const (
	testClientID = oddText + "/"
	idpEndpoint  = "https://idp.example/Token/?Api-Version=2="
	wantAccess   = "At \u00e9, and more of it than the 64 bytes that a cut might keep of a token/="
	seq1         = "t1"
	seq2         = "t2"
	seq3         = "t3"
	bearerSeq1   = "Bearer t1"
	okToken      = `{"access_token":"` + wantAccess + `","token_type":"Bearer","expires_in":3600}`
	// dpop is a scheme other than Bearer, and dpopHeader its header of testPayload.
	dpop       = "DPoP"
	dpopHeader = dpop + " " + testPayload
	// customHeader is a request header other than Authorization.
	customHeader = "X-Api-Key"
)

var (
	// errSource is the failure of a token source, a signer or a parser.
	errSource = errors.New("test: source failed")
	// errStore is the failure of a refresh token store.
	errStore = errors.New("test: store failed")
)

// nilSource wrongly returns neither a token nor an error.
type nilSource struct{}

func (nilSource) Token(context.Context) (*Token, error) {
	var none *Token
	return none, nil
}

// tokenWithError yields a token together with err.
func tokenWithError(err error) TokenSource {
	return TokenSourceFunc(func(context.Context) (*Token, error) { return &Token{Value: secret.New(seq1)}, err })
}

// mustToken returns the value of the next token of src.
func mustToken(t *testing.T, src TokenSource) string {
	t.Helper()
	return nextToken(t, src).Value.Reveal()
}

// nextToken returns the next token of src, failing unless there is one.
func nextToken(t *testing.T, src TokenSource) *Token {
	t.Helper()
	tok, err := src.Token(t.Context())
	if err != nil || tok == nil {
		t.Fatalf("Token() = %v, %v, want a token", tok, err)
	}
	return tok
}

// closeTracker records whether it was closed.
type closeTracker struct {
	io.Reader

	closed atomic.Bool
}

func (c *closeTracker) Close() error {
	c.closed.Store(true)
	return nil
}

// newReq builds an outbound request bound to the test context.
func newReq(tb testing.TB, method, target string, body io.Reader) *http.Request {
	tb.Helper()
	r, err := http.NewRequestWithContext(tb.Context(), method, target, body)
	if err != nil {
		tb.Fatalf("NewRequestWithContext = %v, want a request", err)
	}
	return r
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// writeJSON answers with status and a JSON body.
func writeJSON(tb testing.TB, w http.ResponseWriter, status int, body string) {
	tb.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := io.WriteString(w, body); err != nil {
		tb.Errorf("WriteString = %v, want the body written", err)
	}
}

// serve starts a test server for h and closes it with the test.
func serve(tb testing.TB, h http.HandlerFunc) *httptest.Server {
	tb.Helper()
	srv := httptest.NewServer(h)
	tb.Cleanup(srv.Close)
	return srv
}

// sequence is a TokenSource yielding t1, t2, ... that expire ttl after they
// are issued; a zero ttl yields tokens without expiry.
type sequence struct {
	ttl     time.Duration
	failure atomic.Pointer[error]
	calls   atomic.Int64
}

func (s *sequence) Token(context.Context) (*Token, error) {
	n := s.calls.Add(1)
	if err := s.failure.Load(); err != nil {
		return nil, *err
	}
	tok := &Token{Value: secret.New("t" + strconv.FormatInt(n, decimalBase))}
	if s.ttl > 0 {
		tok.Expires = time.Now().Add(s.ttl)
	}
	return tok, nil
}

// fail makes every later call return err; nil restores success.
func (s *sequence) fail(err error) {
	if err == nil {
		s.failure.Store(nil)
		return
	}
	s.failure.Store(&err)
}

// newCache returns a CachedSource of a sequence whose tokens live ttl.
func newCache(t *testing.T, ttl time.Duration, opts ...CacheOption) (*CachedSource, *sequence) {
	t.Helper()
	src := &sequence{ttl: ttl}
	c, err := NewCachedSource(src, opts...)
	if err != nil {
		t.Fatalf(wantCache, err)
	}
	return c, src
}

// captured is one request seen by a recording server.
type captured struct {
	method        string
	path          string
	query         url.Values
	requestHeader http.Header
	form          url.Values
}

// recording is a test server that records requests and answers through
// respond.
type recording struct {
	srv     *httptest.Server
	respond func(c captured) (int, string)
	mu      sync.Mutex
	seen    []captured
}

func newRecording(t *testing.T, respond func(c captured) (int, string)) *recording {
	t.Helper()
	rec := &recording{respond: respond}
	rec.srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm = %v, want a form", err)
		}
		c := captured{method: r.Method, path: r.URL.EscapedPath(), query: r.URL.Query(), requestHeader: r.Header,
			form: r.PostForm}
		rec.mu.Lock()
		rec.seen = append(rec.seen, c)
		rec.mu.Unlock()
		status, body := rec.respond(c)
		writeJSON(t, w, status, body)
	})
	return rec
}

// requests returns a copy of the requests seen so far.
func (rec *recording) requests() []captured {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]captured(nil), rec.seen...)
}

// answer returns a respond function with a fixed status and body.
func answer(status int, body string) func(captured) (int, string) {
	return func(captured) (int, string) { return status, body }
}

func closeResponse(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
}

// guarded reports whether c is a client of netguard.Client, which follows no redirect.
func guarded(c *http.Client) bool {
	return reflect.TypeOf(c.Transport) == reflect.TypeOf(netguard.Client(nil, 0).Transport)
}

// invalidConfig is the text of a refused config with these problems, one a line.
func invalidConfig(problems ...string) string {
	const prefix = "cred: invalid config: "
	return prefix + strings.Join(problems, newline+prefix)
}

// eachInvalid reports whether err joins problems that each wrap ErrInvalidConfig.
func eachInvalid(err error) bool {
	var joined interface{ Unwrap() []error }
	return errors.As(err, &joined) &&
		!slices.ContainsFunc(joined.Unwrap(), func(e error) bool { return !errors.Is(e, ErrInvalidConfig) })
}

// checkProblems fails unless built, the error of a constructor, and validated, that of
// Validate for the same config, name these problems and nothing else.
func checkProblems(t *testing.T, built, validated error, problems ...string) {
	t.Helper()
	want := invalidConfig(problems...)
	insecure := strings.Contains(want, "insecure token URL")
	for _, err := range []error{built, validated} {
		if !eachInvalid(err) || err.Error() != want || errors.Is(err, ErrInsecureTokenURL) != insecure {
			t.Errorf("err = %v, want %s", err, want)
		}
	}
}

// clientOf returns a client that answers every request with body, and the last request
// it sent.
func clientOf(body string) (client *http.Client, last func() *http.Request) {
	var sent atomic.Pointer[http.Request]
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent.Store(r)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
			Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, sent.Load
}

// checkGet fails unless r is a GET of target with one value of the header name.
func checkGet(t *testing.T, r *http.Request, target, name, value string) {
	t.Helper()
	want, err := url.Parse(target)
	if err != nil || r.Method != http.MethodGet || !reflect.DeepEqual(r.URL, want) ||
		!slices.Equal(r.Header.Values(name), []string{value}) {
		t.Errorf("request = %s %#v with %v, want a GET of %s with %s: %s", r.Method, r.URL, r.Header, target, name,
			value)
	}
	if _, limited := r.Context().Deadline(); !limited {
		t.Errorf("request of %s has no deadline, want the timeout of the source", target)
	}
}

// ctxKey keys the mark that a test puts on the context it passes.
type ctxKey struct{}

// markedContext returns a context of tb marked with the function that cancels it.
func markedContext(tb testing.TB) context.Context {
	tb.Helper()
	ctx, cancel := context.WithCancel(tb.Context())
	tb.Cleanup(cancel)
	return context.WithValue(ctx, ctxKey{}, cancel)
}

// isMarked reports whether ctx carries the mark.
func isMarked(ctx context.Context) bool {
	return ctx != nil && ctx.Value(ctxKey{}) != nil
}

// endsWithMark cancels the marked context that ctx derives from, and reports whether
// ctx ends with it.
func endsWithMark(ctx context.Context) bool {
	cancel, marked := ctx.Value(ctxKey{}).(context.CancelFunc)
	if marked {
		cancel()
	}
	return marked && ctx.Err() != nil
}

// markedTransport answers every request with the token okToken, counting those whose
// context ends with a marked one.
type markedTransport struct {
	marked, requests atomic.Int32
}

func (m *markedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.requests.Add(1)
	if endsWithMark(r.Context()) {
		m.marked.Add(1)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(okToken))}, nil
}

// markHandler is a slog.Handler that enables only a marked context that has not ended
// and counts the records it handles.
type markHandler struct {
	records *atomic.Int32
}

func (markHandler) Enabled(ctx context.Context, _ slog.Level) bool {
	return isMarked(ctx) && ctx.Err() == nil
}

func (h markHandler) Handle(context.Context, slog.Record) error {
	h.records.Add(1)
	return nil
}

func (h markHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h markHandler) WithGroup(string) slog.Handler { return h }

// callHandler is a slog.Handler that calls itself for every record.
type callHandler func()

func (callHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h callHandler) Handle(context.Context, slog.Record) error {
	h()
	return nil
}

func (h callHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h callHandler) WithGroup(string) slog.Handler { return h }

// askingLog returns a log that writes one record at a time, as the handlers of log/slog
// do, and calls ask for each of the first n.
func askingLog(n int, ask func()) *slog.Logger {
	turn := make(chan struct{}, 1)
	return slog.New(callHandler(func() {
		turn <- struct{}{}
		defer func() { <-turn }()
		if n > 0 {
			n--
			ask()
		}
	}))
}

// pauseAfter runs load on a goroutine of its own and returns, once load has
// returned, a resume function that lets the goroutine pass the result to
// finish and returns what finish returns.
func pauseAfter[L, R any](load func() L, finish func(L) R) (resume func() R) {
	loaded, release, done := make(chan struct{}), make(chan struct{}), make(chan R, 1)
	go func() {
		l := load()
		close(loaded)
		<-release
		done <- finish(l)
	}()
	<-loaded
	return func() R {
		close(release)
		return <-done
	}
}

// loginURL is the endpoint of the logins that a loginServer answers, and testTenant a
// tenant that a change of case and a cut at 64 bytes alter.
const (
	loginURL   = "https://api.example/login"
	testTenant = "a Ten\u00e1nt whose name is longer than the 64 bytes that a cut might keep"
)

// longest is the documented bound of the waits between the logins of an account.
const longest = 256 * time.Minute

// refusalWaits returns the documented waits after a refused login and after each of
// those that follow it in a row.
func refusalWaits() []time.Duration {
	return []time.Duration{2 * time.Minute, 32 * time.Minute, 32 * time.Minute, 64 * time.Minute, 64 * time.Minute,
		128 * time.Minute, 128 * time.Minute, longest, longest}
}

// errOutage is the failure of a login that no server answers.
var errOutage = errors.New("test: no answer")

// loginServer opens a session for each login it accepts. Its cookie names the tenant of
// the login, so that a test sees whose session a request carries.
type loginServer struct {
	// status returns the status that answers a login of tenant: 200 opens the session,
	// and zero leaves the login without an answer. Nil accepts every login.
	status func(tenant string) int

	mu    sync.Mutex
	asked []string
}

func (s *loginServer) RoundTrip(r *http.Request) (*http.Response, error) {
	var form struct {
		Tenant string `json:"tenant"`
	}
	if err := json.NewDecoder(r.Body).Decode(&form); err != nil {
		return nil, fmt.Errorf("login body: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, form.Tenant)
	status := http.StatusOK
	if s.status != nil {
		status = s.status(form.Tenant)
	}
	if status == 0 {
		return nil, errOutage
	}
	header := http.Header{}
	if status == http.StatusOK {
		header.Set("Set-Cookie", "sid="+url.QueryEscape(form.Tenant)+"-"+strconv.Itoa(len(s.asked))+
			"; HttpOnly; Expires=Fri, 01 Jan 2100 00:00:00 GMT")
	}
	return &http.Response{StatusCode: status, Header: header, Request: r,
		Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

// seen returns the tenants of the logins so far, in their order, joined by spaces, with
// a dash for a login without a tenant.
func (s *loginServer) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, len(s.asked))
	for i, tenant := range s.asked {
		names[i] = cmp.Or(tenant, "-")
	}
	return strings.Join(names, " ")
}

// slowly returns base with every answer d later, for a login in a synctest bubble.
func slowly(base http.RoundTripper, d time.Duration) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		time.Sleep(d)
		return base.RoundTrip(r)
	})
}

// loginConfig returns the config of a login through base whose session is one cookie.
func loginConfig(base http.RoundTripper) *LoginConfig {
	return &LoginConfig{
		HTTPClient:     &http.Client{Transport: base},
		URL:            loginURL,
		Body:           secret.New(`{"user":"u","password":"p"}`),
		SessionHeaders: map[string]secret.Value{"Cookie": secret.New("{cookies}")},
		TenantMember:   "tenant",
	}
}

// answering returns a status function that answers every login with status.
func answering(status int) func(string) int {
	return func(string) int { return status }
}

// failingOnly returns a status function that answers the logins of the tenants names
// with status and accepts any other.
func failingOnly(status int, names ...string) func(string) int {
	return func(tenant string) int {
		if slices.Contains(names, tenant) {
			return status
		}
		return http.StatusOK
	}
}

// secrets returns values as a config holds them.
func secrets(values map[string]string) map[string]secret.Value {
	held := make(map[string]secret.Value, len(values))
	for name, value := range values {
		held[name] = secret.New(value)
	}
	return held
}

func mustLogin(tb testing.TB, cfg *LoginConfig) *loginEndpoint {
	tb.Helper()
	e, err := cfg.endpoint()
	if err != nil {
		tb.Fatalf("endpoint = %v, want a login endpoint", err)
	}
	return e
}

// accountOf returns an account that logs in through base, for 10s at most.
func accountOf(t *testing.T, base http.RoundTripper) *account {
	t.Helper()
	return newAccount(mustLogin(t, loginConfig(base)), slog.New(slog.DiscardHandler), wantTimeout)
}

func loginSigner(t *testing.T, cfg *LoginConfig) Signer {
	t.Helper()
	s, err := NewLogin(cfg)
	if err != nil {
		t.Fatalf("NewLogin = %v, want a signer", err)
	}
	return s
}

// mustSessions returns the sessions behind the signer of cfg.
func mustSessions(t *testing.T, cfg *LoginConfig) *sessions {
	t.Helper()
	signer, ok := loginSigner(t, cfg).(*tokenSigner)
	if !ok {
		t.Fatal("NewLogin returned another signer, want AsSigner's")
	}
	src, ok := signer.src.(*sessions)
	if !ok {
		t.Fatalf("source = %T, want *sessions", signer.src)
	}
	return src
}

// sessionOf signs a request that names tenant, none when it is empty, and returns its
// Cookie header.
func sessionOf(t *testing.T, s Signer, tenant string) (string, error) {
	t.Helper()
	ctx := t.Context()
	if tenant != "" {
		named, err := WithTenant(ctx, tenant)
		if err != nil {
			t.Fatalf("WithTenant(%q) = %v, want a context", tenant, err)
		}
		ctx = named
	}
	r := newReq(t, http.MethodGet, testAPIURL, http.NoBody)
	if err := s.Sign(ctx, r); err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return r.Header.Get("Cookie"), nil
}

// sentLogin is what the server of a login receives.
type sentLogin struct {
	method, address, host, payload string
	fields                         http.Header
}

// loginTo runs one login of e to tenant against a server that answers status, header
// and body and then overwrites the headers it received, and returns what it received.
func loginTo(t *testing.T, e *loginEndpoint, tenant string, status int, header http.Header, body string) (
	sent sentLogin, tok *Token, err error,
) {
	t.Helper()
	e.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read of the login body = %v, want nil", readErr)
		}
		sent = sentLogin{method: r.Method, address: r.URL.String(), host: r.Host, payload: string(raw),
			fields: r.Header.Clone()}
		for _, values := range r.Header {
			values[0] = "overwritten"
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)),
			Request: r}, nil
	})
	tok, _, err = e.login(t.Context(), tenant)
	return sent, tok, err
}

// answerOf returns the answer to a login with body and one Set-Cookie line for each of
// cookies.
func answerOf(body string, cookies ...string) *loginAnswer {
	return &loginAnswer{Header: http.Header{"Set-Cookie": cookies}, Body: []byte(body), Status: http.StatusOK}
}

// statusOf returns the status of the error answer that err holds, 0 without one.
func statusOf(err error) int {
	var oe *OAuth2Error
	if errors.As(err, &oe) {
		return oe.Status
	}
	return 0
}

// outcome names how a login ended with err: open, behind the strays, refused alone,
// with the status of its answer or without an answer.
func outcome(err error) string {
	switch {
	case err == nil:
		return "open"
	case errors.Is(err, ErrTooManyLogins):
		return "strays"
	case errors.Is(err, ErrInvalidTenant):
		return "alone"
	case errors.Is(err, errOutage):
		return "unanswered"
	}
	return strconv.Itoa(statusOf(err))
}
