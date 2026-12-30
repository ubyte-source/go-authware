package cred

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/secret"
)

// Reference SigV4 credentials and fixtures.
const (
	awsExampleID  = "AKIDEXAMPLE"
	awsExampleKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	awsExampleSTS = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIe" +
		"oIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0" +
		"wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDr" +
		"ypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA=="
	emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// vanillaSig is the signature of get-vanilla and of every request that shares
	// its canonical request.
	vanillaSig = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	// formSig is the signature of post-x-www-form-urlencoded.
	formSig = "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"

	exampleURL        = "https://example.amazonaws.com/"
	myHeader          = "My-Header1"
	signedMyHeader    = "host;my-header1;x-amz-date"
	signedContentType = "content-type;host;x-amz-date"
	signedS3          = "host;x-amz-content-sha256;x-amz-date"
	unreservedChars   = "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	// oddBytes begins with a space, a control and a byte outside UTF-8, and is long.
	oddBytes         = " \x01\xff" + unreservedChars
	lambdaInvokePath = "2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:f/invocations"

	iamCanonical = "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\n" +
		"x-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n" + emptySHA256
)

// newTestSigV4 returns a signer of the example key, and clears the config it copied.
func newTestSigV4(tb testing.TB, service, sessionToken string) *sigV4 {
	tb.Helper()
	cfg := &SigV4Config{
		AccessKey: awsExampleID, SecretKey: secret.New(awsExampleKey), SessionToken: secret.New(sessionToken),
		Region: testRegion, Service: service,
	}
	signer, err := NewSigV4(cfg)
	if err != nil {
		tb.Fatalf("NewSigV4 = %v, want a signer", err)
	}
	*cfg = SigV4Config{}
	s, ok := signer.(*sigV4)
	if !ok {
		tb.Fatalf("NewSigV4 = %T, want a *sigV4", signer)
	}
	return s
}

// awsExampleTime is the signing instant of the reference vectors.
func awsExampleTime(tb testing.TB) time.Time {
	tb.Helper()
	at, err := time.Parse(time.RFC3339, "2015-08-30T12:36:00Z")
	if err != nil {
		tb.Fatalf("Parse(signing instant) = %v, want a time", err)
	}
	return at
}

// Literals of the SigV4 tests.
const (
	testLetter        = "a"
	testData          = "data"
	testService       = "service"
	testRegion        = "us-east-1"
	serviceIAM        = "iam"
	serviceS3         = "s3"
	pairSep           = "="
	iamExampleDate    = "20120215"
	iamNextDate       = "20120216"
	awsExampleStamp   = "20150830T123600Z"
	headerAmzDate     = "X-Amz-Date"
	headerContentType = "Content-Type"
	headerContentSHA  = "X-Amz-Content-Sha256"
	connectionHeader  = "Connection"
	wantSigned        = "Sign = %v, want nil"
	// newSigV4Problems is how many problems NewSigV4 of an empty config reports.
	newSigV4Problems = 4
	// mapWalks is how many times a header map is walked, in a new order each.
	mapWalks = 32
	// longHeaderValue sizes the canonical headers at the edge of a size class;
	// canonicalHeaders then allocates canonicalAllocs times: the host value,
	// the lowered names and the two lists, each sized once.
	longHeaderValue = 28
	canonicalAllocs = 4
)

func TestSigV4ConfigValidate(t *testing.T) {
	if err := (*SigV4Config)(nil).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Validate() = %v, want ErrInvalidConfig", err)
	}
	valid := &SigV4Config{AccessKey: testLetter, SecretKey: secret.New("k"), Region: "r", Service: "s"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid Validate() = %v, want nil", err)
	}
	want := invalidConfig("SigV4 access key is empty or not a token", "missing SigV4 secret key",
		"SigV4 session token is not a valid header value", `SigV4 region "" is empty or not a token`,
		`SigV4 service "" is empty or not a token`, `SigV4 unsigned payload needs an S3 service, not ""`)
	err := (&SigV4Config{SessionToken: secret.New("t\r\nX-Evil: 1"), UnsignedPayload: true}).Validate()
	if !eachInvalid(err) || err.Error() != want {
		t.Fatalf("Validate() = %v, want every problem: %s", err, want)
	}
}

func TestNewSigV4(t *testing.T) {
	if _, err := NewSigV4(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewSigV4(nil) = %v, want ErrInvalidConfig", err)
	}
	_, err := NewSigV4(&SigV4Config{})
	if !eachInvalid(err) || strings.Count(err.Error(), newline) != newSigV4Problems-1 {
		t.Fatalf("err = %v, want four joined problems", err)
	}
	for _, service := range []string{serviceS3, "s3-object-lambda", "s3-outposts", "s3express"} {
		signer, err := NewSigV4(&SigV4Config{AccessKey: testLetter, SecretKey: secret.New("k"), Region: "r",
			Service: service, UnsignedPayload: true})
		if s, ok := signer.(*sigV4); err != nil || !ok || !s.s3Paths {
			t.Fatalf("NewSigV4(%s) = %+v, %v, want a signer of S3 paths", service, signer, err)
		}
	}
}

func TestNewSigV4Rejects(t *testing.T) {
	for _, tc := range []struct {
		problem string
		mutate  func(*SigV4Config)
	}{
		{"SigV4 access key is empty or not a token", func(c *SigV4Config) { c.AccessKey = "AKID\n" }},
		{"SigV4 access key is empty or not a token", func(c *SigV4Config) { c.AccessKey = "AK/ID" }},
		{"SigV4 session token is not a valid header value", func(c *SigV4Config) {
			c.SessionToken = secret.New(" tok")
		}},
		{`SigV4 region "us/east" is empty or not a token`, func(c *SigV4Config) { c.Region = "us/east" }},
		{`SigV4 service "s 3" is empty or not a token`, func(c *SigV4Config) { c.Service = "s 3" }},
		{`SigV4 unsigned payload needs an S3 service, not "iam"`, func(c *SigV4Config) {
			c.Service, c.UnsignedPayload = serviceIAM, true
		}},
	} {
		cfg := &SigV4Config{
			AccessKey: awsExampleID, SecretKey: secret.New(awsExampleKey), SessionToken: secret.New(awsExampleSTS),
			Region: testRegion, Service: serviceS3,
		}
		tc.mutate(cfg)
		if _, err := NewSigV4(cfg); !errors.Is(err, ErrInvalidConfig) || err.Error() != invalidConfig(tc.problem) {
			t.Errorf("NewSigV4 = %v, want ErrInvalidConfig: %s", err, tc.problem)
		}
	}
}

type sigV4Case struct {
	name         string
	method       string
	rawURL       string
	pairs        [][2]string
	payload      string
	service      string
	sessionToken string
	signed       string
	sig          string
}

// sigV4GetCases returns reference SigV4 vectors of GET requests, signed at
// awsExampleTime.
func sigV4GetCases() []sigV4Case {
	return []sigV4Case{
		{name: "get-vanilla", rawURL: exampleURL, sig: vanillaSig},
		{name: "get-vanilla-empty-path", rawURL: "https://example.amazonaws.com", sig: vanillaSig},
		{name: "get-vanilla-query", rawURL: exampleURL + "?Param1=value1",
			sig: "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"},
		{name: "get-vanilla-query-order-key-case", rawURL: exampleURL + "?Param2=value2&Param1=value1",
			sig: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{name: "get-vanilla-query-order-key", rawURL: exampleURL + "?Param1=value2&Param1=value1",
			sig: "5772eed61e12b33fae39ee5e7012498b51d56abc0abb7c60486157bd471c4694"},
		{name: "get-vanilla-query-order-value", rawURL: exampleURL + "?Param1=value2&Param1=Value1",
			sig: "eedbc4e291e521cf13422ffca22be7d2eb8146eecf653089df300a15b2382bd1"},
		{name: "get-vanilla-query-unreserved", rawURL: exampleURL + "?" + unreservedChars + pairSep + unreservedChars,
			sig: "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197"},
		{name: "get-vanilla-utf8-query", rawURL: exampleURL + "?%E1%88%B4=bar",
			sig: "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04"},
		{name: "get-unreserved", rawURL: exampleURL + unreservedChars,
			sig: "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"},
		{name: "get-relative", rawURL: exampleURL + "example/..", sig: vanillaSig},
		{name: "get-relative-relative", rawURL: exampleURL + "example1/example2/../..", sig: vanillaSig},
		{name: "get-slash", rawURL: exampleURL + slash, sig: vanillaSig},
		{name: "get-slash-dot-slash", rawURL: exampleURL + "./", sig: vanillaSig},
		{name: "get-slash-pointless-dot", rawURL: exampleURL + "./example",
			sig: "ef75d96142cf21edca26f06005da7988e4f8dc83a165a80865db7089db637ec5"},
		{name: "get-slashes", rawURL: exampleURL + "/example//",
			sig: "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84"},
		{name: "get-header-value-trim", rawURL: exampleURL,
			pairs:  [][2]string{{myHeader, " value1"}, {"My-Header2", ` "a   b   c"`}},
			signed: "host;my-header1;my-header2;x-amz-date",
			sig:    "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"},
		{name: "get-header-key-duplicate", rawURL: exampleURL,
			pairs:  [][2]string{{myHeader, "value2"}, {myHeader, "value2"}, {myHeader, "value1"}},
			signed: signedMyHeader,
			sig:    "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea"},
		{name: "get-header-value-order", rawURL: exampleURL,
			pairs: [][2]string{
				{myHeader, "value4"}, {myHeader, "value1"}, {myHeader, "value3"}, {myHeader, "value2"},
			},
			signed: signedMyHeader,
			sig:    "08c7e5a9acfcfeb3ab6b2185e75ce8b1deb5e634ec47601a50643f830c755c01"},
	}
}

// sigV4OtherCases returns reference SigV4 vectors of other methods and
// services, signed at awsExampleTime.
func sigV4OtherCases() []sigV4Case {
	return []sigV4Case{
		{name: "post-vanilla", method: http.MethodPost, rawURL: exampleURL,
			sig: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{name: "post-vanilla-query", method: http.MethodPost, rawURL: exampleURL + "?Param1=value1",
			sig: "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"},
		{name: "post-header-key-sort", method: http.MethodPost, rawURL: exampleURL,
			pairs: [][2]string{{myHeader, "value1"}}, signed: signedMyHeader,
			sig: "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"},
		{name: "post-header-value-case", method: http.MethodPost, rawURL: exampleURL,
			pairs: [][2]string{{myHeader, "VALUE1"}}, signed: signedMyHeader,
			sig: "cdbc9802e29d2942e5e10b5bccfdd67c5f22c7c4e8ae67b53629efa58b974b7d"},
		{name: "post-x-www-form-urlencoded", method: http.MethodPost, rawURL: exampleURL,
			pairs: [][2]string{{headerContentType, "application/x-www-form-urlencoded"}}, payload: "Param1=value1",
			signed: signedContentType,
			sig:    formSig},
		{name: "post-x-www-form-urlencoded-parameters", method: http.MethodPost, rawURL: exampleURL,
			pairs:   [][2]string{{headerContentType, "application/x-www-form-urlencoded; charset=utf8"}},
			payload: "Param1=value1",
			signed:  signedContentType,
			sig:     "1a72ec8f64bd914b0e42e42607c7fbce7fb2c7465f63e3092b3b0d39fa77a6fe"},
		{name: "post-sts-header-before", method: http.MethodPost, rawURL: exampleURL, sessionToken: awsExampleSTS,
			signed: "host;x-amz-date;x-amz-security-token",
			sig:    "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"},
		{name: "default-port-and-old-authorization", rawURL: "https://example.amazonaws.com:443/",
			pairs: [][2]string{{authorization, "Basic x"}, {headerAmzDate, "20150829T000000Z"}}, sig: vanillaSig},
		{name: "ec2-indexed-members", service: "ec2",
			rawURL: "https://ec2.us-east-1.amazonaws.com/?Action=DescribeInstances&" +
				"InstanceId.1=i-1&InstanceId.2=i-2&InstanceId.3=i-3&" +
				"InstanceId.4=i-4&InstanceId.5=i-5&InstanceId.6=i-6&" +
				"InstanceId.7=i-7&InstanceId.8=i-8&InstanceId.9=i-9&InstanceId.10=i-10&Version=2016-11-15",
			sig: "055c311cb5f9464f3398f26eb28e7f8221f4ee4cfbc727e9a7b74b7bb215891d"},
		{name: "lambda-arn-path", method: http.MethodPost, service: "lambda",
			rawURL: "https://lambda.us-east-1.amazonaws.com/" + lambdaInvokePath,
			sig:    "dcb90e24318f4151cd76c9afae465398a2219074a2962069becf2e5baa71b665"},
		{name: "path-encoded-twice", rawURL: exampleURL + "example%20space/",
			sig: "446b817944c553435b35e813c261ff4e161fff982d1bacdef1c87f6785dd1662"},
		{name: "s3-path-encoded-once", service: serviceS3, rawURL: "https://bucket.s3.amazonaws.com/my%20photo.jpg",
			signed: signedS3,
			sig:    "1ef4294c35418ffc209b84510f8d99b77eb6f9b2bc88064f48e518ab55ea9067"},
		{name: "s3-put", method: http.MethodPut, service: serviceS3, rawURL: "https://bucket.s3.amazonaws.com/k",
			payload: testData, signed: signedS3,
			sig: "190c9502f4d2e274920c9e830d19816e056697d677b19fb438ef373171bd4dc2"},
	}
}

// signedHeader returns the headers of the request of c once it is signed at
// awsExampleTime, given those it had before.
func (c *sigV4Case) signedHeader(given http.Header) http.Header {
	h, service := given.Clone(), cmp.Or(c.service, testService)
	h.Set(headerAmzDate, awsExampleStamp)
	if c.sessionToken != "" {
		h.Set("X-Amz-Security-Token", c.sessionToken)
	}
	if service == serviceS3 {
		h.Set(headerContentSHA, sha256Hex([]byte(c.payload)))
	}
	h.Set(authorization, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/"+service+"/aws4_request, "+
		"SignedHeaders="+cmp.Or(c.signed, "host;x-amz-date")+", Signature="+c.sig)
	return h
}

// TestSigV4Sign signs the reference vectors in the last nanosecond of their signing
// second, which the bubble's clock reaches, the last from several goroutines at once;
// TestMain sets a local zone other than UTC.
func TestSigV4Sign(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSigV4(t, testService, "")
		time.Sleep(time.Until(awsExampleTime(t).Add(time.Second - 1)))
		for _, tt := range slices.Concat(sigV4GetCases(), sigV4OtherCases()) {
			r := newReq(t, cmp.Or(tt.method, http.MethodGet), tt.rawURL, strings.NewReader(tt.payload))
			for _, h := range tt.pairs {
				r.Header[h[0]] = append(r.Header[h[0]], h[1])
			}
			body, want := r.Body, tt.signedHeader(r.Header)
			err := newTestSigV4(t, cmp.Or(tt.service, testService), tt.sessionToken).Sign(t.Context(), r)
			if err != nil || r.Body != body || !maps.EqualFunc(r.Header, want, slices.Equal) {
				t.Errorf("%s: Sign = %v, body kept %t, headers\n%v, want nil, the body kept and\n%v", tt.name, err,
					r.Body == body, r.Header, want)
			}
		}
		atOnce(func() {
			bare := &http.Request{URL: &url.URL{Host: "example.amazonaws.com", RawPath: "/%2F",
				Opaque: "//example.amazonaws.com/"}}
			form := newReq(t, http.MethodPost, exampleURL, strings.NewReader("Param1=value1"))
			form.Header.Set(headerContentType, "application/x-www-form-urlencoded")
			for r, sig := range map[*http.Request]string{bare: vanillaSig, form: formSig} {
				if err := s.Sign(t.Context(), r); err != nil || !strings.HasSuffix(r.Header.Get(authorization), sig) {
					t.Errorf("Sign = %v with %v, want the signature %s of its vector", err, r.Header, sig)
				}
			}
		})
	})
}

// TestSigV4SignAsSent signs a request as it leaves, without the zone of its host and
// with its query in order.
func TestSigV4SignAsSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSigV4(t, serviceS3, awsExampleSTS)
		for given, sent := range map[string]string{
			"http://[fe80::1%25en%2531]:80/": "http://[fe80::1]/",
			"https://b.example/k?b=2&a=1":    "https://b.example/k?a=1&b=2",
		} {
			r, twin := newReq(t, http.MethodGet, given, http.NoBody), newReq(t, http.MethodGet, sent, http.NoBody)
			err := errors.Join(s.Sign(t.Context(), r), s.Sign(t.Context(), twin))
			if err != nil || r.Host != twin.Host || !maps.EqualFunc(r.Header, twin.Header, slices.Equal) {
				t.Errorf("Sign(%s) = %v, host %q with %v; want it signed as %s, host %q with %v", given, err, r.Host,
					r.Header, sent, twin.Host, twin.Header)
			}
		}
	})
}

// TestSigV4SignUnsignedPayload leaves the body alone, and says so also of a request
// that has none.
func TestSigV4SignUnsignedPayload(t *testing.T) {
	s := newTestSigV4(t, serviceS3, "")
	s.cfg.UnsignedPayload = true
	body := &closeTracker{Reader: strings.NewReader("stream")}
	for _, given := range []io.ReadCloser{http.NoBody, body} {
		r := newReq(t, http.MethodPut, "https://bucket.s3.amazonaws.com/k", given)
		if err := s.Sign(t.Context(), r); err != nil {
			t.Fatalf(wantSigned, err)
		}
		if r.Header.Get(headerContentSHA) != "UNSIGNED-PAYLOAD" || r.Body != given || r.ContentLength != 0 {
			t.Errorf("headers %v, body kept %t, ContentLength %d; want UNSIGNED-PAYLOAD, the body as it came and the "+
				"length 0", r.Header, r.Body == given, r.ContentLength)
		}
	}
	if left, err := io.ReadAll(body); err != nil || string(left) != "stream" || body.closed.Load() {
		t.Fatalf("body closed %t with %q left, %v; want it untouched", body.closed.Load(), left, err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// errBodyClose is the failure of closing a body.
var errBodyClose = errors.New("test: close failed")

// unclosable is a body whose Close fails with errBodyClose.
type unclosable struct{ io.Reader }

func (unclosable) Close() error { return errBodyClose }

// checkReadTwice fails unless the body of r and the copy its GetBody returns both read
// testData, of the length r declares.
func checkReadTwice(t *testing.T, r *http.Request) {
	t.Helper()
	again, err := r.GetBody()
	if err != nil {
		t.Fatalf("GetBody = %v, want the body again", err)
	}
	for _, rc := range []io.ReadCloser{r.Body, again} {
		b, err := io.ReadAll(rc)
		if err != nil || string(b) != testData || r.ContentLength != int64(len(testData)) {
			t.Errorf("body = %q, %v with length %d, want data with length 4", b, err, r.ContentLength)
		}
	}
}

// TestSigV4SignSideEffects leaves on the request what the signature covers: for an S3
// service the canonical query, the session token and the body hash in place of those
// already there, and a body that can be sent and read again, with its length.
func TestSigV4SignSideEffects(t *testing.T) {
	s := newTestSigV4(t, "s3-outposts", awsExampleSTS)
	// NewRequest gives a body that it cannot measure the length 0.
	for _, tc := range []struct {
		data   string
		body   io.Reader
		length int64
	}{
		{testData, io.NopCloser(strings.NewReader(testData)), 0},
		{testData, io.NopCloser(strings.NewReader(testData)), -1},
		{testData, strings.NewReader(testData), int64(len(testData))}, {"", nil, 0}, {"", nil, 1},
	} {
		r := newReq(t, http.MethodGet, "https://bucket.s3.amazonaws.com:8443/k?b=2&a=1", tc.body)
		r.ContentLength = tc.length
		r.Header.Set("X-Amz-Security-Token", "old")
		r.Header.Set(headerContentSHA, "old")
		if err := s.Sign(t.Context(), r); err != nil {
			t.Fatalf(wantSigned, err)
		}
		if r.URL.RawQuery != "a=1&b=2" || r.Host != "bucket.s3.amazonaws.com:8443" ||
			!strings.Contains(r.Header.Get(authorization),
				"SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,") ||
			!slices.Equal(r.Header.Values(headerContentSHA), []string{sha256Hex([]byte(tc.data))}) ||
			!slices.Equal(r.Header.Values("X-Amz-Security-Token"), []string{awsExampleSTS}) {
			t.Errorf("query %q, host %q, headers %v; want a=1&b=2, bucket.s3.amazonaws.com:8443, the hash of %q and "+
				"the session token", r.URL.RawQuery, r.Host, r.Header, tc.data)
		}
		if tc.body != nil {
			checkReadTwice(t, r)
		}
	}
}

// TestSigV4SignRefusesBodies leaves unsigned, and without a body once it read it, a
// request whose body, or whose copy of it, cannot be read to its end within 1 MiB, with
// a session token or without one.
func TestSigV4SignRefusesBodies(t *testing.T) {
	over := strings.Repeat(testLetter, mib+1)
	copied := func(rc io.ReadCloser, err error) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return rc, err }
	}
	for name, tc := range map[string]struct {
		body    io.Reader
		getBody func() (io.ReadCloser, error)
		want    error
		token   string
	}{
		"failing read":           {failingReader{}, nil, io.ErrUnexpectedEOF, ""},
		"failing close":          {unclosable{strings.NewReader(testData)}, nil, errBodyClose, awsExampleSTS},
		"over 1 MiB":             {struct{ io.Reader }{strings.NewReader(over)}, nil, ErrBodyTooLarge, awsExampleSTS},
		"over 1 MiB, unclosable": {unclosable{strings.NewReader(over)}, nil, errBodyClose, ""},
		"failing copy":           {strings.NewReader(testData), copied(nil, errStore), errStore, ""},
		"failing read of the copy": {strings.NewReader(testData), copied(io.NopCloser(failingReader{}), nil),
			io.ErrUnexpectedEOF, awsExampleSTS},
		"failing close of the copy": {strings.NewReader(testData), copied(unclosable{strings.NewReader(testData)},
			nil), errBodyClose, ""},
		"copy over 1 MiB": {strings.NewReader(testData), copied(io.NopCloser(strings.NewReader(over)), nil),
			ErrBodyTooLarge, ""},
	} {
		r := newReq(t, http.MethodPut, "https://example.amazonaws.com:443/", tc.body)
		r.GetBody = tc.getBody
		left := map[bool]io.ReadCloser{true: http.NoBody, false: r.Body}[tc.getBody == nil]
		err := newTestSigV4(t, testService, tc.token).Sign(t.Context(), r)
		if err == nil || !errors.Is(err, ErrInvalidBody) || !errors.Is(err, tc.want) ||
			strings.Count(err.Error(), ErrInvalidBody.Error()) != 1 ||
			(err.Error() == "cred: invalid body: body too large") != errors.Is(tc.want, ErrBodyTooLarge) {
			t.Errorf("Sign(%s) = %v; want ErrInvalidBody and %v", name, err, tc.want)
		}
		sent := [...]string{r.Host, r.Header.Get("X-Amz-Security-Token"), r.Header.Get(authorization)}
		if sent != [...]string{"example.amazonaws.com", tc.token, ""} || r.Header.Get(headerAmzDate) == "" ||
			r.Body != left {
			t.Errorf("Sign(%s) left body %v, host %q and headers %v; want %v, example.amazonaws.com, X-Amz-Date and "+
				"the token %q, unsigned", name, r.Body, r.Host, r.Header, left, tc.token)
		}
	}
}

// TestSigV4CanonicalRequestURI checks the path line of canonical requests: the path of
// an Opaque URL, and an S3 path as sent.
func TestSigV4CanonicalRequestURI(t *testing.T) {
	const bucketURL = "https://bucket.s3.amazonaws.com/"
	for _, tc := range []struct{ service, rawURL, opaque, uri string }{
		{testService, exampleURL + "p", "//example.amazonaws.com", slash},
		{testService, exampleURL, "//example.amazonaws.com/a%2Fb/../c", "/c"},
		{testService, exampleURL, "///p", "/p"},
		{testService, exampleURL, "/a/./b", "/a/b"},
		{testService, exampleURL, "a%2Fb//", "/a%252Fb/"},
		{serviceS3, bucketURL + "/A%2F../%01%ff//%20/", "", "//A/../%01%FF//%20/"},
		{serviceS3, bucketURL, "//bucket.s3.amazonaws.com/my%20photo%2F1.jpg", "/my%20photo/1.jpg"},
		{serviceS3, bucketURL + "p", "//bucket.s3.amazonaws.com", slash},
		{"s3express", bucketURL, "/A+//.%2F%ff%0a/", "/A%2B//./%FF%0A/"},
		{serviceS3, bucketURL, "/a%2F%zz", "/a%252F%25zz"},
		{serviceS3, bucketURL + "%20p%20", "", "/%20p%20"},
		{serviceS3, bucketURL, "%20p%20", "%20p%20"},
	} {
		r := newReq(t, http.MethodGet, tc.rawURL, http.NoBody)
		r.URL.Opaque = tc.opaque
		canonical, _ := newTestSigV4(t, tc.service, "").canonicalRequest(r, emptySHA256)
		if got := strings.Split(string(canonical), "\n")[1]; got != tc.uri {
			t.Errorf("%s canonical URI of %s with Opaque %q = %q, want %q", tc.service, tc.rawURL, tc.opaque, got,
				tc.uri)
		}
	}
}

const shortPathLen = 7

// stringsOver returns every string of at most n bytes of alphabet.
func stringsOver(alphabet string, n int) []string {
	total, level := 1, 1
	for range n {
		level *= len(alphabet)
		total += level
	}
	all := make([]string, 1, total)
	for prefix := 0; len(all) < total; prefix++ {
		for i := range len(alphabet) {
			all = append(all, all[prefix]+alphabet[i:i+1])
		}
	}
	return all
}

func TestNormalizedPathMatchesClean(t *testing.T) {
	for _, p := range stringsOver("/.a", shortPathLen) {
		want := ""
		if p != "" {
			want = path.Clean(slash + p)
			if want != slash && strings.HasSuffix(p, slash) {
				want += slash
			}
		}
		if got := normalizedPath(p); got != want {
			t.Fatalf("normalizedPath(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestNormalizedPathAllocs returns a path in its normal form as it is.
func TestNormalizedPathAllocs(t *testing.T) {
	for _, p := range []string{slash, "/a/b.c", "/a/b/"} {
		assertAllocs(t, 0, func() {
			if got := normalizedPath(p); got != p {
				t.Fatalf("normalizedPath(%q) = %q, want it as it is", p, got)
			}
		})
	}
}

// referencePlainSegments reports, with two strings.Contains, whether no slash of
// p is followed by a slash or a dot.
func referencePlainSegments(p string) bool {
	return !strings.Contains(p, "//") && !strings.Contains(p, "/.")
}

func TestJoinLines(t *testing.T) {
	const want = "\na\n\nbc\n"
	if got := joinLines("", testLetter, "", "bc", ""); string(got) != want || cap(got) != len(want) {
		t.Fatalf("joinLines = %q with capacity %d, want %q with capacity %d", got, cap(got), want, len(want))
	}
	if got := joinLines("bc"); string(got) != "bc" || cap(got) != len("bc") {
		t.Fatalf("joinLines of one line = %q with capacity %d, want bc with capacity 2", got, cap(got))
	}
}

func TestStringToSign(t *testing.T) {
	const want = "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n" +
		"f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	got := stringToSign(awsExampleStamp, "20150830/us-east-1/iam/aws4_request", []byte(iamCanonical))
	if string(got) != want || cap(got) != len(want)+sha256.Size {
		t.Fatalf("stringToSign = %q with capacity %d, want %q with room for its MAC, capacity %d", got, cap(got), want,
			len(want)+sha256.Size)
	}
}

// TestSigV4PayloadHashLimit hashes a body of 1 MiB, allocating the hash alone, and
// refuses one a byte longer with a refusal built once.
func TestSigV4PayloadHashLimit(t *testing.T) {
	s := newTestSigV4(t, testService, "")
	const letter = "h" // the hash of the 1 MiB starts with a zero
	exact, over := strings.Repeat(letter, mib), strings.Repeat(letter, mib+1)
	for _, tc := range []struct {
		body, hash string
		err        error
		allocs     float64
		length     int64 // zero, unknown beside a body
	}{
		{exact, sha256Hex([]byte(exact)), nil, 1, 0}, {over, "", ErrBodyTooLarge, 0, mib + 1},
	} {
		var copied strings.Reader
		rc := io.NopCloser(&copied)
		r := newReq(t, http.MethodPut, exampleURL, strings.NewReader(tc.body))
		r.ContentLength = tc.length
		r.GetBody = func() (io.ReadCloser, error) { copied.Reset(tc.body); return rc, nil }
		assertAllocs(t, tc.allocs, func() {
			if h, err := s.payloadHash(r); h != tc.hash || !errors.Is(err, tc.err) {
				t.Fatalf("payloadHash(%d bytes) = %q, %v, want %q, %v", len(tc.body), h, err, tc.hash, tc.err)
			}
		})
	}
}

// TestSigningHost keeps the port of a scheme other than http and https, and reads the
// host of the URL only of a request without a Host.
func TestSigningHost(t *testing.T) {
	for _, raw := range []string{"ftp://a.example:443/", "ws://a.example:443/"} {
		r := newReq(t, http.MethodGet, raw, http.NoBody)
		host := r.URL.Host
		for _, hosts := range [][2]string{{host, "other.example"}, {"", host}} {
			r.Host, r.URL.Host = hosts[0], hosts[1]
			if got := signingHost(r); got != host {
				t.Errorf("signingHost(%s) with Host %q and URL host %q = %q, want %q", raw, r.Host, r.URL.Host, got,
					host)
			}
		}
	}
}

// sentHost returns the Host a server reads from r as net/http writes it, and false
// when net/http refuses to write it.
func sentHost(r *http.Request) (string, bool) {
	var wire bytes.Buffer
	if r.Write(&wire) != nil {
		return "", false
	}
	got, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		return "", false
	}
	return got.Host, true
}

// wireHost returns the Host a server reads from a request net/http writes for
// host, and false when net/http refuses to write it.
func wireHost(host string) (string, bool) {
	return sentHost(&http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: host, Path: slash},
		Host: host})
}

// checkSignedHost signs a GET of host over scheme, whose default port is port, and,
// writing it as net/http does, requires Sign to refuse it, r left as it was, exactly
// when net/http alters the host referenceSigningHost signs, or that host is empty.
func checkSignedHost(t *testing.T, s *sigV4, scheme, port, host string) {
	t.Helper()
	header := map[string]http.Header{"https": {}}[scheme]
	r := &http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Scheme: scheme, Path: slash}, Header: header,
		Body: map[string]io.ReadCloser{"https": http.NoBody}[scheme]}
	err := s.Sign(t.Context(), r)
	signing := referenceSigningHost(host, port)
	wire, written := wireHost(signing)
	if signing != "" && written && wire == signing {
		checkSentHost(t, r, err, signing)
		return
	}
	want := map[bool]error{true: ErrMissingHost, false: ErrInvalidHost}[signing == ""]
	text := map[bool]string{true: "cred: request has no host", false: "cred: invalid request host"}[signing == ""]
	if err == nil || !errors.Is(err, want) || err.Error() != text || r.Host != host ||
		(r.Header == nil) != (header == nil) || len(r.Header) != 0 {
		t.Fatalf("Sign(%s://%s) = %v, leaving host %q and headers %v; want %v, r unchanged: net/http sends %q as "+
			"%q, written %t", scheme, host, err, r.Host, r.Header, want, signing, wire, written)
	}
}

// checkSentHost requires Sign, which returned err, to have set the host signing on
// r, which a server reads back from r as net/http writes it.
func checkSentHost(t *testing.T, r *http.Request, err error, signing string) {
	t.Helper()
	if got, ok := sentHost(r); err != nil || r.Host != signing || !ok || got != signing {
		t.Fatalf("Sign(%s) = %v, setting host %q, which a server reads as %q, read %t; want nil and %q read back",
			signing, err, r.Host, got, ok, signing)
	}
}

// signedHosts are hosts that net/http sends as they are, alters or finds missing
// once Sign drops their zone and default port.
func signedHosts() []string {
	return []string{
		"host.example", "HOST.example:8443", "[::1]:443", "[fe80::1%eth0]:80", "a%zz", "a:b:443", ":443", "",
		"b\u00fccher.example", "a b", "x/y", "a@b:80", "x\xff", "[fe80::1%eth0 x]", "\u00e9:443",
	}
}

// FuzzSigV4SignHost signs every host over http or https: Sign refuses with
// ErrInvalidHost exactly the hosts net/http alters, and sends the others as signed.
func FuzzSigV4SignHost(f *testing.F) {
	for _, host := range signedHosts() {
		f.Add(host, true)
		f.Add(host, false)
	}
	s := newTestSigV4(f, testService, "")
	f.Fuzz(func(t *testing.T, host string, https bool) {
		scheme, port := "http", "80"
		if https {
			scheme, port = "https", "443"
		}
		checkSignedHost(t, s, scheme, port, host)
	})
}

// ipv6Zone matches an IPv6 literal host around its zone, from the first "%" to
// the last "]".
var ipv6Zone = regexp.MustCompile(`(?s)^(\[[^%]*)%.*(\][^\]]*)$`)

// referenceSigningHost returns host without its zone and, through
// net.SplitHostPort, without port when port is the one it names.
func referenceSigningHost(host, port string) string {
	want := ipv6Zone.ReplaceAllString(host, "$1$2")
	h, p, err := net.SplitHostPort(want)
	switch {
	case err != nil || p != port:
		return want
	case strings.Contains(h, ":"):
		return "[" + h + "]"
	}
	return h
}

// FuzzSigningHost checks signingHost against referenceSigningHost for every
// host, so skipping a host without the default port changes no answer.
func FuzzSigningHost(f *testing.F) {
	for _, host := range []string{"host.example", "host.example:443", "host.example:80", "[::1]", "[::1]:443", "[::1]x",
		"x]:80", "::1", "a:b:443", ":443", "", "[fe80::1%eth0]:443", "[fe80::1%en%31]:8080", "[a%b]%c:80",
		"[2001:db8:0:0:0:0:0:1]:443", oddBytes + "/", oddBytes + "="} {
		f.Add(host, true)
		f.Add(host, false)
	}
	f.Fuzz(func(t *testing.T, host string, https bool) {
		scheme, port := "http", "80"
		if https {
			scheme, port = "https", "443"
		}
		got := signingHost(&http.Request{Host: host, URL: &url.URL{Scheme: scheme}})
		ofURL := signingHost(&http.Request{URL: &url.URL{Scheme: scheme, Host: host}})
		if want := referenceSigningHost(host, port); got != want || ofURL != want {
			t.Fatalf("signingHost(%s://%s) = %q, and %q without a Host, want %q", scheme, host, got, ofURL, want)
		}
	})
}

// TestCanonicalQueryAllocs encodes an empty query without allocating, a reserved name
// that fills the encoding buffer into it and the query, and the pairs of a query that
// the stack cannot sort into a third allocation.
func TestCanonicalQueryAllocs(t *testing.T) {
	// The encoding buffer and the query, and with them the slice of the pairs
	// past the eight the stack sorts.
	const encoded, sorted = 2, 3
	// Room asked for eighteen pairs, one short, has none to spare and grows.
	const nineteen = "a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=1&k=2&l=3&m=4&n=5&o=6&p=7&q=8&r=9&s=1"
	for _, tc := range []struct {
		raw, want string
		allocs    float64
	}{
		{"", "", 0},
		{"::::::::", "%3A%3A%3A%3A%3A%3A%3A%3A=", encoded},
		{nineteen, nineteen, sorted},
	} {
		assertAllocs(t, tc.allocs, func() {
			if got := canonicalQuery(tc.raw); got != tc.want {
				t.Fatalf("canonicalQuery(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func FuzzCanonicalQuery(f *testing.F) {
	for _, seed := range []string{"", "&b=2&&a=1", "k=v2&k=v1&k", "a=b+c&%7E=%2f&x=%zz&&", pairSep, "a/b=c/d",
		"n+1=b&n+10=a", "a&%E1%88%B4=1", "k=a%2B%41+&t=%2", "a=b=c&a=1&a=1&k=%7A&k=b", "k=b+c&k=b",
		"a=9&a=8&a=7&a=6&a=5&a=4&a=3&a=2&a=1", "k=a&k=%7B", oddBytes + "/=" + oddBytes + "/", "k=v=",
		"k=%41+%zz&k=a%4&t=%2"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if got, want := canonicalQuery(raw), referenceCanonicalQuery(raw); got != want {
			t.Fatalf("canonicalQuery(%q) = %q, want %q", raw, got, want)
		}
	})
}

// referenceCanonicalQuery decodes each name and value of raw as a form does,
// a malformed escape kept as text, escapes them with awsEscape and sorts the
// pairs by name, then by value.
func referenceCanonicalQuery(raw string) string {
	var pairs [][2]string
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, pairSep)
		pairs = append(pairs, [2]string{awsEscape(formDecoded(k)), awsEscape(formDecoded(v))})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	joined := make([]string, 0, len(pairs))
	for _, p := range pairs {
		joined = append(joined, p[0]+pairSep+p[1])
	}
	return strings.Join(joined, "&")
}

// formDecoded returns s decoded as a form value, or s when it is malformed.
func formDecoded(s string) string {
	if dec, err := url.QueryUnescape(s); err == nil {
		return dec
	}
	return s
}

// awsEscape is the reference AWS encoding of s: every byte but A-Z a-z 0-9 - _
// . ~ as upper-case %HH, which url.QueryEscape writes but for a space.
func awsEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// TestFormByte refuses a '%' without two hex digits after it with no byte nor width.
func TestFormByte(t *testing.T) {
	for _, in := range []string{"%", "%4", "%4g", "%g4", "%+4"} {
		if c, width, ok := formByte(in); c != 0 || width != 0 || ok {
			t.Errorf("formByte(%q) = %q, %d, %t; want 0, 0, false", in, c, width, ok)
		}
	}
}

func TestCanonicalHeaders(t *testing.T) {
	r := newReq(t, http.MethodGet, "https://h.example/", http.NoBody)
	r.Host = "h.example"
	r.Header["X-B"] = []string{" 1  2 ", "3"}
	r.Header["x-b"] = []string{"4"}
	r.Header["A-Empty"] = []string{}
	r.Header.Set("Z", "z")
	for _, hop := range hopByHop() {
		r.Header.Set(hop, "1")
	}
	r.Header["connection"] = []string{" X-Hop ,, close", "x-gone"}
	r.Header.Set("X-Hop", "dropped")
	r.Header["X-GONE"] = []string{"dropped"}
	const want = "host:h.example\nx-b:1 2,3,4\nz:z\n"
	for range mapWalks { // the header map is walked in a new order every time
		if canonical, signed := canonicalHeaders(r); canonical != want || signed != "host;x-b;z" {
			t.Fatalf("canonicalHeaders = %q, %q, want %q, %q", canonical, signed, want, "host;x-b;z")
		}
	}
}

// hopByHop returns the headers that a proxy or the transport may drop or
// rewrite, in the case a request map holds them.
func hopByHop() []string {
	return []string{
		"Authorization", "Content-Length", "Cookie", "Expect", "User-Agent", "X-Amzn-Trace-Id", connectionHeader,
		"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer",
		"Transfer-Encoding", "Upgrade",
	}
}

// FuzzCanonicalHeaders checks canonicalHeaders against a reference over the
// "name:value" lines of block: host and the signable headers by sorted
// lower-case name, the trimmed values of one name joined by commas.
func FuzzCanonicalHeaders(f *testing.F) {
	f.Add("h.example", "X-B: 1  2 \nx-b:4\nZ:z\nAuthorization:secret\nHost:other\nuser-agent:u")
	f.Add(" ", "a:\n:b\nA:c\nB: \t x  y \u00a0")
	f.Add("", "connect\u0130on:x-a\nX-A:a\nConnectiox:x-b\nX-B:b\nconnection:x-c\nX-C:c\nCONNECTION:x-d\nX-D:d")
	f.Add("", "ho\u017ft:")
	f.Add("h.example", "A:1\na:2\nB:1\nb:2\nC:1\nc:2\nD:1\nd:2\nT:a  \t    b")
	f.Add("", ":b\nConnection: \tA ,,close\nA:1\nConnecting:x-d\nX-D:d\n@AZ[`az{:3\n\x80B:4\n\u212Aeep-Alive:5")
	f.Add("h.example", "Connection:host\nA-B\x7f:1")
	f.Add("h.example", "X-A:a\xff/  B"+oddBytes+"/\nX-A:a  b=\nX-B:\xff/\n"+unreservedChars+"1:a\n"+
		unreservedChars+"2:b\nConnection:"+unreservedChars+"2")
	f.Add("h.example", strings.Join(strings.Split("a b c d e f g h i j k l m n o p q r s t", " "), ":1\n"))
	f.Fuzz(func(t *testing.T, host, block string) {
		r := &http.Request{Host: host, Header: http.Header{}}
		for line := range strings.SplitSeq(block, "\n") {
			name, value, _ := strings.Cut(line, ":")
			r.Header[name] = append(r.Header[name], value)
		}
		wantCanonical, wantSignedHeaders := referenceCanonicalHeaders(host, r.Header)
		if canonical, signed := canonicalHeaders(r); canonical != wantCanonical || signed != wantSignedHeaders {
			t.Fatalf("canonicalHeaders(%q, %q) = %q, %q, want %q, %q", host, block, canonical, signed, wantCanonical,
				wantSignedHeaders)
		}
	})
}

// referenceCanonicalHeaders builds the canonical headers of a request to host carrying
// h, one name at a time in byte order: host and every header but those that lower-case
// to a name of hopByHop or to host, and those a Connection header names in any case.
func referenceCanonicalHeaders(host string, h http.Header) (canonical, signed string) {
	values := map[string][]string{}
	add := func(lower, v string) {
		words := strings.FieldsFunc(strings.TrimSpace(v), func(r rune) bool { return r == ' ' })
		values[lower] = append(values[lower], strings.Join(words, " "))
	}
	add("host", host)
	options := connectionOptions(h)
	unsigned := strings.Split("host,"+strings.ToLower(strings.Join(hopByHop(), ",")), ",")
	for _, name := range slices.Sorted(maps.Keys(h)) {
		lower := strings.ToLower(name)
		if slices.Contains(unsigned, lower) ||
			slices.ContainsFunc(options, func(o string) bool { return strings.EqualFold(o, lower) }) {
			continue
		}
		for _, v := range h[name] {
			add(lower, v)
		}
	}
	var b strings.Builder
	names := slices.Sorted(maps.Keys(values))
	for _, lower := range names {
		b.WriteString(lower + ":" + strings.Join(values[lower], ",") + "\n")
	}
	return b.String(), strings.Join(names, ";")
}

// connectionOptions returns the non-empty comma-separated options of every
// header of h whose name folds to Connection, trimmed of blanks.
func connectionOptions(h http.Header) []string {
	var options []string
	for name, vals := range h {
		if !strings.EqualFold(name, connectionHeader) {
			continue
		}
		for _, v := range vals {
			for option := range strings.SplitSeq(v, ",") {
				if option = strings.Trim(option, " \t\r\n"); option != "" {
					options = append(options, option)
				}
			}
		}
	}
	return options
}

// TestNameBytes counts the bytes of every header name.
func TestNameBytes(t *testing.T) {
	if got := nameBytes(http.Header{"A": nil, "Bc": {"x"}, "": {"y"}}); got != len("ABc") {
		t.Fatalf("nameBytes = %d, want 3", got)
	}
}

// TestAWSEncodePathAllocs writes a path without an escape into one buffer.
func TestAWSEncodePathAllocs(t *testing.T) {
	plain := strings.Repeat("/plain", shortPathLen)
	assertAllocs(t, 1, func() { awsEncodePath(plain) })
}

// FuzzAppendQueryComponent checks appendQueryComponent, after a prefix,
// against url.QueryUnescape and url.QueryEscape.
func FuzzAppendQueryComponent(f *testing.F) {
	for _, seed := range []string{"", "a/b/", "=+*%:é ", unreservedChars, "%41+%zz", "a%4", "%e1%88%b4",
		"=*:é a+%2B%41=", "/%\x00\xff~"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, want := appendQueryComponent([]byte(pairSep), in), pairSep+awsEscape(formDecoded(in))
		if string(got) != want {
			t.Fatalf("appendQueryComponent(=, %q) = %q, want %q", in, got, want)
		}
	})
}

func FuzzAWSEncodePath(f *testing.F) {
	for _, seed := range []string{"", "/", "a b/c", "//x//", lambdaInvokePath, "/=+*%:\u00e9\x00\xff", " x="} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		segments := strings.Split(in, slash)
		for i, segment := range segments {
			segments[i] = awsEscape(segment)
		}
		if got, want := awsEncodePath(in), strings.Join(segments, slash); got != want {
			t.Fatalf("awsEncodePath(%q) = %q, want %q", in, got, want)
		}
	})
}

// sha256Hex is the reference lower-case hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// keyedWith reports whether k is the iam key of date: its scope, its
// Authorization prefix and the MAC of the key derived for date, the HMAC-SHA256
// chain over date, region, service and aws4_request.
func keyedWith(k *datedKey, secretKey, date string) bool {
	key := []byte("AWS4" + secretKey)
	for _, part := range []string{date, testRegion, serviceIAM, "aws4_request", testData} {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	scope := date + "/us-east-1/iam/aws4_request"
	return k.date == date && k.scope == scope &&
		k.authPrefix == "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"+scope+", SignedHeaders=" &&
		bytes.Equal(k.mac.Sum(nil, []byte(testData)), key)
}

func TestSigV4SigningKey(t *testing.T) {
	s := newTestSigV4(t, serviceIAM, "")
	first := s.signingKey(iamExampleDate)
	if again := s.signingKey(iamExampleDate); again != first {
		t.Fatalf("signingKey(same date) = %p, want %p: the key derived once", again, first)
	}
	if next := s.signingKey(iamNextDate); !keyedWith(next, awsExampleKey, iamNextDate) {
		t.Fatalf("next day signingKey = %+v, want the MAC of the 20120216 key", next)
	}
	if back := s.signingKey(iamExampleDate); !keyedWith(back, awsExampleKey, iamExampleDate) {
		t.Fatalf("signingKey(day before) = %+v, want the MAC of the 20120215 key", back)
	}
	const long = " \x01\xff" + awsExampleKey + awsExampleKey + "="
	s = newTestSigV4(t, serviceIAM, "")
	s.cfg.SecretKey = secret.New(long)
	if k := s.signingKey(iamExampleDate); !keyedWith(k, long, iamExampleDate) {
		t.Fatalf("signingKey of the secret %q = %+v, want the MAC of its key", long, k)
	}
}

// TestSigV4KeyAfterInterleaved pauses a signer of one day after its load, which found
// the key of its day or none, while one of the next day publishes: the paused one gets
// the key it found, or derives that of its day, and publishes nothing.
func TestSigV4KeyAfterInterleaved(t *testing.T) {
	for _, found := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s := newTestSigV4(t, serviceIAM, "")
			var first *datedKey
			if found {
				first = s.signingKey(iamExampleDate)
			}
			resume := pauseAfter(s.key.Load, func(k *datedKey) *datedKey { return s.keyAfter(k, iamExampleDate) })
			other := s.signingKey(iamNextDate)
			paused := resume()
			if !keyedWith(paused, awsExampleKey, iamExampleDate) || found && paused != first || s.key.Load() != other {
				t.Fatalf("paused signer that found %+v got %+v with %+v published; want the key of its day, the one "+
					"found if any, and %+v published", first, paused, s.key.Load(), other)
			}
		})
	}
}

// signAllocs is what the signer of TestSigV4SignAllocs spends, after the day's
// signing key is derived, on each request of that test with at most signedPairs
// query pairs and, once signed, signedNames header names.
const signAllocs = 13

// The most query pairs and header names signAllocs covers.
const (
	signedPairs = 8
	signedNames = 15
)

// TestSigV4SignAllocs signs at signAllocs one pair, five escaped pairs with five
// headers, Connection included, and eight pairs with 15 header names; a ninth
// pair or a sixteenth name costs one more.
func TestSigV4SignAllocs(t *testing.T) {
	s := newTestSigV4(t, testService, "")
	// request returns a bodiless GET of n query pairs whose header map, once
	// signed, holds names names: X-Amz-Date, Authorization and X-<i> headers.
	request := func(n, names int) *http.Request {
		pairs := make([]string, n)
		for i := range pairs {
			pairs[i] = "p" + strconv.Itoa(i) + "=v"
		}
		r := newReq(t, http.MethodGet, "https://example.amazonaws.com/p?"+strings.Join(pairs, "&"), http.NoBody)
		for i := range names - 2 {
			r.Header.Set("X-"+strconv.Itoa(i), "v")
		}
		return r
	}
	five := newReq(t, http.MethodGet, "https://example.amazonaws.com/p?e=::&d=a+b&c=%2F%2f&b=%E1%88%B4&a=%zz",
		http.NoBody)
	for _, name := range []string{"X-One", "X-Two", "Content-Type", "x-lower"} {
		five.Header.Set(name, "v  v")
	}
	five.Header.Set(connectionHeader, "X-Two")
	for _, tc := range []struct {
		r      *http.Request
		allocs float64
	}{
		{request(1, 2), signAllocs}, {five, signAllocs}, {request(signedPairs, signedNames), signAllocs},
		{request(signedPairs+1, signedNames), signAllocs + 1}, {request(signedPairs, signedNames+1), signAllocs + 1},
	} {
		assertAllocs(t, tc.allocs, func() {
			if err := s.Sign(t.Context(), tc.r); err != nil {
				t.Fatalf(wantSigned, err)
			}
		})
	}
	if want := "a=%25zz&b=%E1%88%B4&c=%2F%2F&d=a%20b&e=%3A%3A"; five.URL.RawQuery != want {
		t.Fatalf("signed query = %q, want %q", five.URL.RawQuery, want)
	}
}

// TestSigV4SignSignsWhatArrives sends signed requests that carry every header
// a proxy or the transport may drop or rewrite, over HTTP/2 and through a
// reverse proxy: each header the signature lists arrives as it was sent.
func TestSigV4SignSignsWhatArrives(t *testing.T) {
	arrived := make(chan http.Header, 1)
	record := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	})
	h2 := httptest.NewUnstartedServer(record)
	h2.EnableHTTP2 = true
	h2.StartTLS()
	t.Cleanup(h2.Close)
	backend := serve(t, record)
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("Parse(%q) = %v, want a URL", backend.URL, err)
	}
	proxy := serve(t, httputil.NewSingleHostReverseProxy(target).ServeHTTP)
	for _, tc := range []struct {
		via, rawURL, connection string
		base                    http.RoundTripper
	}{
		{"HTTP/2", h2.URL, "keep-alive", h2.Client().Transport},
		{"a proxy", proxy.URL, "close, X-Hop", proxy.Client().Transport},
	} {
		r := newReq(t, http.MethodGet, tc.rawURL+"/p?a=1", http.NoBody)
		for name, value := range map[string]string{
			connectionHeader: tc.connection, "Keep-Alive": "timeout=5", "Proxy-Connection": "keep-alive",
			"Te": "trailers", "Proxy-Authorization": "Basic eDp5", "Trailer": "X-T", "Cookie": "a=1;b=2", "X-Hop": "1",
			"X-Kept": "k",
		} {
			r.Header.Set(name, value)
		}
		resp, err := NewTransport(tc.base, newTestSigV4(t, testService, "")).RoundTrip(r)
		if err != nil {
			t.Fatalf("via %s: RoundTrip = %v, want an answer", tc.via, err)
		}
		closeResponse(t, resp)
		checkArrived(t, tc.via, r.Header, <-arrived)
	}
}

// checkArrived fails unless every header but host that the signature of got
// lists arrived with the values sent carried, x-amz-date set by the signer,
// and x-kept is among them.
func checkArrived(t *testing.T, via string, sent, got http.Header) {
	t.Helper()
	_, list, _ := strings.Cut(got.Get(authorization), "SignedHeaders=")
	list, _, _ = strings.Cut(list, ",")
	for name := range strings.SplitSeq(list, ";") {
		want := sent.Values(name)
		switch name {
		case "host":
			continue
		case "x-amz-date":
			want = got.Values(name)
		}
		if !slices.Equal(got.Values(name), want) || len(want) == 0 {
			t.Errorf("via %s: signed %s arrived as %q, sent as %q", via, name, got.Values(name), want)
		}
	}
	if !strings.Contains(list, "x-kept") {
		t.Errorf("via %s: SignedHeaders=%s, want x-kept signed", via, list)
	}
}

func TestCanonicalHeadersAllocs(t *testing.T) {
	r := newReq(t, http.MethodGet, "https://h.example/", http.NoBody)
	// 81 bytes of canonical headers and 25 of signed ones: bounds one byte
	// short would fall into the 80- and 24-byte size classes and grow a list.
	r.Header.Set(headerAmzDate, awsExampleStamp)
	r.Header.Set("X-Custom", strings.Repeat("k", longHeaderValue))
	assertAllocs(t, canonicalAllocs, func() { canonicalHeaders(r) })
	// One slice, made for all of them, holds the fields the stack cannot sort. Their names
	// hold the last ASCII byte.
	const manyFields = 37
	many := &http.Request{Host: "h.example", Header: http.Header{}}
	for i := range manyFields {
		many.Header.Set("X-Field\x7f"+strconv.Itoa(i), testLetter)
	}
	assertAllocs(t, canonicalAllocs+1, func() { canonicalHeaders(many) })
}

// BenchmarkWriteLowerName lowers the header names of a signed request into one
// buffer, against strings.ToLower, which allocates each name.
func BenchmarkWriteLowerName(b *testing.B) {
	names := []string{headerContentType, headerAmzDate, "X-Amz-Security-Token", headerContentSHA}
	size := 0
	for _, name := range names {
		size += len(name)
	}
	lowerAll := func() []string {
		var arena strings.Builder
		arena.Grow(size)
		lowered := make([]string, 0, len(names))
		for _, name := range names {
			lowered = append(lowered, writeLowerName(&arena, name))
		}
		return lowered
	}
	toLowerAll := func() []string {
		lowered := make([]string, 0, len(names))
		for _, name := range names {
			lowered = append(lowered, strings.ToLower(name))
		}
		return lowered
	}
	if got, want := lowerAll(), toLowerAll(); !slices.Equal(got, want) {
		b.Fatalf("writeLowerName = %q, want %q", got, want)
	}
	for name, lower := range map[string]func() []string{"writeLowerName": lowerAll, "strings.ToLower": toLowerAll} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				lower()
			}
		})
	}
}

func BenchmarkHexString(b *testing.B) {
	sum := sha256.Sum256([]byte(testData))
	if got, want := hexString(sum[:]), hex.EncodeToString(sum[:]); got != want {
		b.Fatalf("hexString = %s, want %s", got, want)
	}
	for name, encode := range map[string]func([]byte) string{
		"hexString": hexString, "hex.EncodeToString": hex.EncodeToString,
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				encode(sum[:])
			}
		})
	}
}

func BenchmarkJoinLines(b *testing.B) {
	lines := strings.Split(iamCanonical, newline)
	if got := joinLines(lines...); string(got) != iamCanonical {
		b.Fatalf("joinLines = %q, want %q", got, iamCanonical)
	}
	for name, join := range map[string]func() []byte{
		"joinLines":    func() []byte { return joinLines(lines...) },
		"strings.Join": func() []byte { return []byte(strings.Join(lines, newline)) },
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			var joined []byte
			for b.Loop() {
				joined = join()
			}
			if string(joined) != iamCanonical {
				b.Fatalf("%s = %q, want %q", name, joined, iamCanonical)
			}
		})
	}
}

// BenchmarkAppendQueryComponent encodes an escaped query value into a reused
// buffer, against url.QueryUnescape and url.QueryEscape.
func BenchmarkAppendQueryComponent(b *testing.B) {
	const component = "arn%3Aaws%3As3%3A%3A%3Abucket%2Fkey+name~1"
	buf := make([]byte, 0, encodedWidth*len(component))
	if got, want := string(appendQueryComponent(buf, component)), awsEscape(formDecoded(component)); got != want {
		b.Fatalf("appendQueryComponent = %q, want %q", got, want)
	}
	b.Run("appendQueryComponent", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			buf = appendQueryComponent(buf[:0], component)
		}
	})
	b.Run("url", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			awsEscape(formDecoded(component))
		}
	})
}

// BenchmarkPlainSegments scans a Lambda invoke path once, against two
// strings.Contains.
func BenchmarkPlainSegments(b *testing.B) {
	const p = slash + lambdaInvokePath
	for name, plain := range map[string]func(string) bool{
		"plainSegments": plainSegments, "strings.Contains": referencePlainSegments,
	} {
		if !plain(p) {
			b.Fatalf("%s(%q) = false, want true", name, p)
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				plain(p)
			}
		})
	}
}

func BenchmarkSigV4Sign(b *testing.B) {
	s := newTestSigV4(b, testService, "")
	r := newReq(b, http.MethodGet, "https://example.amazonaws.com/p?x=1", http.NoBody)
	if err := s.Sign(b.Context(), r); err != nil {
		b.Fatalf(wantSigned, err)
	}
	auth := r.Header.Get(authorization)
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") ||
		!strings.Contains(auth, "/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=") {
		b.Fatalf("Authorization = %q, want a SigV4 signature of host and x-amz-date", auth)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		own := r.Clone(r.Context())
		for pb.Next() {
			if err := s.Sign(own.Context(), own); err != nil {
				b.Errorf(wantSigned, err)
				return
			}
		}
	})
}

func BenchmarkSigV4SignBody(b *testing.B) {
	s := newTestSigV4(b, serviceS3, awsExampleSTS)
	body := strings.Repeat(testLetter, 4<<10)
	r := newReq(b, http.MethodPut, "https://bucket.s3.amazonaws.com/k?b=2&a=1", strings.NewReader(body))
	if err := s.Sign(b.Context(), r); err != nil {
		b.Fatalf(wantSigned, err)
	}
	if got, want := r.Header.Get(headerContentSHA), sha256Hex([]byte(body)); got != want {
		b.Fatalf("X-Amz-Content-Sha256 = %q, want %q", got, want)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		own := r.Clone(r.Context())
		for pb.Next() {
			if err := s.Sign(own.Context(), own); err != nil {
				b.Errorf(wantSigned, err)
				return
			}
		}
	})
}

// ExampleNewSigV4 signs every request of an http.Client for API Gateway.
func ExampleNewSigV4() {
	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		fmt.Println(strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"))
	}))
	accessKeyID, secretKey := "AKIDEXAMPLE", secret.New("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
	signer, err := NewSigV4(&SigV4Config{
		AccessKey: accessKeyID,
		SecretKey: secretKey,
		Region:    "us-east-1",
		Service:   "execute-api",
	})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: NewTransport(nil, signer)}
	defer api.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, api.URL, http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := resp.Body.Close(); err != nil {
		fmt.Println(err)
	}
	// Output: true
}
