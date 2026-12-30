package authware

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The organization of the DN tests, CN=admin,O=corp, the arc of the surname
// attribute, the largest arc of a parsed certificate and the emailAddress type.
const (
	testOrg    = "corp"
	arcSurname = 4
	maxArc     = 1<<arcBits - 1
	emailType  = "1.2.840.113549.1.9.1"
)

// otherArc ends a dotted type, and intValue is an attribute value that is not a
// string.
const (
	otherArc = 3
	intValue = 7
)

// escapedCN is the entry of the common name #a,b+c"d;e\#f\ and escapedDN the DN of the
// common name a,OU=x and the organization corp.
const (
	escapedCN = `\#a\,b\+c\"d\;e\\#f\\`
	escapedDN = `CN=a\,OU=x,O=corp`
)

// renderedDNAllocs is what admitting a certificate by its two-attribute DN
// allocates: the rendered DN and the identity.
const renderedDNAllocs = 9

// x520 returns the X.520 attribute type 2.5.4.arc.
func x520(arc int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{arcJointISOITUT, arcDS, arcAttributeType, arc}
}

// TestMTLSAuthenticator admits a certificate by an allowed name, its DN before its
// common name, each as its entry escapes it, or by its pinned key, which reports
// its DN when a chain proves it and it repeats no single-valued type, else its pin.
func TestMTLSAuthenticator(t *testing.T) {
	const key = "spki-pinned"
	pin := sha256.Sum256([]byte(key))
	pins := [][]byte{pin[:], make([]byte, sha256.Size)}
	slices.Reverse(pins)
	a := newMTLSAuthenticator(MTLSConfig{
		AllowedSubjects: []string{testCN, escapedCN, testAdmin, testAdminDN, escapedDN, "O=" + testOrg},
		AllowedSPKIPins: pins,
	})
	pinSubject := "sha256/" + base64.StdEncoding.EncodeToString(pin[:])
	pins[1][0]++
	pinned := func(cn string, org ...string) *x509.Certificate {
		return mustSubjectCert(pkix.Name{CommonName: cn, Organization: org}.ToRDNSequence(), key)
	}
	repeated := func(arc int) *x509.Certificate {
		oid := x520(arc)
		return mustSubjectCert(pkix.RDNSequence{{{Type: oid, Value: "evil"}}, {{Type: oid, Value: testCN}}}, key)
	}
	tests := []struct {
		name    string
		cert    *x509.Certificate
		request func(testing.TB, *x509.Certificate) *http.Request
		subject string
	}{
		{"cn", testCert(testCN), verifiedMTLSRequest, testCN},
		{"escaped cn", testCert(`#a,b+c"d;e\#f\`), verifiedMTLSRequest, `#a,b+c"d;e\#f\`},
		{"dn, its cn allowed too", testCert(testAdmin, testOrg), verifiedMTLSRequest, testAdminDN},
		{"escaped dn", testCert("a,OU=x", testOrg), verifiedMTLSRequest, escapedDN},
		{"dn without a cn", testCert("", testOrg), verifiedMTLSRequest, "O=" + testOrg},
		{"pin with chain, no cn", pinned("", "pinned"), verifiedMTLSRequest, "O=pinned"},
		{"pin with chain, allowed cn", pinned(testCN, testOrg), verifiedMTLSRequest, testCN},
		{"pin with chain, two common names", repeated(arcCommonName), verifiedMTLSRequest, pinSubject},
		{"pin without chain, two common names", repeated(arcCommonName), mtlsRequest, pinSubject},
		{"pin without chain, allowed dn", pinned(testAdmin, testOrg), mtlsRequest, pinSubject},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, e := a.authenticate(tc.request(t, tc.cert))
			if e != nil || id.Subject() != tc.subject || id.Mode() != ModeMTLS || id.PeerCertificate() != tc.cert {
				t.Fatalf("authenticate = %+v, %v, want an mTLS identity of %s", id, e, tc.subject)
			}
			if got, want := HasSubject(testAdminDN).Allow(id), tc.subject == testAdminDN; got != want {
				t.Fatalf("HasSubject(%s).Allow(%+v) = %t, want %t", testAdminDN, id, got, want)
			}
		})
	}
}

// TestMTLSAuthenticatorPinBesideNames reports the pin of a key without a chain, or with
// one that proves a DN of two lines, where common names alone are allowed beside it:
// one digest starts and ends with a zero byte, the other with a space and a line break.
func TestMTLSAuthenticatorPinBesideNames(t *testing.T) {
	for key, request := range map[string]func(testing.TB, *x509.Certificate) *http.Request{
		"spki-41428": mtlsRequest, "spki-256868": verifiedMTLSRequest,
	} {
		pin := sha256.Sum256([]byte(key))
		a := newMTLSAuthenticator(MTLSConfig{AllowedSubjects: []string{testCN}, AllowedSPKIPins: [][]byte{pin[:]}})
		r := request(t, mustSubjectCert(pkix.Name{CommonName: "ad\nmin"}.ToRDNSequence(), key))
		want := "sha256/" + base64.StdEncoding.EncodeToString(pin[:])
		if id, e := a.authenticate(r); e != nil || id.Subject() != want {
			t.Errorf("authenticate with %d chains = %+v, %v, want the subject %s", len(r.TLS.VerifiedChains), id, e,
				want)
		}
	}
}

// TestMTLSAuthenticatorRejects refuses a certificate whose name and key are not
// allowed, though the name, the DN or the key of its issuer, sent after it, is.
func TestMTLSAuthenticatorRejects(t *testing.T) {
	const rejected = "client certificate rejected"
	a := newMTLSAuthenticator(MTLSConfig{
		AllowedSubjects: []string{testCN, testAdminDN, escapedCN, escapedDN, "issuer", "CN=issuer"},
	})
	tests := []struct {
		name    string
		cert    *x509.Certificate
		request func(testing.TB, *x509.Certificate) *http.Request
		want    error
		text    string
	}{
		{"cn without chain", testCert(testCN), mtlsRequest, ErrInvalidCredentials, rejected},
		{"dn without chain", testCert(testAdmin, testOrg), mtlsRequest, ErrInvalidCredentials, rejected},
		{"dn spelled as cn", testCert(testAdminDN), verifiedMTLSRequest, ErrInvalidCredentials, rejected},
		{"cn of dn entry", testCert(testAdmin), verifiedMTLSRequest, ErrInvalidCredentials, rejected},
		{"cn spelled as its entry", testCert(escapedCN), verifiedMTLSRequest, ErrInvalidCredentials, rejected},
		{"dn its entry spells unescaped", mustSubjectCert(pkix.Name{CommonName: "a", OrganizationalUnit: []string{"x"},
			Organization: []string{testOrg}}.ToRDNSequence(), "spki"), verifiedMTLSRequest, ErrInvalidCredentials,
			rejected},
		{"no certificate", nil, mtlsRequest, ErrMissingCredentials, "no client certificate"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, e := a.authenticate(tc.request(t, tc.cert))
			if id != nil || e == nil || !errors.Is(e, tc.want) || e.msg != tc.text {
				t.Fatalf("authenticate = %+v, %v, want nil, %v: %s", id, e, tc.want, tc.text)
			}
		})
	}
	pin := sha256.Sum256([]byte("issuer"))
	pinned := newMTLSAuthenticator(MTLSConfig{AllowedSPKIPins: [][]byte{pin[:]}})
	for name, tc := range map[string]struct {
		a    *mtlsAuthenticator
		r    *http.Request
		want error
	}{
		"unpinned key": {pinned, verifiedMTLSRequest(t, testCert("other")), ErrInvalidCredentials},
		"plain HTTP":   {a, newReq(t, http.MethodGet, "/", http.NoBody), ErrMissingCredentials},
	} {
		if id, e := tc.a.authenticate(tc.r); id != nil || e == nil || !errors.Is(e, tc.want) {
			t.Fatalf("authenticate(%s) = %+v, %v, want nil, %v", name, id, e, tc.want)
		}
	}
}

// TestMTLSAuthenticatorExact refuses a verified certificate whose common name or DN is
// near an allowed one.
func TestMTLSAuthenticatorExact(t *testing.T) {
	a := newMTLSAuthenticator(MTLSConfig{AllowedSubjects: []string{testCN, testAdminDN}})
	refused := func(name pkix.Name) {
		id, e := a.authenticate(verifiedMTLSRequest(t, mustSubjectCert(name.ToRDNSequence(), "spki")))
		if id != nil || e == nil || !errors.Is(e, ErrInvalidCredentials) {
			t.Errorf("authenticate(%s) = %+v, %v, want nil, ErrInvalidCredentials", name, id, e)
		}
	}
	for _, cn := range near(testCN) {
		refused(pkix.Name{CommonName: cn})
	}
	org := []string{testOrg}
	for _, other := range near(testOrg) {
		refused(pkix.Name{CommonName: testAdmin, Organization: []string{other}})
	}
	refused(pkix.Name{SerialNumber: "1", CommonName: testAdmin, Organization: org})
	refused(pkix.Name{Organization: org})
}

// TestMTLSAuthenticatorAmbiguousSubject refuses, its CN or its DN allowed, a verified
// certificate that repeats its common name or serial number, of which pkix.Name keeps
// the last, and admits one that repeats other types or holds types like those two.
func TestMTLSAuthenticatorAmbiguousSubject(t *testing.T) {
	byCN := newMTLSAuthenticator(MTLSConfig{AllowedSubjects: []string{testAdmin}})
	byDN := newMTLSAuthenticator(MTLSConfig{AllowedSubjects: []string{"CN=" + testAdmin}})
	oidCN, oidSerial, oidSurname, oidOrg := x520(arcCommonName), x520(arcSerialNumber), x520(arcSurname),
		x520(arcOrganization)
	other := asn1.ObjectIdentifier{1, arcDS, arcAttributeType, arcCommonName}
	attr := func(oid asn1.ObjectIdentifier, v string) []pkix.AttributeTypeAndValue {
		return []pkix.AttributeTypeAndValue{{Type: oid, Value: v}}
	}
	for name, rdns := range map[string]pkix.RDNSequence{
		"two common names": {attr(other, "s"), attr(oidCN, "evil"), attr(oidSerial, "1"),
			attr(oidCN, testAdmin)},
		"three common names": {attr(oidCN, "a"), attr(oidCN, "b"), attr(oidCN, testAdmin)},
		"two serials":        {attr(oidSerial, "1"), attr(oidSerial, "2"), attr(oidCN, testAdmin)},
		"multi-valued pair":  {append(attr(oidCN, "evil"), attr(oidCN, testAdmin)...)},
	} {
		for allowed, a := range map[string]*mtlsAuthenticator{"CN": byCN, "DN": byDN} {
			if id, e := a.authenticate(verifiedMTLSRequest(t, mustSubjectCert(rdns, "spki"))); id != nil || e == nil ||
				!errors.Is(e, ErrInvalidCredentials) {
				t.Errorf("%s, %s allowed: authenticate = %+v, %v, want nil, ErrInvalidCredentials", name, allowed, id,
					e)
			}
		}
	}
	single := mustSubjectCert(pkix.RDNSequence{attr(oidSurname, "a"), attr(oidSurname, "b"), attr(oidOrg, "a"),
		attr(oidOrg, "b"), attr(append(x520(arcCommonName), arcCommonName), "c"), attr(other, "d"),
		attr(asn1.ObjectIdentifier{arcJointISOITUT, arcAttributeType, arcAttributeType, arcCommonName}, "e"),
		attr(asn1.ObjectIdentifier{arcJointISOITUT, arcDS, arcDS, arcCommonName}, "f"), attr(oidSerial, "1"),
		attr(oidCN, testAdmin),
	}, "spki")
	if id, e := byCN.authenticate(verifiedMTLSRequest(t, single)); e != nil || id.Subject() != testAdmin {
		t.Fatalf("one common name beside other repeated types: authenticate = %v, %v, want admin", id, e)
	}
}

// TestMTLSConfigValidateHeaderValues refuses each allowed subject that admits no
// header value, by the common name it escapes or by its DN, and accepts several
// with an inner space, an inner tab, a letter beyond ASCII or escapes.
func TestMTLSConfigValidateHeaderValues(t *testing.T) {
	validate := func(subjects ...string) error {
		return (&Config{Mode: ModeMTLS, MTLS: MTLSConfig{AllowedSubjects: subjects}}).Validate()
	}
	refused := []string{"evil\r\nSet-Cookie: x", `svc\ `, `\ svc`, `CN=svc\ `, "CN=a\x00b,O=x", "a\x7fb"}
	const unrendered = "trail "
	var want strings.Builder
	for _, s := range refused {
		fmt.Fprintf(&want, "%v: mtls allowed subject %q admits no header value\n", ErrInvalidConfig, s)
	}
	fmt.Fprintf(&want, "%v: mtls allowed subject %q is not written as a subject renders", ErrInvalidConfig, unrendered)
	if err := validate(slices.Concat(refused, []string{unrendered})...); !errors.Is(err, ErrInvalidConfig) ||
		err.Error() != want.String() {
		t.Errorf("Validate = %v, want %s", err, want.String())
	}
	accepted := []string{"svc one", "a\tb", "caf\u00e9", "CN=svc one,O=a\tb", escapedCN, `CN=a\\`}
	if err := validate(accepted...); err != nil {
		t.Errorf("Validate(allowed subjects %q) = %v, want nil", accepted, err)
	}
}

func TestRenderedSubject(t *testing.T) {
	for s, want := range map[string]bool{
		testCN: true, `x\#`: false, `\ `: true, "trail ": false, "a;b": false, `a\`: false, testAdminDN: true,
		`CN=a\,b\,`: true, `\ab"c`: false, `CN=a\`: false, "CN=a=b": true, "CN=x," + emailType + "=a@b.example": false,
		"CN=x,1.3.6.1.4.1.311.60.2.1.3=#13024954":                           true,
		"SERIALNUMBER=1,CN=x,OU=u,O=o,POSTALCODE=p,STREET=s,L=l,ST=st,C=IT": true,
		"CN=admin, O=corp": false, "CN=admin,,O=corp": false, "cn=admin,o=corp": false, "O=corp,CN=admin": false,
		"CN=a+CN=b": false, `CN=a\b`: false, "1.2.3=#0c0161": false, "1.2.4=#130162,1.2.3=#130161": true,
		"CN=\xff": false, "\xff": false, `=\<nil\>`: false, "CN=a+": false, "CN=a,": false, `CN=a\\,O=b`: true,
		"a,b": false, "a+b": false, `a"b`: false, "a<b": false, "a>b": false, "#a": false, " a": false,
	} {
		if got := renderedSubject(s); got != want {
			t.Errorf("renderedSubject(%q) = %t, want %t", s, got, want)
		}
	}
}

// stdlibDN renders name with pkix.Name.String after giving every dotted type's
// value that has a DER encoding as that DER, which every Go version writes
// as # and its hex.
func stdlibDN(name *pkix.Name) string {
	named := []int{arcCommonName, arcSerialNumber, arcCountry, arcLocality, arcProvince, arcStreet,
		arcOrganization, arcOrgUnit, arcPostalCode}
	names := slices.Clone(name.Names)
	for i, atv := range names {
		t := atv.Type
		if len(t) == x520Arcs && t[0] == arcJointISOITUT && t[1] == arcDS && t[2] == arcAttributeType &&
			slices.Contains(named, t[3]) {
			continue
		}
		if der, err := asn1.Marshal(atv.Value); err == nil {
			names[i].Value = asn1.RawValue{FullBytes: der}
		}
	}
	dotted := *name
	dotted.Names = names
	return dotted.String()
}

// TestSubjectDN renders as pkix.Name.String does a value that is no string, of a
// dotted type, as its DER or, when it has none, as text.
func TestSubjectDN(t *testing.T) {
	other := asn1.ObjectIdentifier{1, 2, otherArc}
	n := pkix.Name{CommonName: "x", Names: []pkix.AttributeTypeAndValue{
		{Type: x520(arcCommonName), Value: "x"}, {Type: other, Value: int64(intValue)},
		{Type: x520(arcSurname), Value: "s"}, {Type: other, Value: nil},
	}}
	if got, want := subjectDN(&n), stdlibDN(&n); got != want {
		t.Fatalf("subjectDN = %q, want %q", got, want)
	}
}

// unnamedArc ends an X.520 type that pkix.Name.String writes dotted, not by name.
const unnamedArc = 85

// FuzzSubjectDN renders fuzzed names as the standard library does, and reads
// each rendering of UTF-8 values back as itself.
func FuzzSubjectDN(f *testing.F) {
	f.Add("admin", "corp", "a@b.example", intValue)
	f.Add(` #a,b+c"d\e<f>g;h `, "", "", 0)
	f.Add("a\xff", "+", "\xfe", otherArc)
	f.Add("0", "\x83", "0", unnamedArc)
	f.Add("#", " ", "", 0)
	f.Add("\u00e9 ", "", "", 0)
	f.Add("a", "o;p;q", "", 0)
	f.Fuzz(func(t *testing.T, cn, org, value string, arc int) {
		n := pkix.Name{CommonName: cn, Names: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{1, 2, arc & maxArc}, Value: value},
			{Type: x520(arc & 0xff), Value: org},
		}}
		if org != "" {
			n.Organization = strings.Split(org, ";")
		}
		got := subjectDN(&n)
		if want := stdlibDN(&n); got != want {
			t.Fatalf("subjectDN(%+v) = %q, want %q", n, got, want)
		}
		if got != "" && utf8.ValidString(value) && utf8.ValidString(org) && !renderedSubject(got) {
			t.Fatalf("renderedSubject(%q) = false, want true for a rendered subject", got)
		}
	})
}

// admittedAs requires each authenticator, named by the subjects it allows, to admit
// the certificate of r as want.
func admittedAs(t *testing.T, authenticators map[string]*mtlsAuthenticator, r *http.Request, want string) {
	t.Helper()
	for allowed, a := range authenticators {
		if id, e := a.authenticate(r); e != nil || id.Subject() != want {
			t.Fatalf("with %q allowed: authenticate(%+v, %d chains) = %+v, %v; want %q", allowed,
				r.TLS.PeerCertificates[0].Subject, len(r.TLS.VerifiedChains), id, e, want)
		}
	}
}

// FuzzMTLSAuthenticator admits a pinned key of any name, whatever subjects are allowed
// beside it: its subject is the pin or, on a verified chain and with no type repeated,
// the DN stdlibDN renders when fieldValuePattern matches it.
func FuzzMTLSAuthenticator(f *testing.F) {
	for _, seed := range [][2]string{
		{"pinned", testOrg}, {testAdmin, testOrg}, {"", ""}, {"ad\nmin", ""}, {"admin ", ""}, {" admin", "x"},
		{"a,b", "c\td"}, {"a\x00", "\xff"}, {"caf\u00e9", ""}, {"", " "},
	} {
		f.Add(seed[0], seed[1])
	}
	const key = "spki of a key past the 64 bytes that a cut might keep of its public half"
	pin := sha256.Sum256([]byte(key))
	pinSubject := "sha256/" + base64.StdEncoding.EncodeToString(pin[:])
	authenticators := make(map[string]*mtlsAuthenticator)
	for _, allowed := range [][]string{nil, {testCN}, {testAdminDN}, {testCN, testAdminDN}} {
		authenticators[strings.Join(allowed, "; ")] = newMTLSAuthenticator(MTLSConfig{AllowedSubjects: allowed,
			AllowedSPKIPins: [][]byte{pin[:]}})
	}
	f.Fuzz(func(t *testing.T, cn, org string) {
		if cn == testCN {
			return // its name admits it before its key
		}
		name := pkix.Name{CommonName: cn}
		if org != "" {
			name.Organization = []string{org}
		}
		proven := stdlibDN(&name)
		if !fieldValuePattern.MatchString(proven) {
			proven = pinSubject
		}
		twice := func(arc int) []pkix.AttributeTypeAndValue {
			return slices.Repeat([]pkix.AttributeTypeAndValue{{Type: x520(arc), Value: cn}}, 2)
		}
		for _, names := range [][]pkix.AttributeTypeAndValue{nil, twice(arcCommonName), twice(arcSerialNumber)} {
			if name.Names = names; names != nil {
				proven = pinSubject
			}
			cert := &x509.Certificate{Subject: name, RawSubjectPublicKeyInfo: []byte(key)}
			admittedAs(t, authenticators, verifiedMTLSRequest(t, cert), proven)
			admittedAs(t, authenticators, mtlsRequest(t, cert), pinSubject)
		}
	})
}

func TestX520Name(t *testing.T) {
	for _, tc := range []struct {
		t    asn1.ObjectIdentifier
		want string
	}{
		{x520(arcCommonName), "CN"}, {x520(arcPostalCode), "POSTALCODE"}, {x520(arcSurname), ""},
		{x520(arcPostalCode + 1), ""},
		{x520(-1), ""}, {append(x520(arcCommonName), 1), ""},
		{asn1.ObjectIdentifier{arcJointISOITUT, arcDS, arcAttributeType}, ""},
		{asn1.ObjectIdentifier{1, arcDS, arcAttributeType, arcCommonName}, ""},
		{asn1.ObjectIdentifier{3, arcDS, arcAttributeType, arcCommonName}, ""},
		{asn1.ObjectIdentifier{arcJointISOITUT, 1, arcAttributeType, arcCommonName}, ""},
		{asn1.ObjectIdentifier{arcJointISOITUT, 16, arcAttributeType, arcCommonName}, ""},
		{asn1.ObjectIdentifier{arcJointISOITUT, arcDS, 1, arcCommonName}, ""},
		{asn1.ObjectIdentifier{arcJointISOITUT, arcDS, arcDS, arcCommonName}, ""},
	} {
		if got := x520Name(tc.t); got != tc.want {
			t.Errorf("x520Name(%v) = %q, want %q", tc.t, got, tc.want)
		}
	}
}

func TestParseAttribute(t *testing.T) {
	for attr, want := range map[string]string{
		"CN=a": "2.5.4.3", "2.5.4.4=#130161": "2.5.4.4", "1.2=#130161": "1.2",
		"1.2147483647=#130161": "1.2147483647", "X=y": "", "cn=a": "", "=#130161": "", "1=#130161": "",
		"1.2.=#130161": "", "1.2.-3=#130161": "", "1.2.+3=#130161": "", "1.2.0x3=#130161": "",
		"1.2.2147483648=#130161": "", "1.2.3=130161": "", "1.2.3=#0101ff": "", "1.2.3=#020105": "",
	} {
		atv, ok := parseAttribute(attr)
		refused := !ok && (atv.Type != nil || atv.Value != nil)
		if ok != (want != "") || ok && atv.Type.String() != want || refused {
			t.Errorf("parseAttribute(%q) = %v, %t; want the type %q, or the zero value when refused", attr, atv, ok,
				want)
		}
	}
}

// TestDerString reads the hex of exactly one DER string, and refuses hex of odd
// length, a DER value that is truncated or no string, and bytes after the value.
func TestDerString(t *testing.T) {
	type result struct {
		s  string
		ok bool
	}
	for encoded, want := range map[string]result{
		"130161": {"a", true}, "0c0161": {"a", true}, "0c00": {"", true}, "1301610": {}, "0101ff": {},
		"130261": {}, "13016100": {}, "13016120": {}, "": {},
	} {
		if s, ok := derString(encoded); s != want.s || ok != want.ok {
			t.Errorf("derString(%q) = %q, %t; want %q, %t", encoded, s, ok, want.s, want.ok)
		}
	}
}

// TestUnescaped drops a backslash that escapes nothing, and returns a text without
// one as it is.
func TestUnescaped(t *testing.T) {
	if got := unescaped(`tail\`); got != "tail" {
		t.Errorf(`unescaped(tail\) = %q, want tail`, got)
	}
	assertAllocs(t, 0, func() {
		if got := unescaped(testOrg); got != testOrg {
			t.Fatalf("unescaped(%q) = %q, want it unchanged", testOrg, got)
		}
	})
}

// TestMTLSAuthenticatorRendersTheDNOnce admits a certificate by its allowed
// DN, and a pinned key by the DN its chain proves with a DN allowed or not:
// each renders the DN once.
func TestMTLSAuthenticatorRendersTheDNOnce(t *testing.T) {
	const dn = "CN=pinned,O=corp"
	cert := testCert("pinned", testOrg)
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pins := [][]byte{pin[:]}
	r := verifiedMTLSRequest(t, cert)
	for name, cfg := range map[string]MTLSConfig{
		"allowed DN":              {AllowedSubjects: []string{dn}},
		"pin, no DN allowed":      {AllowedSubjects: []string{testCN}, AllowedSPKIPins: pins},
		"pin, another DN allowed": {AllowedSubjects: []string{testAdminDN}, AllowedSPKIPins: pins},
	} {
		a := newMTLSAuthenticator(cfg)
		if id, e := a.authenticate(r); e != nil || id.Subject() != dn {
			t.Fatalf("%s: authenticate = %+v, %v, want the subject %s", name, id, e, dn)
		}
		assertAllocs(t, renderedDNAllocs, func() {
			if _, e := a.authenticate(r); e != nil {
				t.Errorf("%s: authenticate = %v, want nil", name, e)
			}
		})
	}
}

// BenchmarkSubjectDN renders the DN of a client certificate, against pkix.Name.String.
func BenchmarkSubjectDN(b *testing.B) {
	subject := testCert("admin", testOrg).Subject
	if got, want := subjectDN(&subject), subject.String(); got != want {
		b.Fatalf("subjectDN = %q, want %q", got, want)
	}
	for name, render := range map[string]func() string{
		"subjectDN": func() string { return subjectDN(&subject) }, "pkix.Name.String": subject.String,
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				render()
			}
		})
	}
}

func BenchmarkMTLSAuthenticator(b *testing.B) {
	const cn, dn = "client", "CN=admin,O=" + testOrg
	pinned := testCert("pinned")
	pin := sha256.Sum256(pinned.RawSubjectPublicKeyInfo)
	for _, bc := range []struct {
		name string
		cfg  MTLSConfig
		r    *http.Request
		want string
	}{
		{"common name", MTLSConfig{AllowedSubjects: []string{cn}}, verifiedMTLSRequest(b, testCert(cn)), cn},
		{"subject DN", MTLSConfig{AllowedSubjects: []string{dn}},
			verifiedMTLSRequest(b, testCert("admin", testOrg)), dn},
		{"SPKI pin", MTLSConfig{AllowedSPKIPins: [][]byte{pin[:]}}, mtlsRequest(b, pinned),
			"sha256/" + base64.StdEncoding.EncodeToString(pin[:])},
	} {
		a := newMTLSAuthenticator(bc.cfg)
		b.Run(bc.name, func(b *testing.B) {
			if id, e := a.authenticate(bc.r); e != nil || id.subject != bc.want {
				b.Fatalf("authenticate = %v, %v, want %s", id, e, bc.want)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, e := a.authenticate(bc.r); e != nil {
					b.Fatalf("authenticate = %v, want nil", e)
				}
			}
		})
	}
}

// ExampleMTLSConfig admits a client certificate by its common name over a
// verified chain, or by the SHA-256 pin of its key.
func ExampleMTLSConfig() {
	client, pinned := testCert("client.example"), testCert("anyone")
	pin := sha256.Sum256(pinned.RawSubjectPublicKeyInfo)
	spkiSHA256 := pin[:]
	gate, err := New(&Config{
		Mode: ModeMTLS,
		MTLS: MTLSConfig{
			AllowedSubjects: []string{"client.example", "CN=admin,O=corp"},
			AllowedSPKIPins: [][]byte{spkiSHA256},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, pathRoot, http.NoBody)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{client},
		VerifiedChains: [][]*x509.Certificate{{client}}}
	id, err := gate.Authenticate(r)
	fmt.Println(id.Subject(), err)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{pinned}}
	id, err = gate.Authenticate(r)
	fmt.Println(id.Subject(), err)
	// Output:
	// client.example <nil>
	// sha256/BI1oy9BwcDx6zD32DDP2nf3UUS7j3zekFjDCbOaPfIc= <nil>
}
