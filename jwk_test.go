package authware

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	ktyOct = "oct"
	kidR1  = "r1 of a Long name\x7f, past the 64 bytes that a cut might keep of a text="
)

// Documented spellings of the JWK members that restrict a key's use.
const (
	testMemberUse    = "use"
	testMemberKeyOps = "key_ops"
)

// The RSA key sizes and the smallest public exponent a JWK may carry.
const (
	wantMinRSABits = 2048
	wantMaxRSABits = 8192
	wantMinE       = 3
)

// withMembers returns a copy of model with members replaced; a nil value
// removes the member.
func withMembers(model, members map[string]any) map[string]any {
	out := maps.Clone(model)
	for k, v := range members {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func b64Int(v int64) string {
	return base64.RawURLEncoding.EncodeToString(big.NewInt(v).Bytes())
}

// kindOf returns the key kind of the type of k, or none for another type.
func kindOf(k verificationKey) keyKind {
	switch k.(type) {
	case *rsaKey:
		return kindRSA
	case *ecKey:
		return kindEC
	case *edKey:
		return kindOKP
	case *hmacKey:
		return kindOct
	}
	return ""
}

// TestParseJWK reads keys of every kind, with parameters that start and end in bytes
// that a trim takes for spaces among them.
func TestParseJWK(t *testing.T) {
	enc := base64.RawURLEncoding
	rsaJWK := publicJWK(t, testRSAKey(), map[string]any{memberKid: "r"})
	ecJWK := publicJWK(t, mustECKey(t, elliptic.P256()), nil)
	spaced, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), append(make([]byte, 30), 0xd4, 0xf1))
	if err != nil {
		t.Fatalf("ParseRawPrivateKey = %v, want a key whose x starts with a space and y ends with a line break", err)
	}
	tests := []struct {
		name    string
		members map[string]any
		kind    keyKind
	}{
		{"RSA sig PS384", withMembers(rsaJWK, map[string]any{testMemberUse: "sig", memberAlg: algPS384}), kindRSA},
		{"e 3", withMembers(rsaJWK, map[string]any{memberE: b64Int(3)}), kindRSA},
		{"e 2^31-1", withMembers(rsaJWK, map[string]any{memberE: b64Int(1<<31 - 1)}), kindRSA},
		{"spaces in e", withMembers(rsaJWK, map[string]any{memberE: enc.EncodeToString([]byte(" \x00\r"))}), kindRSA},
		{"2048 bits after a zero byte", withMembers(rsaJWK, map[string]any{memberN: enc.EncodeToString(append([]byte{0},
			bytes.Repeat([]byte{0xff}, 256)...))}), kindRSA},
		{"8192 bits", withMembers(rsaJWK, map[string]any{memberN: enc.EncodeToString(bytes.Repeat([]byte{0xff},
			1024))}),
			kindRSA},
		{"RSA with crv", withMembers(rsaJWK, map[string]any{testMemberCrv: crvP256, memberAlg: algRS256}), kindRSA},
		{"extra members", withMembers(rsaJWK, map[string]any{"x5c": []string{"ignored"}, "ext": true}), kindRSA},
		{"EC ES256", withMembers(ecJWK, map[string]any{memberAlg: algES256, memberKid: "e"}), kindEC},
		{"spaces in x and y", publicJWK(t, spaced, nil), kindEC},
		{"spaces in the Ed25519 x", map[string]any{testMemberKty: kindOKP, testMemberCrv: crvEd25519,
			memberX: enc.EncodeToString([]byte(" " + strings.Repeat("x", 30) + "\n")), memberAlg: algEdDSA}, kindOKP},
	}
	for _, tc := range tests {
		k, err := parseJWK(mustJSON(t, tc.members))
		if err != nil || kindOf(k.key) != tc.kind || k.kid != stringMember(tc.members, memberKid) ||
			k.algName != stringMember(tc.members, memberAlg) {
			t.Errorf("%s: parseJWK = %+v, %v, want a key of kind %s", tc.name, k, err, tc.kind)
		}
	}
}

func TestParseJWKRejects(t *testing.T) {
	enc := base64.RawURLEncoding
	rsaJWK := publicJWK(t, testRSAKey(), nil)
	ecPriv := mustECKey(t, elliptic.P256())
	ecJWK := publicJWK(t, ecPriv, nil)
	point, err := ecPriv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("Bytes = %v, want the point", err)
	}
	edJWK := publicJWK(t, mustEdKey(t), nil)
	shortX := map[string]any{memberX: enc.EncodeToString(point[1:32]), memberY: enc.EncodeToString(point[32:])}
	longX := map[string]any{memberX: enc.EncodeToString(point[1:34]), memberY: enc.EncodeToString(point[34:])}
	wideXY := map[string]any{memberX: enc.EncodeToString(slices.Concat([]byte{0}, point[1:33])),
		memberY: enc.EncodeToString(slices.Concat([]byte{0}, point[33:]))}
	refusedBy := func(curve elliptic.Curve, point ...[]byte) string {
		_, refusal := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat(point...))
		return refusal.Error()
	}
	over := make([]byte, 1024)
	tests := []struct {
		text    string // the refusal, after its class
		members map[string]any
	}{
		{`use "enc"`, withMembers(rsaJWK, map[string]any{testMemberUse: "enc"})},
		{`alg "ES256" does not fit the key`, withMembers(rsaJWK, map[string]any{memberAlg: algES256})},
		{`alg "HS256" does not fit the key`, withMembers(rsaJWK, map[string]any{memberAlg: algHS256})},
		{`alg "RSA-OAEP" does not fit the key`, withMembers(rsaJWK, map[string]any{memberAlg: "RSA-OAEP"})},
		{"RSA modulus of 2047 bits", withMembers(rsaJWK, map[string]any{
			memberN: enc.EncodeToString(slices.Concat([]byte{0x7f}, bytes.Repeat([]byte{0xff}, 255))),
		})},
		{"RSA modulus of 8193 bits", withMembers(rsaJWK, map[string]any{
			memberN: enc.EncodeToString(slices.Concat([]byte{1}, over)),
		})},
		{`kty "oct"`, withMembers(rsaJWK, map[string]any{testMemberKty: ktyOct, "k": "c2VjcmV0"})},
		{`kty "rsa"`, withMembers(rsaJWK, map[string]any{testMemberKty: "rsa"})},
		{`alg "ES384" does not fit the key`, withMembers(ecJWK, map[string]any{memberAlg: algES384})},
		{refusedBy(elliptic.P384(), point), withMembers(ecJWK, map[string]any{testMemberCrv: crvP384})},
		{refusedBy(elliptic.P256(), point[:33], point[1:33]),
			withMembers(ecJWK, map[string]any{memberY: ecJWK[memberX]})},
		{`crv "p-256"`, withMembers(ecJWK, map[string]any{testMemberCrv: "p-256"})},
		{`crv "P-224"`, publicJWK(t, mustECKey(t, elliptic.P224()), nil)},
		{"EC coordinates of 31 and 33 bytes", withMembers(ecJWK, shortX)},
		{"EC coordinates of 33 and 31 bytes", withMembers(ecJWK, longX)},
		{refusedBy(elliptic.P256(), []byte{4, 0}, point[1:33], []byte{0}, point[33:]), withMembers(ecJWK, wideXY)},
		{`crv "ED25519"`, withMembers(edJWK, map[string]any{testMemberCrv: "ED25519"})},
		{`crv "Ed25519ph"`, withMembers(edJWK, map[string]any{testMemberCrv: "Ed25519ph"})},
		{`crv "xEd25519"`, withMembers(edJWK, map[string]any{testMemberCrv: "xEd25519"})},
		{"Ed25519 key of 31 bytes", withMembers(edJWK, map[string]any{memberX: enc.EncodeToString(make([]byte, 31))})},
		{"Ed25519 key of 33 bytes", withMembers(edJWK, map[string]any{memberX: enc.EncodeToString(make([]byte, 33))})},
	}
	for _, tc := range tests {
		k, refusal := parseJWK(mustJSON(t, tc.members))
		if k != nil || !errors.Is(refusal, errUnusableKey) || refusal.Error() != "unusable JWK: "+tc.text {
			t.Errorf("parseJWK(%v) = %+v, %v, want nil, errUnusableKey: %s", tc.members, k, refusal, tc.text)
		}
	}
	var chain interface{ Unwrap() []error }
	_, err = parseJWK(mustJSON(t, withMembers(ecJWK, wideXY)))
	if !errors.As(err, &chain) || len(chain.Unwrap()) != 2 {
		t.Errorf("parseJWK(a point the curve refuses) = %v, want errUnusableKey and the error of the curve", err)
	}
}

// TestParseJWKNamesTheFault reports the member that makes a key unusable.
func TestParseJWKNamesTheFault(t *testing.T) {
	rsaJWK := publicJWK(t, testRSAKey(), nil)
	ecJWK := publicJWK(t, mustECKey(t, elliptic.P256()), nil)
	edJWK := publicJWK(t, mustEdKey(t), nil)
	padded := func(key map[string]any, member string) map[string]any {
		return withMembers(key, map[string]any{member: stringMember(key, member) + "="})
	}
	quoted := strings.Repeat("x", quotedChars)
	for _, tc := range []struct {
		members map[string]any
		want    string
		refusal error // the refusal built once, or errUnusableKey for a text built per call
	}{
		{withMembers(rsaJWK, map[string]any{testMemberKty: quoted + "y"}), `unusable JWK: kty "` + quoted + `"`,
			errUnusableKey},
		{withMembers(rsaJWK, map[string]any{testMemberUse: quoted}), `unusable JWK: use "` + quoted[1:],
			errUnusableKey},
		{withMembers(rsaJWK, map[string]any{memberAlg: quoted + "y"}), `unusable JWK: alg "` + quoted +
			`" does not fit the key`, errUnusableKey},
		{withMembers(ecJWK, map[string]any{testMemberCrv: quoted + "y"}), `unusable JWK: crv "` + quoted + `"`,
			errUnusableKey},
		{withMembers(edJWK, map[string]any{testMemberCrv: quoted + "y"}), `unusable JWK: crv "` + quoted + `"`,
			errUnusableKey},
		{padded(rsaJWK, memberN), "unusable JWK: parameter n is not base64url", errParamN},
		{padded(rsaJWK, memberE), "unusable JWK: parameter e is not base64url", errParamE},
		{withMembers(rsaJWK, map[string]any{memberN: 5}), "unusable JWK: n is not a string", errUnusableKey},
		{withMembers(rsaJWK, map[string]any{memberE: ""}), "unusable JWK: RSA exponent 0", errUnusableKey},
		{withMembers(rsaJWK, map[string]any{memberE: b64Int(1)}), "unusable JWK: RSA exponent 1", errUnusableKey},
		{withMembers(rsaJWK, map[string]any{memberE: b64Int(65536)}), "unusable JWK: RSA exponent 65536",
			errUnusableKey},
		{withMembers(rsaJWK, map[string]any{memberE: b64Int(1<<31 + 1)}), "unusable JWK: RSA exponent of 32 bits",
			errUnusableKey},
		{withMembers(ecJWK, map[string]any{testMemberCrv: "secp256k1"}), `unusable JWK: crv "secp256k1"`,
			errUnusableKey},
		{withMembers(ecJWK, map[string]any{memberAlg: "ES256\n"}), `unusable JWK: alg "ES256\n" does not fit the key`,
			errUnusableKey},
		{padded(ecJWK, memberX), "unusable JWK: parameter x is not base64url", errParamX},
		{padded(ecJWK, memberY), "unusable JWK: parameter y is not base64url", errParamY},
		{padded(edJWK, memberX), "unusable JWK: parameter x is not base64url", errParamX},
	} {
		k, err := parseJWK(mustJSON(t, tc.members))
		if k != nil || !errors.Is(err, errUnusableKey) || !errors.Is(err, tc.refusal) || err.Error() != tc.want {
			t.Errorf("parseJWK = %+v, %v, want nil, %q", k, err, tc.want)
		}
	}
	for doc, tc := range map[string]struct {
		want    string
		refusal error // the refusal built once
	}{
		`{"keys":[],"keys":[]}`: {"invalid JWKS: not one UTF-8 JSON object nested at most 32 deep in which no " +
			"object repeats a name", errJWKSShape},
		`{"keys":"x"}`: {"invalid JWKS: keys is not an array", errKeysNotArray},
		`{"keys":[1]}`: {"invalid JWKS: no usable key\nunusable JWK: not one UTF-8 JSON object nested at most 32 " +
			"deep in which no object repeats a name", errKeyShape},
	} {
		if set, err := parseJWKS(doc); set != nil || !errors.Is(err, tc.refusal) || err.Error() != tc.want {
			t.Errorf("parseJWKS(%s) = %+v, %v, want nil, %q", doc, set, err, tc.want)
		}
	}
}

func TestParseJWKKeys(t *testing.T) {
	ecPriv, edPriv := mustECKey(t, elliptic.P384()), mustEdKey(t)
	rsaPriv := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: testRSAKey().N, E: 1<<31 - 1}}
	for _, tc := range []struct {
		priv any
		want func(verificationKey) bool
	}{
		{rsaPriv, func(k verificationKey) bool {
			p, ok := k.(*rsaKey)
			return ok && p.rsaPub.Equal(&rsaPriv.PublicKey)
		}},
		{ecPriv, func(k verificationKey) bool {
			p, ok := k.(*ecKey)
			return ok && p.ecPub.Equal(&ecPriv.PublicKey)
		}},
		{edPriv, func(k verificationKey) bool { p, ok := k.(*edKey); return ok && p.edPub.Equal(edPriv.Public()) }},
	} {
		k, err := parseJWK(mustJSON(t, publicJWK(t, tc.priv, nil)))
		if err != nil || !tc.want(k.key) {
			t.Errorf("parseJWK(%T) = %+v, %v, want its public key", tc.priv, k, err)
		}
	}
}

func TestCheckOps(t *testing.T) {
	for _, raw := range []string{`["` + escape('v') + `erify"]`, `["sign","verify"]`, `["verify","sign"]`} {
		if err := checkOps(raw); err != nil {
			t.Errorf("checkOps(%s) = %v, want nil", raw, err)
		}
	}
	const notArray, noVerify = "key_ops is not an array of strings", "key_ops without verify"
	once := map[string]error{notArray: errKeyOpsNotStrings, noVerify: errKeyOpsNoVerify}
	for raw, reason := range map[string]string{
		`"verify"`: notArray, `["verify",1]`: notArray, `[1,"verify"]`: notArray, jsonNull: notArray,
		`["verify",[]]`: notArray, `["verify",{}]`: notArray,
		`[ ]`: noVerify, `["encrypt","sign"]`: noVerify,
	} {
		if err := checkOps(raw); err == nil || !errors.Is(err, once[reason]) || !errors.Is(err, errUnusableKey) ||
			err.Error() != errUnusableKey.Error()+": "+reason {
			t.Errorf("checkOps(%s) = %v, want errUnusableKey: %s, built once", raw, err, reason)
		}
	}
}

// TestParseJWKExact refuses a key whose use is near sig or whose operation is near
// verify, whatever else it holds.
func TestParseJWKExact(t *testing.T) {
	key := publicJWK(t, mustEdKey(t), nil)
	refused := func(member string, value any, want error) {
		k, err := parseJWK(mustJSON(t, withMembers(key, map[string]any{member: value})))
		if k != nil || !errors.Is(err, want) {
			t.Errorf("parseJWK(%s: %q) = %+v, %v, want nil, %v", member, value, k, err, want)
		}
	}
	for _, use := range near("sig") {
		refused(testMemberUse, use, errUnusableKey)
	}
	for _, op := range near("verify") {
		refused(testMemberKeyOps, []string{op}, errKeyOpsNoVerify)
	}
}

// edJWKAllocs is what parsing an Ed25519 JWK without kid and alg costs.
const edJWKAllocs = 3

// TestParseJWKCopiesKidAndAlg parses one Ed25519 key with and without kid and
// alg: the two copies that free the JWKS are the only difference.
func TestParseJWKCopiesKidAndAlg(t *testing.T) {
	ed := mustEdKey(t)
	bare := mustJSON(t, publicJWK(t, ed, nil))
	named := mustJSON(t, publicJWK(t, ed, map[string]any{memberKid: "a key id of 24 bytes..", memberAlg: algEdDSA}))
	for doc, want := range map[string]float64{bare: edJWKAllocs, named: edJWKAllocs + 2} {
		assertAllocs(t, want, func() {
			if _, err := parseJWK(doc); err != nil {
				t.Fatalf("parseJWK(%s) = %v, want a key", doc, err)
			}
		})
	}
}

// repeatingKeySet returns a JWKS whose keys hold a usable Ed25519 key, then an object
// that repeats a name.
func repeatingKeySet() string {
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + strings.Repeat("0", 43) + `"},{"":"","":""}]}`
}

// skippedReasons is the documented number of reasons for unusable keys that the
// refusal of a JWKS without a usable key keeps, and fewKeys the unusable keys of the
// smaller set of TestParseJWKSRefusalIsBounded.
const (
	skippedReasons = 3
	fewKeys        = 1000
)

// TestParseJWKSKeepsTheFirstReasons refuses sets of unusable keys: the refusal
// joins the reasons of the first skippedReasons, and counts the keys past them.
func TestParseJWKSKeepsTheFirstReasons(t *testing.T) {
	const kept = "\nunusable JWK: kty \"k0\"\nunusable JWK: kty \"k1\"\nunusable JWK: kty \"k2\""
	for keys, want := range map[int]string{
		skippedReasons:     "invalid JWKS: no usable key" + kept,
		skippedReasons + 1: "invalid JWKS: no usable key: 4 unusable keys" + kept,
	} {
		members := make([]map[string]any, keys)
		for i := range members {
			members[i] = map[string]any{testMemberKty: "k" + strconv.Itoa(i)}
		}
		set, err := parseJWKS(string(jwksDocument(t, members...)))
		if set != nil || !errors.Is(err, errNoUsableKey) || !errors.Is(err, errUnusableKey) || err.Error() != want {
			t.Errorf("parseJWKS(%d unusable keys) = %+v, %q; want nil, %q", keys, set, err, want)
		}
	}
}

// TestParseJWKSRefusalIsBounded refuses sets of fewKeys and costScale times as many
// unusable keys with skippedReasons reasons and their count, the same text but the
// number, at a cost linear in the set.
func TestParseJWKSRefusalIsBounded(t *testing.T) {
	run := func(keys int) func() {
		doc := `{"keys":[{}` + strings.Repeat(`,{}`, keys-1) + `]}`
		want := "invalid JWKS: no usable key: " + strconv.Itoa(keys) + " unusable keys" +
			strings.Repeat("\nunusable JWK: kty \"\"", skippedReasons)
		return func() {
			set, err := parseJWKS(doc)
			var joined interface{ Unwrap() []error }
			if set != nil || err == nil || err.Error() != want || !errors.As(err, &joined) ||
				len(joined.Unwrap()) != skippedReasons+1 {
				t.Fatalf("parseJWKS(%d unusable keys) = %+v, %.200v; want nil, %.200q joining %d errors", keys, set,
					err, want, skippedReasons+1)
			}
		}
	}
	assertLinearCost(t, run(fewKeys), run(costScale*fewKeys))
}

// overlongExponent is the size in bytes of the shorter exponent of
// TestParseJWKSCostIsLinear, far past the 31 bits an exponent may hold.
const overlongExponent = 4 << 10

// TestParseJWKSCostIsLinear refuses a key with an over-long exponent at two
// sizes, naming the exponent by its bit length, and the larger costs at most
// costMargin*costScale times as much.
func TestParseJWKSCostIsLinear(t *testing.T) {
	key := publicJWK(t, testRSAKey(), nil)
	run := func(size int) func() {
		e := base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, size)...))
		doc := string(jwksDocument(t, withMembers(key, map[string]any{memberE: e})))
		want := "invalid JWKS: no usable key\nunusable JWK: RSA exponent of " + strconv.Itoa(8*size+1) + " bits"
		return func() {
			if set, err := parseJWKS(doc); set != nil || !errors.Is(err, errUnusableKey) || err.Error() != want {
				t.Fatalf("parseJWKS(an exponent of %d bytes) = %+v, %.80v; want nil, %q", size, set, err, want)
			}
		}
	}
	assertLinearCost(t, run(overlongExponent), run(costScale*overlongExponent))
}

func TestJWKSetMatch(t *testing.T) {
	rsa1 := publicJWK(t, testRSAKey(), map[string]any{memberKid: kidR1})
	rsa2 := publicJWK(t, testRSAKey2(), map[string]any{memberKid: "r2", memberAlg: algRS256})
	ec := publicJWK(t, mustECKey(t, elliptic.P384()), map[string]any{memberKid: "e"})
	noKid := publicJWK(t, mustEdKey(t), nil)
	twin := withMembers(rsa2, map[string]any{memberKid: kidR1, memberAlg: nil})
	tests := []struct {
		keys []map[string]any
		kid  string
		alg  string
		want error
		pick int
	}{
		{[]map[string]any{rsa1, rsa2}, "r2", algRS256, nil, 1},
		{[]map[string]any{rsa1, rsa2}, kidR1, algPS512, nil, 0},
		{[]map[string]any{rsa1, rsa2}, "r2", algPS256, errNoKey, 0},
		{[]map[string]any{rsa1, rsa2}, "r3", algRS256, errNoKey, 0},
		{[]map[string]any{rsa1, ec}, "e", algES256, errNoKey, 0},
		{[]map[string]any{rsa1, ec}, kidR1, algES384, errNoKey, 0},
		{[]map[string]any{rsa1, ec, noKid}, "", algES384, nil, 1},
		{[]map[string]any{rsa1, ec, noKid}, "", algEdDSA, nil, 2},
		{[]map[string]any{rsa1, ec, noKid}, "x", algEdDSA, errNoKey, 0},
		{[]map[string]any{noKid}, "x", algEdDSA, errNoKey, 0},
		{[]map[string]any{rsa1, rsa2}, "", algRS256, errAmbiguousKey, 0},
		{[]map[string]any{rsa1, rsa2}, "", algRS384, nil, 0},
		{[]map[string]any{rsa1, twin}, kidR1, algRS256, errAmbiguousKey, 0},
		{[]map[string]any{rsa1, withMembers(rsa1, map[string]any{memberAlg: algRS256})}, kidR1, algRS256, nil, 1},
		{[]map[string]any{rsa1, rsa1, twin}, kidR1, algRS256, errAmbiguousKey, 0},
		{[]map[string]any{ec, rsa1, ec}, "e", algES384, nil, 2},
		{[]map[string]any{noKid, noKid}, "", algEdDSA, nil, 1},
		{[]map[string]any{rsa1, nearKey(t, rsa1)}, kidR1, algRS256, errAmbiguousKey, 0},
		{[]map[string]any{ec, nearKey(t, ec)}, "e", algES384, errAmbiguousKey, 0},
		{[]map[string]any{noKid, nearKey(t, noKid)}, "", algEdDSA, errAmbiguousKey, 0},
	}
	for _, tc := range tests {
		set, err := parseJWKS(string(jwksDocument(t, tc.keys...)))
		if err != nil {
			t.Fatalf("parseJWKS = %v, want a set", err)
		}
		var want verificationKey
		if tc.want == nil {
			want = set.keys[tc.pick].key
		}
		if k, err := set.match(tc.kid, mustAlgorithm(t, tc.alg)); !errors.Is(err, tc.want) || k != want {
			t.Errorf("match(%q, %s) = %+v, %v; want %+v, %v", tc.kid, tc.alg, k, err, want, tc.want)
		}
	}
	set, err := parseJWKS(string(jwksDocument(t, rsa1)))
	if err != nil {
		t.Fatalf("parseJWKS = %v, want a set", err)
	}
	for _, kid := range near(kidR1) {
		if k, err := set.match(kid, mustAlgorithm(t, algRS256)); k != nil || !errors.Is(err, errNoKey) {
			t.Errorf("match(%q) of the key %s = %+v, %v; want nil, %v", kid, kidR1, k, err, errNoKey)
		}
	}
}

// nearKey returns the JWK of the key that differs from key, a P-384 one when elliptic,
// in one parameter alone: the exponent, the sign of y, or a bit of the Ed25519 point.
func nearKey(t *testing.T, key map[string]any) map[string]any {
	t.Helper()
	member := map[string]string{"RSA": memberE, "EC": memberY, "OKP": memberX}[stringMember(key, testMemberKty)]
	b, err := base64.RawURLEncoding.DecodeString(stringMember(key, member))
	if err != nil {
		t.Fatalf("DecodeString(%s of %v) = %v, want its bytes", member, key, err)
	}
	if member == memberY {
		new(big.Int).Sub(elliptic.P384().Params().P, new(big.Int).SetBytes(b)).FillBytes(b)
	} else {
		b[len(b)-1] ^= 2
	}
	return withMembers(key, map[string]any{member: base64.RawURLEncoding.EncodeToString(b)})
}

// TestKeyParam refuses the standard base64 alphabet, one more character and bits past
// the last byte, and returns no byte with the refusal.
func TestKeyParam(t *testing.T) {
	for _, value := range []string{"AQ+B", "AQAB/", " AQAB", "AQAB ", "AB"} {
		if b, err := keyParam(value, errParamN); b != nil || !errors.Is(err, errParamN) {
			t.Errorf("keyParam(%q) = %x, %v, want nil, %v", value, b, err, errParamN)
		}
	}
}

func stringMember(m map[string]any, name string) string {
	if s, ok := m[name].(string); ok {
		return s
	}
	return ""
}

// referenceJWK is the kid and alg of a JWK that parseJWKS must keep.
type referenceJWK struct {
	kid, algName string
}

// FuzzParseJWKS checks every document against referenceJWKS: the keys of a
// set it keeps, in order with their kid and alg, else errInvalidJWKS.
func FuzzParseJWKS(f *testing.F) {
	rsaJWK := publicJWK(f, testRSAKey(), map[string]any{memberKid: "a", memberAlg: algRS256})
	f.Add(string(jwksDocument(f, withMembers(rsaJWK, map[string]any{testMemberUse: "enc"}), rsaJWK,
		map[string]any{testMemberKty: ktyOct}, publicJWK(f, mustEdKey(f), nil))))
	f.Add(string(jwksDocument(f, publicJWK(f, mustECKey(f, elliptic.P256()), map[string]any{testMemberUse: "sig"}))))
	f.Add(string(jwksDocument(f, publicJWK(f, mustEdKey(f), map[string]any{testMemberKeyOps: []string{opVerify}}))))
	f.Add(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + strings.Repeat("A", 43) + `"}],"KEYS":[]}`)
	f.Add(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"` + strings.Repeat("A", 43) + `"},` +
		`{"kty":"OKP","crv":"Ed25519","kid":"a","alg":"ES256","x":"` + strings.Repeat("A", 43) + `"}]}`)
	f.Add(`{"keys":[{"kty":"OKP","kty":"RSA"}],"x":` + "\"\\udc00\"}")
	f.Add(repeatingKeySet())
	f.Add("\ufeff" + string(jwksDocument(f, rsaJWK)))
	f.Add(string(jwksDocument(f, publicJWK(f, mustEdKey(f), map[string]any{"d": "AQAB"}))))
	f.Add(`{}`)
	f.Add(`{"keys":[]}`)
	f.Add(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + strings.Repeat("A", 43) + `"}}`)
	f.Add(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + strings.Repeat("A", 43) + `"}],` +
		`"x":1e400,"y":[{"a":-1E+999}]}`)
	restricted := map[string]any{testMemberUse: "sig", testMemberKeyOps: []string{opVerify}}
	for _, key := range []map[string]any{
		withMembers(rsaJWK, restricted),
		publicJWK(f, mustECKey(f, elliptic.P256()), map[string]any{memberAlg: algES256}),
		publicJWK(f, mustEdKey(f), map[string]any{memberAlg: algEdDSA}),
	} {
		for _, doc := range append(variations(f, mustJSON(f, key)), spelledOut(mustJSON(f, key))) {
			f.Add(`{"keys":[` + doc + `]}`)
		}
	}
	for _, doc := range variations(f, string(jwksDocument(f, publicJWK(f, mustEdKey(f), nil)))) {
		f.Add(doc)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		set, err := parseJWKS(doc)
		want, usable := referenceJWKS(doc)
		if !usable {
			if set != nil || !errors.Is(err, errInvalidJWKS) {
				t.Fatalf("parseJWKS(%q) = %+v, %v; want errInvalidJWKS", doc, set, err)
			}
			return
		}
		if err != nil {
			t.Fatalf("parseJWKS(%q) = %v, want the keys %+v", doc, err, want)
		}
		checkKeptKeys(t, set, want)
	})
}

// referenceJWKS returns the kid and alg of each key of doc that referenceKey
// finds usable, and false for a doc that is no strict JSON object, whose keys
// is no array, or that holds no usable key.
func referenceJWKS(doc string) ([]referenceJWK, bool) {
	var keys json.RawMessage
	err := strictMembers(doc, func(name string, value json.RawMessage) error {
		if name == "keys" {
			keys = value
		}
		return nil
	})
	var elems []json.RawMessage
	if err != nil || !opens(keys, '[') || json.Unmarshal(keys, &elems) != nil {
		return nil, false
	}
	var want []referenceJWK
	for _, raw := range elems {
		if k, usable := referenceKey(raw); usable {
			want = append(want, k)
		}
	}
	return want, len(want) > 0
}

// checkKeptKeys requires set to keep exactly the keys of want, in document
// order with their kid and alg, each usable and indexed by its kid.
func checkKeptKeys(t *testing.T, set *jwkSet, want []referenceJWK) {
	t.Helper()
	if len(set.keys) != len(want) || len(want) == 0 {
		t.Fatalf("parseJWKS kept %d keys, want %d", len(set.keys), len(want))
	}
	named := 0
	for i, k := range set.keys {
		checkUsableKey(t, k)
		if k.kid != want[i].kid || k.algName != want[i].algName ||
			k.kid != "" && !slices.Contains(set.byKid[k.kid], k) {
			t.Fatalf("parseJWKS key %d = %+v, want kid %q, alg %q, indexed by its kid", i, k, want[i].kid,
				want[i].algName)
		}
		if k.kid != "" {
			named++
		}
	}
	if indexed := indexedKeys(set); indexed != named {
		t.Fatalf("parseJWKS indexed %d keys by kid, want %d", indexed, named)
	}
}

// indexedKeys counts the keys set indexes by kid.
func indexedKeys(set *jwkSet) int {
	n := 0
	for _, byKid := range set.byKid {
		n += len(byKid)
	}
	return n
}

// referenceKey reports, through encoding/json and crypto, whether parseJWKS must keep
// the JWK raw, whose null members count as absent, and its kid and alg.
func referenceKey(raw json.RawMessage) (referenceJWK, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return referenceJWK{}, false
	}
	maps.DeleteFunc(m, func(_ string, value json.RawMessage) bool { return string(value) == jsonNull })
	if !referenceUse(m) {
		return referenceJWK{}, false
	}
	str, ok := referenceStrings(m)
	if !ok {
		return referenceJWK{}, false
	}
	kind, crv, ok := referenceMaterial(str)
	if alg := str[memberAlg]; !ok || alg != "" && !referenceFits(alg, kind, crv) {
		return referenceJWK{}, false
	}
	return referenceJWK{kid: str[memberKid], algName: str[memberAlg]}, true
}

// referenceStrings decodes the members of m that verification reads, each a
// JSON string when present.
func referenceStrings(m map[string]json.RawMessage) (map[string]string, bool) {
	str := make(map[string]string)
	for _, name := range []string{
		testMemberKty, memberKid, memberAlg, testMemberCrv, memberN, memberE, memberX, memberY,
	} {
		v, present := m[name]
		if !present {
			continue
		}
		var decoded string
		if !opens(v, '"') || json.Unmarshal(v, &decoded) != nil {
			return nil, false
		}
		str[name] = decoded
	}
	return str, true
}

// referenceUse reports whether use, when present, is sig and key_ops, when
// present, an array of strings holding verify.
func referenceUse(m map[string]json.RawMessage) bool {
	var use string
	if v, present := m[testMemberUse]; present && (!opens(v, '"') || json.Unmarshal(v, &use) != nil || use != useSig) {
		return false
	}
	v, present := m[testMemberKeyOps]
	return !present || referenceOps(v)
}

// referenceOps reports whether v is an array of strings holding verify.
func referenceOps(v json.RawMessage) bool {
	var elems []json.RawMessage
	if !opens(v, '[') || json.Unmarshal(v, &elems) != nil {
		return false
	}
	verify := false
	for _, e := range elems {
		var op string
		if !opens(e, '"') || json.Unmarshal(e, &op) != nil {
			return false
		}
		verify = verify || op == opVerify
	}
	return verify
}

// opens reports whether the JSON value v starts with c: a string for '"', an
// array for '['.
func opens(v json.RawMessage, c byte) bool { return len(v) > 0 && v[0] == c }

// referenceMaterial returns the kind and curve of the key material in str
// when crypto accepts it within the JWK rules.
func referenceMaterial(str map[string]string) (keyKind, string, bool) {
	switch str[testMemberKty] {
	case "RSA":
		return kindRSA, "", referenceRSA(str)
	case "EC":
		return kindEC, str[testMemberCrv], referenceEC(str)
	case "OKP":
		x, ok := referenceParam(str[memberX])
		return kindOKP, crvEd25519, str[testMemberCrv] == crvEd25519 && ok && len(x) == ed25519.PublicKeySize
	}
	return "", "", false
}

// referenceParam decodes a key parameter in strict base64url on one line.
func referenceParam(value string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return b, err == nil && !strings.ContainsAny(value, "\r\n")
}

// referenceRSA reports whether str holds a modulus of 2048 to 8192 bits and
// an odd exponent from 3 to 2^31-1.
func referenceRSA(str map[string]string) bool {
	n, okN := referenceParam(str[memberN])
	e, okE := referenceParam(str[memberE])
	modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
	bits := modulus.BitLen()
	return okN && okE && bits >= wantMinRSABits && bits <= wantMaxRSABits && exponent.Cmp(big.NewInt(wantMinE)) >= 0 &&
		exponent.Cmp(big.NewInt(1<<31-1)) <= 0 && exponent.Bit(0) == 1
}

// referenceEC reports whether str holds a point of equal-length coordinates
// on its NIST curve.
func referenceEC(str map[string]string) bool {
	curves := map[string]elliptic.Curve{crvP256: elliptic.P256(), crvP384: elliptic.P384(), crvP521: elliptic.P521()}
	curve, known := curves[str[testMemberCrv]]
	x, okX := referenceParam(str[memberX])
	y, okY := referenceParam(str[memberY])
	if !known || !okX || !okY || len(x) != len(y) {
		return false
	}
	_, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
	return err == nil
}

// referenceFits reports whether the JWS alg verifies with a key of kind on
// crv.
func referenceFits(alg string, kind keyKind, crv string) bool {
	switch alg {
	case algRS256, algRS384, algRS512, algPS256, algPS384, algPS512:
		return kind == kindRSA
	case algES256:
		return kind == kindEC && crv == crvP256
	case algES384:
		return kind == kindEC && crv == crvP384
	case algES512:
		return kind == kindEC && crv == crvP521
	case algEdDSA:
		return kind == kindOKP
	}
	return false
}

// checkUsableKey fails unless k is a key parseJWK may return.
func checkUsableKey(t *testing.T, k *jwk) {
	t.Helper()
	kind, crv, ok := usableKey(k.key)
	if !ok {
		t.Fatalf("parseJWKS key = %+v, want usable key material", k)
	}
	if k.algName != "" && !referenceFits(k.algName, kind, crv) {
		t.Fatalf("parseJWKS key = %+v, want an alg that fits its kind and curve", k)
	}
}

// usableKey returns the kind and curve of k when its material meets the
// JWK rules.
func usableKey(k verificationKey) (keyKind, string, bool) {
	switch key := k.(type) {
	case *rsaKey:
		bits := key.rsaPub.N.BitLen()
		return kindRSA, "", bits >= wantMinRSABits && bits <= wantMaxRSABits && key.rsaPub.E >= wantMinE &&
			key.rsaPub.E%2 == 1
	case *ecKey:
		crv := key.ecPub.Params().Name
		return kindEC, crv, strings.HasPrefix(crv, "P-")
	case *edKey:
		return kindOKP, crvEd25519, len(key.edPub) == ed25519.PublicKeySize
	}
	return "", "", false
}
