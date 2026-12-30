package authware

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"testing"
)

// verifyCase pairs an alg with a signing key and the key that verifies it.
type verifyCase struct {
	algName  string
	signer   any
	verifier verificationKey
}

// verifyCases covers every alg of the table with fitting keys.
func verifyCases(tb testing.TB) []verifyCase {
	tb.Helper()
	priv, mac := testRSAKey(), []byte(testWideSecret)
	ec256, ec384, ec521 := mustECKey(tb, elliptic.P256()), mustECKey(tb, elliptic.P384()), mustECKey(tb,
		elliptic.P521())
	ed := mustEdKey(tb)
	rsaPub, hmacPub := &rsaKey{rsaPub: &priv.PublicKey}, newHMACKey(mac)
	return []verifyCase{
		{algES256, ec256, &ecKey{ecPub: &ec256.PublicKey}},
		{algES384, ec384, &ecKey{ecPub: &ec384.PublicKey}},
		{algES512, ec521, &ecKey{ecPub: &ec521.PublicKey}},
		{algEdDSA, ed, &edKey{edPub: ed25519.PublicKey(ed[ed25519.SeedSize:])}},
		{algHS256, mac, hmacPub}, {algHS384, mac, hmacPub}, {algHS512, mac, hmacPub},
		{algRS256, priv, rsaPub}, {algRS384, priv, rsaPub}, {algRS512, priv, rsaPub},
		{algPS256, priv, rsaPub}, {algPS384, priv, rsaPub}, {algPS512, priv, rsaPub},
	}
}

// testInput is the signing input of the verification tests.
const testInput = "header.payload"

// verifyRoom returns the room that parseJWS leaves for a verification.
func verifyRoom() []byte { return make([]byte, 0, verifyScratch) }

func TestVerifySignatureCrossAlgorithm(t *testing.T) {
	cases := verifyCases(t)
	for _, signed := range cases {
		sig := signInput(t, signed.algName, signed.signer, testInput)
		for _, claimed := range cases {
			if claimed.algName == signed.algName {
				continue
			}
			alg := mustAlgorithm(t, claimed.algName)
			err := verifySignature(signed.verifier, alg, []byte(testInput), sig, verifyRoom())
			if !errors.Is(err, errSignature) {
				t.Errorf("verifySignature(%s signature as %s, verifyRoom()) = %v, want errSignature", signed.algName,
					claimed.algName, err)
			}
		}
	}
}

// TestHMACKeyFits binds each HMAC algorithm to a secret at least as long as
// its hash: 32, 48 or 64 bytes.
func TestHMACKeyFits(t *testing.T) {
	for size, fitting := range map[int][]string{
		sha256.Size - 1: nil, sha256.Size: {algHS256}, sha512.Size384 - 1: {algHS256}, sha512.Size384: {algHS256,
			algHS384},
		sha512.Size - 1: {algHS256, algHS384}, sha512.Size: {algHS256, algHS384, algHS512},
	} {
		k := newHMACKey(make([]byte, size))
		for _, name := range []string{algHS256, algHS384, algHS512, algRS256, algES256, algEdDSA} {
			alg, want := mustAlgorithm(t, name), slices.Contains(fitting, name)
			if fits, accepts := k.fits(alg), k.accepts(alg); fits != want || accepts != want {
				t.Errorf("%d-byte secret: fits(%s) = %v, accepts = %v, want %v", size, name, fits, accepts, want)
			}
		}
	}
}

func TestRSAKeyVerify(t *testing.T) {
	priv := testRSAKey()
	k := &rsaKey{rsaPub: &priv.PublicKey}
	sum := sha256.Sum256([]byte(testInput))
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}
	maxSalt, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, sum[:], opts)
	if err != nil {
		t.Fatalf("SignPSS = %v, want a signature", err)
	}
	if k.verify(mustAlgorithm(t, algPS256), []byte(testInput), maxSalt, verifyRoom()) {
		t.Error("verify(PSS with a salt longer than the hash) = true, want false")
	}
}

// TestRSAKeyVerifyScratch checks that verify leaves the digest of the input
// in the caller's room, for each hash, PKCS #1 v1.5 and PSS.
func TestRSAKeyVerifyScratch(t *testing.T) {
	priv := testRSAKey()
	k, input := &rsaKey{rsaPub: &priv.PublicKey}, []byte(testInput)
	for _, name := range []string{algRS256, algRS384, algPS512} {
		alg, room := mustAlgorithm(t, name), verifyRoom()
		if !k.verify(alg, input, signInput(t, name, priv, testInput), room) {
			t.Fatalf("verify(%s) = false, want true", name)
		}
		h := alg.hash.New()
		_, _ = h.Write(input)
		if got, sum := room[:h.Size()], h.Sum(nil); !bytes.Equal(got, sum) {
			t.Errorf("room after verify(%s) = %x, want the digest %x", name, got, sum)
		}
	}
}

// TestECKeyVerify refuses the forms of a signature other than the fixed-length R||S.
func TestECKeyVerify(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{algES256: elliptic.P256(), algES512: elliptic.P521()} {
		priv, alg := mustECKey(t, curve), mustAlgorithm(t, name)
		h := alg.hash.New()
		_, _ = h.Write([]byte(testInput))
		der, err := ecdsa.SignASN1(rand.Reader, priv, h.Sum(nil))
		if err != nil {
			t.Fatalf("SignASN1 = %v, want a signature", err)
		}
		sig := signInput(t, name, priv, testInput)
		for sig[alg.size] != 0 { // one P-256 signature in 256 has a zero there
			sig = signInput(t, name, priv, testInput)
		}
		r, s := sig[:alg.size], sig[alg.size:]
		for form, sig := range map[string][]byte{
			"DER":                 der,
			"R padded":            slices.Concat([]byte{0}, sig),
			"R and S padded":      slices.Concat([]byte{0}, r, []byte{0}, s),
			"S padded":            slices.Concat(r, []byte{0}, s),
			"S without its zeros": slices.Concat(r, s[1:]),
		} {
			if (&ecKey{ecPub: &priv.PublicKey}).verify(alg, []byte(testInput), sig, verifyRoom()) {
				t.Errorf("verify(%s, %s) = true, want false", name, form)
			}
		}
	}
}

// TestECKeyVerifyScratch checks that verify leaves the digest of the input in the
// caller's room.
func TestECKeyVerifyScratch(t *testing.T) {
	priv := mustECKey(t, elliptic.P256())
	k, alg := &ecKey{ecPub: &priv.PublicKey}, mustAlgorithm(t, algES256)
	room, sum := verifyRoom(), sha256.Sum256([]byte(testInput))
	ok := k.verify(alg, []byte(testInput), signInput(t, algES256, priv, testInput), room)
	if got := room[:sha256.Size]; !ok || !bytes.Equal(got, sum[:]) {
		t.Errorf("verify(ES256 signature) = %t with %x in the room, want true with the digest %x", ok, got, sum)
	}
}

// FuzzVerifySignature verifies input and signature bytes under every
// algorithm against the standard library alone: ECDSA through the DER of the
// signature, HMAC through a fresh MAC and the others through their packages.
func FuzzVerifySignature(f *testing.F) {
	cases := verifyCases(f)
	// After testInput each gives a digest, or a MAC, that starts and ends with a zero.
	zeroEnds := map[string]string{
		"256": "33958", "384": "1460", "512": "30926", algHS256: "9032", algHS384: "10073", algHS512: "213772",
	}
	for i, tc := range cases {
		input := testInput + cmp.Or(zeroEnds[tc.algName], zeroEnds[tc.algName[2:]])
		f.Add(uint8(i), []byte(input), signInput(f, tc.algName, tc.signer, input))
		sig := signInput(f, tc.algName, tc.signer, testInput)
		altered := slices.Clone(sig)
		altered[len(sig)/2] ^= 1
		f.Add(uint8(i), []byte(testInput), sig)
		f.Add(uint8(i), []byte(testInput+"."), sig)
		for _, other := range [][]byte{
			altered, nil, sig[:len(sig)/2], sig[:len(sig)-1], append(slices.Clone(sig), 0),
		} {
			f.Add(uint8(i), []byte(testInput), other)
		}
		if tc.algName == algRS256 { // one signature in 256 starts with a zero byte
			for n := 0; n == 0 || sig[0] != 0; n++ {
				input = testInput + strconv.Itoa(n)
				sig = signInput(f, algRS256, tc.signer, input)
			}
			f.Add(uint8(i), []byte(input), sig)
			f.Add(uint8(i), []byte(input), sig[1:])
		}
	}
	f.Fuzz(func(t *testing.T, pick uint8, input, sig []byte) {
		tc := cases[int(pick)%len(cases)]
		alg := mustAlgorithm(t, tc.algName)
		var want error
		if !referenceVerify(tc.signer, alg, input, sig) {
			want = errSignature
		}
		if got := verifySignature(tc.verifier, alg, input, sig, verifyRoom()); !errors.Is(got, want) {
			t.Fatalf("verifySignature(%s, %x, %x, verifyRoom()) = %v, want %v", tc.algName, input, sig, got, want)
		}
	})
}

// referenceVerify reports whether sig signs input under alg with the public
// half of signer, a signing key of verifyCases.
func referenceVerify(signer any, alg algorithm, input, sig []byte) bool {
	var sum []byte
	if alg.hash != 0 {
		h := alg.hash.New()
		_, _ = h.Write(input)
		sum = h.Sum(nil)
	}
	switch k := signer.(type) {
	case []byte:
		mac := hmac.New(alg.hash.New, k)
		_, _ = mac.Write(input)
		return hmac.Equal(sig, mac.Sum(nil))
	case *rsa.PrivateKey:
		if alg.pss {
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			return rsa.VerifyPSS(&k.PublicKey, alg.hash, sum, sig, opts) == nil
		}
		return rsa.VerifyPKCS1v15(&k.PublicKey, alg.hash, sum, sig) == nil
	case *ecdsa.PrivateKey:
		r, s := new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:])
		der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		return err == nil && len(sig) == 2*alg.size && ecdsa.VerifyASN1(&k.PublicKey, sum, der)
	case ed25519.PrivateKey:
		return ed25519.Verify(ed25519.PublicKey(k[ed25519.SeedSize:]), input, sig)
	}
	return false
}
