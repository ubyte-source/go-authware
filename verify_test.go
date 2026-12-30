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

// signBit is the sign bit of a DER integer, which also marks a long-form length.
const signBit = 0x80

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

// TestECKeyVerifyScratch checks that verify leaves the digest of the input
// in the caller's room and the DER signature of R||S after it.
func TestECKeyVerifyScratch(t *testing.T) {
	priv := mustECKey(t, elliptic.P256())
	k, alg := &ecKey{ecPub: &priv.PublicKey}, mustAlgorithm(t, algES256)
	input, sig, room := []byte(testInput), signInput(t, algES256, priv, testInput), verifyRoom()
	for sig[len(sig)-1] != '\n' { // one signature in 256 ends in a line break
		sig = signInput(t, algES256, priv, testInput)
	}
	if len(sig) != 2*sizeP256 || !k.verify(alg, input, sig, room) {
		t.Fatalf("verify(ES256 signature of %d bytes) = false, want true", len(sig))
	}
	sum := sha256.Sum256(input)
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:sizeP256]),
		new(big.Int).SetBytes(sig[sizeP256:])})
	got := room[:cap(room)]
	if err != nil || !bytes.Equal(got[:sha256.Size], sum[:]) || !bytes.Contains(got[sha256.Size:], der) {
		t.Errorf("room after verify = %x, want the digest %x, then the DER signature %x (%v)", got, sum, der, err)
	}
}

// FuzzVerifySignature verifies input and signature bytes under every
// algorithm against the standard library alone: ECDSA through big.Int
// integers, HMAC through a fresh MAC and the others through their packages.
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
		return len(sig) == 2*alg.size && ecdsa.Verify(&k.PublicKey, sum, r, s)
	case ed25519.PrivateKey:
		return ed25519.Verify(ed25519.PublicKey(k[ed25519.SeedSize:]), input, sig)
	}
	return false
}

// FuzzEncodeDER checks every pair of integers against encoding/asn1: the DER is that
// of the pair, in the room it is given.
func FuzzEncodeDER(f *testing.F) {
	ff := bytes.Repeat([]byte{0xFF}, sizeP521)
	// Bodies of 0x80 and 0x7F bytes: the shortest long-form and longest short-form length.
	b62, b61 := slices.Concat([]byte{0x7F}, ff[:61]), slices.Concat([]byte{0x7F}, ff[:60])
	f.Add([]byte{0}, []byte{0, signBit})
	f.Add(ff, []byte{0, 0, 0, 1})
	f.Add(ff, ff)
	f.Add(b62, b62)
	f.Add(b62, b61)
	f.Add([]byte{1, 0}, []byte{signBit, 0})
	f.Add([]byte(" \x00\n"), []byte("\n\x01 "))
	f.Fuzz(func(t *testing.T, r, s []byte) {
		if len(r) == 0 || len(r) > sizeP521 || len(s) == 0 || len(s) > sizeP521 {
			return
		}
		want, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(r), new(big.Int).SetBytes(s)})
		if err != nil {
			t.Fatalf("Marshal(%x, %x) = %v, want its DER", r, s, err)
		}
		// A short-form header of two bytes starts one byte into the room.
		room, start := make([]byte, derSignatureSize), 1
		if want[1] >= signBit {
			start = 0
		}
		if got := encodeDER(room[:0], r, s); !bytes.Equal(got, want) || &got[0] != &room[start] {
			t.Fatalf("encodeDER(%x, %x) = %x, want %x at %d in the room", r, s, got, want, start)
		}
	})
}
