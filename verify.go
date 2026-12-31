package authware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/keyedmac"
)

const errSignature = tokenError("invalid JWT signature")

type verificationKey interface {
	// fits reports whether alg verifies with the key.
	fits(alg algorithm) bool
	// verify checks sig over input under alg, which fits the key; scratch is
	// empty room of verifyScratch bytes for the digest.
	verify(alg algorithm, input, sig, scratch []byte) bool
}

// verifyScratch is the room verify needs after the decoded token: a digest.
const verifyScratch = sha512.Size

// verifySignature checks sig over input with key under alg, in scratch; a
// key that alg does not fit verifies nothing.
func verifySignature(key verificationKey, alg algorithm, input, sig, scratch []byte) error {
	if !key.fits(alg) || !key.verify(alg, input, sig, scratch) {
		return errSignature
	}
	return nil
}

// hmacKey is a shared HMAC secret of size bytes with a keyed MAC per hash.
type hmacKey struct {
	sha256 *keyedmac.MAC
	sha384 *keyedmac.MAC
	sha512 *keyedmac.MAC
	size   int
}

func newHMACKey(secret []byte) *hmacKey {
	return &hmacKey{
		sha256: keyedmac.New(sha256.New, secret),
		sha384: keyedmac.New(sha512.New384, secret),
		sha512: keyedmac.New(sha512.New, secret),
		size:   len(secret),
	}
}

// fits accepts an HMAC algorithm whose hash size the secret length reaches.
func (k *hmacKey) fits(alg algorithm) bool {
	return alg.kind == kindOct && k.size >= alg.hash.Size()
}

func (k *hmacKey) verify(alg algorithm, input, sig, scratch []byte) bool {
	return hmac.Equal(sig, k.mac(alg.hash).Sum(scratch, input))
}

func (k *hmacKey) mac(h crypto.Hash) *keyedmac.MAC {
	switch h {
	case crypto.SHA384:
		return k.sha384
	case crypto.SHA512:
		return k.sha512
	default:
		return k.sha256
	}
}

// accepts reports whether k fits alg, as the key resolver of the HMAC mode.
func (k *hmacKey) accepts(alg algorithm) bool { return k.fits(alg) }

// key returns k itself, the one key of the HMAC mode.
func (k *hmacKey) key(context.Context, string, algorithm, time.Time) (verificationKey, error) {
	return k, nil
}

// stdKey is what every public key of the standard library implements.
type stdKey interface {
	// Equal reports whether other is the same key.
	Equal(other crypto.PublicKey) bool
}

// publicKey is a verificationKey that a JWK holds.
type publicKey interface {
	verificationKey

	// public returns the key of the standard library that verify uses.
	public() stdKey
}

type rsaKey struct {
	rsaPub *rsa.PublicKey
}

func (*rsaKey) fits(alg algorithm) bool { return alg.kind == kindRSA }

func (k *rsaKey) public() stdKey { return k.rsaPub }

// verify checks PKCS #1 v1.5, or PSS with a salt as long as the hash.
func (k *rsaKey) verify(alg algorithm, input, sig, scratch []byte) bool {
	sum := digest(alg.hash, input, scratch)
	if alg.pss {
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
		return rsa.VerifyPSS(k.rsaPub, alg.hash, sum, sig, opts) == nil
	}
	return rsa.VerifyPKCS1v15(k.rsaPub, alg.hash, sum, sig) == nil
}

type ecKey struct {
	ecPub *ecdsa.PublicKey
}

func (k *ecKey) fits(alg algorithm) bool {
	return alg.kind == kindEC && alg.curve == k.ecPub.Params().Name
}

func (k *ecKey) public() stdKey { return k.ecPub }

// verify checks a fixed-length R||S signature.
func (k *ecKey) verify(alg algorithm, input, sig, scratch []byte) bool {
	if len(sig) != 2*alg.size {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:alg.size]), new(big.Int).SetBytes(sig[alg.size:])
	return ecdsa.Verify(k.ecPub, digest(alg.hash, input, scratch), r, s)
}

type edKey struct {
	edPub ed25519.PublicKey
}

func (*edKey) fits(alg algorithm) bool { return alg.kind == kindOKP }

func (k *edKey) public() stdKey { return k.edPub }

func (k *edKey) verify(_ algorithm, input, sig, _ []byte) bool {
	return ed25519.Verify(k.edPub, input, sig)
}

// digest appends the h digest of input to dst; h is SHA-256, SHA-384 or
// SHA-512, the hashes of the RSA and ECDSA algorithms.
func digest(h crypto.Hash, input, dst []byte) []byte {
	switch h {
	case crypto.SHA384:
		d := sha512.Sum384(input)
		return append(dst, d[:]...)
	case crypto.SHA512:
		d := sha512.Sum512(input)
		return append(dst, d[:]...)
	default:
		d := sha256.Sum256(input)
		return append(dst, d[:]...)
	}
}
