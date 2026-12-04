package security

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/bete7512/goauth/pkg/types"
	"github.com/golang-jwt/jwt/v5"
)

// maxCookieBytes is the largest cookie a browser stores: the name and the
// value together (RFC 6265bis section 5.6). A larger cookie is dropped without
// an error, so the browser would simply appear signed out.
const maxCookieBytes = 4096

// mldsaSigningMethod implements the JWS algorithms ML-DSA-44, ML-DSA-65 and
// ML-DSA-87 of RFC 9964 on crypto/mldsa: the signature covers the JWS signing
// input with an empty context.
//
// The released golang-jwt does not have these methods yet. jwt.Parse resolves
// "alg" through the package registry, so they are registered there; when a
// release of golang-jwt registers its own, these can be replaced by them.
type mldsaSigningMethod struct {
	name   string
	params mldsa.Parameters
}

var mldsaMethods = map[types.JWTAlgorithm]*mldsaSigningMethod{
	types.JWTAlgorithmMLDSA44: {name: string(types.JWTAlgorithmMLDSA44), params: mldsa.MLDSA44()},
	types.JWTAlgorithmMLDSA65: {name: string(types.JWTAlgorithmMLDSA65), params: mldsa.MLDSA65()},
	types.JWTAlgorithmMLDSA87: {name: string(types.JWTAlgorithmMLDSA87), params: mldsa.MLDSA87()},
}

func init() {
	for _, method := range mldsaMethods {
		jwt.RegisterSigningMethod(method.name, func() jwt.SigningMethod { return method })
	}
}

// Alg returns the JOSE algorithm name.
func (m *mldsaSigningMethod) Alg() string { return m.name }

// Sign signs the JWS signing input. The key must be a *mldsa.PrivateKey of
// the method's parameter set.
func (m *mldsaSigningMethod) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	if priv == nil || priv.PublicKey().Parameters() != m.params {
		return nil, jwt.ErrInvalidKey
	}
	return priv.Sign(rand.Reader, []byte(signingString), &mldsa.Options{})
}

// Verify checks a signature over the JWS signing input. The key must be a
// *mldsa.PublicKey of the method's parameter set.
func (m *mldsaSigningMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if pub == nil || pub.Parameters() != m.params {
		return jwt.ErrInvalidKey
	}
	if err := mldsa.Verify(pub, []byte(signingString), sig, &mldsa.Options{}); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// mldsaAlgorithm names the JWT algorithm of an ML-DSA parameter set.
func mldsaAlgorithm(params mldsa.Parameters) (types.JWTAlgorithm, bool) {
	for alg, method := range mldsaMethods {
		if method.params == params {
			return alg, true
		}
	}
	return "", false
}

// newMLDSAKeyring loads the signing key of an ML-DSA algorithm.
func newMLDSAKeyring(cfg types.SecurityConfig, alg types.JWTAlgorithm) (*jwtKeyring, error) {
	method := mldsaMethods[alg]
	priv, err := loadMLDSAPrivateKey(cfg)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey()
	if len(cfg.JWTPublicKeyPEM) != 0 || cfg.JWTPublicKeyFile != "" {
		if pub, err = loadMLDSAPublicKey(cfg); err != nil {
			return nil, err
		}
		if !priv.PublicKey().Equal(pub) {
			return nil, errors.New("ML-DSA signing and verification keys do not match")
		}
	}
	if got := pub.Parameters(); got != method.params {
		return nil, fmt.Errorf("%s requires an %s key, got an %s key", alg, alg, got)
	}
	kid := cfg.JWTKeyID
	if kid == "" {
		kid = mldsaKID(pub)
	}
	return &jwtKeyring{algorithm: alg, method: method, privateKey: priv, publicKey: pub, kid: kid}, nil
}

// loadMLDSAPrivateKey reads a PKCS#8 ML-DSA private key. Go accepts the form
// that holds only the 32-byte seed (RFC 9881), which is not what OpenSSL
// writes by default; the parser's own error says how to convert a key.
func loadMLDSAPrivateKey(cfg types.SecurityConfig) (*mldsa.PrivateKey, error) {
	data, err := readKeyMaterial(cfg.JWTPrivateKeyPEM, cfg.JWTPrivateKeyFile, "JWTPrivateKey")
	if err != nil {
		return nil, err
	}
	block, err := parsePEMBlock(data, "JWTPrivateKey")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ML-DSA private key: expected a PKCS8 PEM holding the seed: %w", err)
	}
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ML-DSA")
	}
	return priv, nil
}

func loadMLDSAPublicKey(cfg types.SecurityConfig) (*mldsa.PublicKey, error) {
	data, err := readKeyMaterial(cfg.JWTPublicKeyPEM, cfg.JWTPublicKeyFile, "JWTPublicKey")
	if err != nil {
		return nil, err
	}
	block, err := parsePEMBlock(data, "JWTPublicKey")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ML-DSA public key: %w", err)
	}
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not ML-DSA")
	}
	return pub, nil
}

// mldsaKID derives a key ID from the public key, like rsaKID and ecKID.
func mldsaKID(pub *mldsa.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

// mldsaJWK is the public key as an RFC 9964 "AKP" key, whose "alg" names the
// parameter set.
func mldsaJWK(alg types.JWTAlgorithm, kid string, pub *mldsa.PublicKey) types.JWK {
	return types.JWK{
		Kty: "AKP",
		Use: "sig",
		Alg: string(alg),
		Kid: kid,
		Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
	}
}

// checkCookieSize refuses a credential that the browser would drop. ML-DSA
// signatures are so large that custom claims can push a token past the size a
// cookie may have; a credential that never arrives is a silent sign-out, so
// issuing fails instead.
func checkCookieSize(cfg types.SecurityConfig, alg types.JWTAlgorithm, token string) error {
	cookies := cfg.AuthMode == "" || cfg.AuthMode == types.AuthModeCookie || cfg.AuthMode == types.AuthModeBoth
	if !alg.IsMLDSA() || !cookies {
		return nil
	}
	name := cfg.Session.Name
	if name == "" {
		name = "session"
	}
	// The refresh cookie has the longest name of the credential cookies.
	if size := len("goauth_refresh_"+name) + 1 + len(token); size > maxCookieBytes {
		return fmt.Errorf("the %s token does not fit in a cookie (%d bytes, the limit is %d): reduce the custom claims, or set Security.AuthMode to %q", alg, size, maxCookieBytes, types.AuthModeBearer)
	}
	return nil
}
