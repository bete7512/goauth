package types

// JWTAlgorithm is the signing algorithm used for access tokens and stateless refresh tokens.
// HS256 is symmetric (uses SecurityConfig.JwtSecretKey).
// RS256, ES256 and the ML-DSA algorithms are asymmetric and require PEM-encoded
// key material via JWTPrivateKeyPEM/PEMFile.
type JWTAlgorithm string

// Supported JWT signing algorithms.
const (
	JWTAlgorithmHS256 JWTAlgorithm = "HS256"
	JWTAlgorithmRS256 JWTAlgorithm = "RS256"
	JWTAlgorithmES256 JWTAlgorithm = "ES256"

	// The ML-DSA algorithms are the post-quantum signatures of FIPS 204, used
	// in JWTs as RFC 9964 defines. Their tokens are several times larger than
	// RS256 or ES256 tokens: about 3,600 characters with ML-DSA-44, 4,700 with
	// ML-DSA-65 and 6,500 with ML-DSA-87.
	//
	// JWTAlgorithmMLDSA44 is the only one whose tokens fit in a cookie, with
	// room for a few hundred bytes of custom claims.
	JWTAlgorithmMLDSA44 JWTAlgorithm = "ML-DSA-44"
	// JWTAlgorithmMLDSA65 produces tokens too large for a cookie, so it
	// requires AuthModeBearer.
	JWTAlgorithmMLDSA65 JWTAlgorithm = "ML-DSA-65"
	// JWTAlgorithmMLDSA87 produces tokens too large for a cookie, so it
	// requires AuthModeBearer.
	JWTAlgorithmMLDSA87 JWTAlgorithm = "ML-DSA-87"
)

// IsAsymmetric reports whether the algorithm needs a public/private key pair.
func (a JWTAlgorithm) IsAsymmetric() bool {
	switch a {
	case JWTAlgorithmRS256, JWTAlgorithmES256:
		return true
	default:
		return a.IsMLDSA()
	}
}

// IsMLDSA reports whether the algorithm is one of the ML-DSA post-quantum
// signature algorithms.
func (a JWTAlgorithm) IsMLDSA() bool {
	switch a {
	case JWTAlgorithmMLDSA44, JWTAlgorithmMLDSA65, JWTAlgorithmMLDSA87:
		return true
	default:
		return false
	}
}

// JWK is one public key in JSON Web Key format (RFC 7517). Only the fields
// needed by relying parties are populated — private-key components are never
// included.
type JWK struct {
	Kty string `json:"kty"`           // "RSA", "EC" or "AKP"
	Use string `json:"use,omitempty"` // "sig"
	Kid string `json:"kid,omitempty"` // key ID — matches JWT header "kid"
	Alg string `json:"alg,omitempty"` // "RS256", "ES256", "ML-DSA-44", ...

	// RSA public key components (Kty=="RSA")
	N string `json:"n,omitempty"` // modulus, base64url
	E string `json:"e,omitempty"` // exponent, base64url

	// EC public key components (Kty=="EC")
	Crv string `json:"crv,omitempty"` // "P-256"
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// ML-DSA public key (Kty=="AKP", RFC 9964). Alg names the parameter set
	// and is always present on these keys.
	Pub string `json:"pub,omitempty"` // encoded public key, base64url
}

// JWKS is the public JSON Web Key Set exposed at /.well-known/jwks.json.
type JWKS struct {
	Keys []JWK `json:"keys"`
}
