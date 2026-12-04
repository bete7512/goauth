package security

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bete7512/goauth/pkg/models"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var mldsaParameterSets = map[types.JWTAlgorithm]mldsa.Parameters{
	types.JWTAlgorithmMLDSA44: mldsa.MLDSA44(),
	types.JWTAlgorithmMLDSA65: mldsa.MLDSA65(),
	types.JWTAlgorithmMLDSA87: mldsa.MLDSA87(),
}

// mldsaKeyPEM returns a new private key as PKCS#8 PEM and its public key as
// PKIX PEM.
func mldsaKeyPEM(t *testing.T, params mldsa.Parameters) (private, public []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func mustMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	return key
}

// mldsaConfig is a bearer-mode configuration, so every parameter set can be
// exercised; the cookie limit has tests of its own.
func mldsaConfig(alg types.JWTAlgorithm, privatePEM []byte) types.SecurityConfig {
	return types.SecurityConfig{
		JwtSecretKey:     "this-is-a-32-character-secret-ok",
		EncryptionKey:    "encryption-key-at-least-16",
		Session:          types.SessionConfig{AccessTokenTTL: time.Hour, RefreshTokenTTL: time.Hour},
		AuthMode:         types.AuthModeBearer,
		JWTAlgorithm:     alg,
		JWTPrivateKeyPEM: privatePEM,
	}
}

// TestMLDSA_RFC9964Vector checks the implementation against the ML-DSA-44
// example of RFC 9964, Appendix A.1, whose key is derived from the all-zeros
// seed: the signature must verify, and the public key as GoAuth publishes it
// must hash to the JWK thumbprint the example uses as its key ID.
func TestMLDSA_RFC9964Vector(t *testing.T) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	require.NoError(t, err)
	raw, err := os.ReadFile("testdata/ml-dsa-44-rfc9964.jws")
	require.NoError(t, err)
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	require.Len(t, parts, 3)
	signingInput := parts[0] + "." + parts[1]
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)

	method := mldsaMethods[types.JWTAlgorithmMLDSA44]
	require.NoError(t, method.Verify(signingInput, signature, key.PublicKey()))
	require.ErrorIs(t, method.Verify(signingInput+"x", signature, key.PublicKey()), jwt.ErrSignatureInvalid)
	require.ErrorIs(t, method.Verify(signingInput, append(signature, 0), key.PublicKey()), jwt.ErrSignatureInvalid)

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(headerJSON, &header))
	require.Equal(t, "ML-DSA-44", header.Alg)

	// RFC 7638 thumbprint of an AKP key: the required members in
	// lexicographic order, without whitespace.
	jwk := mldsaJWK(types.JWTAlgorithmMLDSA44, "", key.PublicKey())
	thumbprint := sha256.Sum256([]byte(`{"alg":"` + jwk.Alg + `","kty":"` + jwk.Kty + `","pub":"` + jwk.Pub + `"}`))
	require.Equal(t, header.Kid, base64.RawURLEncoding.EncodeToString(thumbprint[:]),
		"the published JWK must be the key of the RFC example")
}

func TestSecurityManager_MLDSA_SignAndVerifyAndJWKS(t *testing.T) {
	for alg, params := range mldsaParameterSets {
		t.Run(string(alg), func(t *testing.T) {
			privatePEM, _ := mldsaKeyPEM(t, params)
			sm := NewSecurityManager(mldsaConfig(alg, privatePEM))
			require.NoError(t, sm.JWTKeyringError())
			assert.Equal(t, alg, sm.JWTAlgorithm())

			access, err := sm.GenerateAccessToken(*testUser(), nil)
			require.NoError(t, err)
			refresh, _, err := sm.GenerateStatelessRefreshToken(testUser())
			require.NoError(t, err)
			claims, err := sm.ValidateJWTToken(access)
			require.NoError(t, err)
			assert.Equal(t, "user-123", claims["user_id"])
			assert.Equal(t, "access", claims["type"])
			claims, err = sm.ValidateJWTToken(refresh)
			require.NoError(t, err)
			assert.Equal(t, "refresh", claims["type"])

			parsed, parts, err := jwt.NewParser().ParseUnverified(access, jwt.MapClaims{})
			require.NoError(t, err)
			assert.Equal(t, string(alg), parsed.Header["alg"])
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			require.NoError(t, err)
			assert.Len(t, signature, params.SignatureSize())

			keys := sm.JWKS().Keys
			require.Len(t, keys, 1)
			assert.Equal(t, "AKP", keys[0].Kty)
			assert.Equal(t, "sig", keys[0].Use)
			assert.Equal(t, string(alg), keys[0].Alg, "RFC 9964 requires alg on an AKP key")
			assert.Equal(t, parsed.Header["kid"], keys[0].Kid)
			assert.Empty(t, keys[0].N+keys[0].E+keys[0].Crv+keys[0].X+keys[0].Y)
			public, err := base64.RawURLEncoding.DecodeString(keys[0].Pub)
			require.NoError(t, err)
			assert.Len(t, public, params.PublicKeySize())

			// A verifier that only has the published key accepts the token.
			published, err := mldsa.NewPublicKey(params, public)
			require.NoError(t, err)
			signingInput := access[:strings.LastIndex(access, ".")]
			require.NoError(t, mldsa.Verify(published, []byte(signingInput), signature, &mldsa.Options{}))

			encoded, err := json.Marshal(keys[0])
			require.NoError(t, err)
			assert.NotContains(t, string(encoded), "priv", "the seed is never published")
		})
	}
}

func TestSecurityManager_MLDSA_RejectsForgedAndForeignTokens(t *testing.T) {
	privatePEM, _ := mldsaKeyPEM(t, mldsa.MLDSA44())
	sm := NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, privatePEM))
	require.NoError(t, sm.JWTKeyringError())
	token, err := sm.GenerateAccessToken(*testUser(), nil)
	require.NoError(t, err)

	parts := strings.Split(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	forged := strings.Replace(string(payload), "user-123", "user-999", 1)
	require.NotEqual(t, string(payload), forged)
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(forged))
	_, err = sm.ValidateJWTToken(strings.Join(parts, "."))
	require.Error(t, err, "changed claims must not verify")

	otherPEM, _ := mldsaKeyPEM(t, mldsa.MLDSA44())
	other := NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, otherPEM))
	_, err = other.ValidateJWTToken(token)
	require.Error(t, err, "another key must not verify the token")

	rsaManager := NewSecurityManager(types.SecurityConfig{
		JwtSecretKey: "this-is-a-32-character-secret-ok", Session: types.SessionConfig{AccessTokenTTL: time.Hour},
		JWTAlgorithm: types.JWTAlgorithmRS256, JWTPrivateKeyPEM: generateRSAPEM(t), JWTKeyID: sm.keyring.kid,
	})
	require.NoError(t, rsaManager.JWTKeyringError())
	_, err = rsaManager.ValidateJWTToken(token)
	require.Error(t, err, "an RS256 deployment must not accept an ML-DSA token, even under its own key ID")

	hmacManager := NewSecurityManager(types.SecurityConfig{JwtSecretKey: "this-is-a-32-character-secret-ok", Session: types.SessionConfig{AccessTokenTTL: time.Hour}})
	hmacToken, err := hmacManager.GenerateAccessToken(*testUser(), nil)
	require.NoError(t, err)
	_, err = sm.ValidateJWTToken(hmacToken)
	require.Error(t, err, "an ML-DSA deployment must not accept an HS256 token")
}

func TestSecurityManager_MLDSA_KeyErrors(t *testing.T) {
	key44, public44 := mldsaKeyPEM(t, mldsa.MLDSA44())
	key65, _ := mldsaKeyPEM(t, mldsa.MLDSA65())
	_, otherPublic44 := mldsaKeyPEM(t, mldsa.MLDSA44())

	t.Run("key of another parameter set", func(t *testing.T) {
		err := NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, key65)).JWTKeyringError()
		require.ErrorContains(t, err, "ML-DSA-44 requires an ML-DSA-44 key")
	})
	t.Run("key of another algorithm", func(t *testing.T) {
		der, err := x509.MarshalPKCS8PrivateKey(mustRSAKey(t))
		require.NoError(t, err)
		rsaPKCS8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		err = NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, rsaPKCS8)).JWTKeyringError()
		require.ErrorContains(t, err, "not ML-DSA")
	})
	t.Run("ML-DSA key under another algorithm", func(t *testing.T) {
		cfg := mldsaConfig(types.JWTAlgorithmRS256, key44)
		require.Error(t, NewSecurityManager(cfg).JWTKeyringError())
		cfg.JWTAlgorithm = types.JWTAlgorithmES256
		require.Error(t, NewSecurityManager(cfg).JWTKeyringError())
	})
	t.Run("matching public key", func(t *testing.T) {
		cfg := mldsaConfig(types.JWTAlgorithmMLDSA44, key44)
		cfg.JWTPublicKeyPEM = public44
		require.NoError(t, NewSecurityManager(cfg).JWTKeyringError())
	})
	t.Run("public key of another key pair", func(t *testing.T) {
		cfg := mldsaConfig(types.JWTAlgorithmMLDSA44, key44)
		cfg.JWTPublicKeyPEM = otherPublic44
		require.ErrorContains(t, NewSecurityManager(cfg).JWTKeyringError(), "do not match")
	})
	t.Run("key that holds the expanded form", func(t *testing.T) {
		// OpenSSL writes the seed together with the expanded key by default.
		// Go reads the seed-only form, and its error says how to convert.
		der, err := x509.MarshalPKCS8PrivateKey(mustMLDSAKey(t))
		require.NoError(t, err)
		seedField := der[len(der)-mldsa.PrivateKeySize-2:]
		require.Equal(t, []byte{0x80, mldsa.PrivateKeySize}, seedField[:2])
		seedField[0] = 0x30 // SEQUENCE: the "both" form
		err = NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))).JWTKeyringError()
		require.ErrorContains(t, err, "seed-only")
	})
}

// TestMLDSA_KeyRotation covers the two rotations a host performs: moving
// from RS256 to ML-DSA, and replacing one ML-DSA key with another.
func TestMLDSA_KeyRotation(t *testing.T) {
	rsaKey := mustRSAKey(t)
	rsaPublicDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaConfig := types.SecurityConfig{
		JwtSecretKey: "this-is-a-32-character-secret-ok", Session: types.SessionConfig{AccessTokenTTL: time.Hour},
		AuthMode: types.AuthModeBearer, JWTAlgorithm: types.JWTAlgorithmRS256, JWTKeyID: "rsa-2026",
		JWTPrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
	}
	before := NewSecurityManager(rsaConfig)
	require.NoError(t, before.JWTKeyringError())
	rsaToken, err := before.GenerateAccessToken(*testUser(), nil)
	require.NoError(t, err)

	firstPEM, firstPublic := mldsaKeyPEM(t, mldsa.MLDSA44())
	firstConfig := mldsaConfig(types.JWTAlgorithmMLDSA44, firstPEM)
	firstConfig.JWTKeyID = "mldsa-1"
	firstConfig.RetainedJWTKeys = []types.JWTVerificationKey{{
		ID: "rsa-2026", Algorithm: types.JWTAlgorithmRS256, NotAfter: time.Now().Add(time.Hour),
		PublicKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPublicDER}),
	}}
	first := NewSecurityManager(firstConfig)
	require.NoError(t, first.JWTKeyringError())
	_, err = first.ValidateJWTToken(rsaToken)
	require.NoError(t, err, "tokens issued before the switch stay valid while the RSA key is retained")
	mldsaToken, err := first.GenerateAccessToken(*testUser(), nil)
	require.NoError(t, err)
	require.Len(t, first.JWKS().Keys, 2, "the key set carries both keys during the overlap")

	// A token that names the retained RSA key but is signed with ML-DSA.
	confused := jwt.NewWithClaims(mldsaMethods[types.JWTAlgorithmMLDSA44], jwt.MapClaims{
		"sub": "user-123", "iss": "goauth", "aud": "goauth", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	})
	confused.Header["kid"] = "rsa-2026"
	confusedToken, err := confused.SignedString(first.keyring.privateKey)
	require.NoError(t, err)
	_, err = first.ValidateJWTToken(confusedToken)
	require.Error(t, err, "a key is only used with its own algorithm")

	secondPEM, _ := mldsaKeyPEM(t, mldsa.MLDSA44())
	secondConfig := mldsaConfig(types.JWTAlgorithmMLDSA44, secondPEM)
	secondConfig.JWTKeyID = "mldsa-2"
	secondConfig.RetainedJWTKeys = []types.JWTVerificationKey{{
		ID: "mldsa-1", Algorithm: types.JWTAlgorithmMLDSA44, PublicKeyPEM: firstPublic, NotAfter: time.Now().Add(time.Hour),
	}}
	second := NewSecurityManager(secondConfig)
	require.NoError(t, second.JWTKeyringError())
	_, err = second.ValidateJWTToken(mldsaToken)
	require.NoError(t, err)
	_, err = second.ValidateJWTToken(rsaToken)
	require.Error(t, err, "the RSA key is no longer retained")
	keys := second.JWKS().Keys
	require.Len(t, keys, 2)
	for _, key := range keys {
		require.Equal(t, "AKP", key.Kty)
	}

	secondConfig.RetainedJWTKeys[0].NotAfter = time.Now().Add(-time.Second)
	retired := NewSecurityManager(secondConfig)
	require.NoError(t, retired.JWTKeyringError())
	_, err = retired.ValidateJWTToken(mldsaToken)
	require.Error(t, err)
	require.Len(t, retired.JWKS().Keys, 1)

	t.Run("retained key of another parameter set", func(t *testing.T) {
		_, public65 := mldsaKeyPEM(t, mldsa.MLDSA65())
		cfg := secondConfig
		cfg.RetainedJWTKeys = []types.JWTVerificationKey{{ID: "old", Algorithm: types.JWTAlgorithmMLDSA44, PublicKeyPEM: public65, NotAfter: time.Now().Add(time.Hour)}}
		require.ErrorContains(t, NewSecurityManager(cfg).JWTKeyringError(), "requires an ML-DSA-44 key")
	})
	t.Run("retained key without a public key", func(t *testing.T) {
		cfg := secondConfig
		cfg.RetainedJWTKeys = []types.JWTVerificationKey{{ID: "old", Algorithm: types.JWTAlgorithmMLDSA44, NotAfter: time.Now().Add(time.Hour)}}
		require.Error(t, NewSecurityManager(cfg).JWTKeyringError())
	})
}

type fixedClaims jwt.MapClaims

func (c fixedClaims) GetClaims(*models.User) (jwt.MapClaims, error) { return jwt.MapClaims(c), nil }

// TestMLDSA_CookieLimit: with cookies in use, an ML-DSA-44 credential fits
// with GoAuth's own claims, and one that custom claims push past the size of
// a cookie is refused instead of being issued and then dropped by the browser.
func TestMLDSA_CookieLimit(t *testing.T) {
	privatePEM, _ := mldsaKeyPEM(t, mldsa.MLDSA44())
	user := &models.User{ID: "0193a5b2-7c1e-7d3a-9f41-2b6c8e5d4a10", Email: "u@example.com"}
	cookieSize := func(purpose, token string) int { return len("goauth_"+purpose+"_session") + 1 + len(token) }

	for _, mode := range []types.AuthMode{"", types.AuthModeBoth, types.AuthModeCookie} {
		cfg := mldsaConfig(types.JWTAlgorithmMLDSA44, privatePEM)
		cfg.AuthMode = mode
		cfg.Session.Name = "session"
		sm := NewSecurityManager(cfg)
		require.NoError(t, sm.JWTKeyringError())

		access, err := sm.GenerateAccessToken(*user, nil)
		require.NoError(t, err)
		refresh, _, err := sm.GenerateStatelessRefreshToken(user)
		require.NoError(t, err)
		require.LessOrEqual(t, cookieSize("access", access), maxCookieBytes)
		require.LessOrEqual(t, cookieSize("refresh", refresh), maxCookieBytes)

		// Custom claims that still fit.
		sm.Config.CustomClaimsProvider = fixedClaims{"org": strings.Repeat("a", 200)}
		access, err = sm.GenerateAccessToken(*user, nil)
		require.NoError(t, err)
		require.LessOrEqual(t, cookieSize("access", access), maxCookieBytes)

		sm.Config.CustomClaimsProvider = fixedClaims{"org": strings.Repeat("a", 600)}
		_, err = sm.GenerateAccessToken(*user, nil)
		require.ErrorContains(t, err, "does not fit in a cookie", "mode %q", mode)
	}

	t.Run("bearer tokens are not limited", func(t *testing.T) {
		sm := NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, privatePEM))
		sm.Config.CustomClaimsProvider = fixedClaims{"org": strings.Repeat("a", 600)}
		token, err := sm.GenerateAccessToken(*user, nil)
		require.NoError(t, err)
		_, err = sm.ValidateJWTToken(token)
		require.NoError(t, err)
	})
	t.Run("other algorithms are not limited", func(t *testing.T) {
		sm := NewSecurityManager(types.SecurityConfig{
			JwtSecretKey: "this-is-a-32-character-secret-ok", Session: types.SessionConfig{AccessTokenTTL: time.Hour},
			JWTAlgorithm: types.JWTAlgorithmRS256, JWTPrivateKeyPEM: generateRSAPEM(t),
			CustomClaimsProvider: fixedClaims{"org": strings.Repeat("a", 3500)},
		})
		_, err := sm.GenerateAccessToken(*user, nil)
		require.NoError(t, err)
	})
}

func TestTokenSigner_MLDSA(t *testing.T) {
	for alg, params := range mldsaParameterSets {
		t.Run(string(alg), func(t *testing.T) {
			privatePEM, _ := mldsaKeyPEM(t, params)
			signer, err := NewTokenSigner(types.SecurityConfig{JWTPrivateKeyPEM: privatePEM})
			require.NoError(t, err)
			require.Equal(t, alg, signer.Algorithm(), "the algorithm is inferred from the key")
			require.Len(t, signer.JWKS().Keys, 1)

			token, err := signer.Sign("at+jwt", accessClaims())
			require.NoError(t, err)
			claims, err := signer.Verify("at+jwt", token)
			require.NoError(t, err)
			require.Equal(t, "user-1", claims["sub"])
			_, err = signer.Verify("other+jwt", token)
			require.Error(t, err)

			idToken, err := signer.SignIDToken(accessClaims())
			require.NoError(t, err)
			require.NotEmpty(t, idToken)
		})
	}

	privatePEM, _ := mldsaKeyPEM(t, mldsa.MLDSA44())
	signer, err := NewTokenSigner(types.SecurityConfig{JWTPrivateKeyPEM: privatePEM})
	require.NoError(t, err)
	same, err := NewTokenSigner(types.SecurityConfig{JWTPrivateKeyPEM: privatePEM})
	require.NoError(t, err)
	rsaSigner, err := NewTokenSigner(types.SecurityConfig{JWTPrivateKeyPEM: rsaPEM(t)})
	require.NoError(t, err)
	require.True(t, signer.SharesKeyWith(same))
	require.False(t, signer.SharesKeyWith(rsaSigner))
	require.False(t, rsaSigner.SharesKeyWith(signer))

	// The security manager's signer shares its ML-DSA key.
	sm := NewSecurityManager(mldsaConfig(types.JWTAlgorithmMLDSA44, privatePEM))
	fromManager, err := sm.TokenSigner()
	require.NoError(t, err)
	require.True(t, signer.SharesKeyWith(fromManager))
}

func TestMLDSASigningMethod_RejectsWrongKeys(t *testing.T) {
	method := mldsaMethods[types.JWTAlgorithmMLDSA44]
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	_, err = method.Sign("input", key65)
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
	_, err = method.Sign("input", (*mldsa.PrivateKey)(nil))
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
	_, err = method.Sign("input", mustRSAKey(t))
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)

	require.ErrorIs(t, method.Verify("input", nil, key65.PublicKey()), jwt.ErrInvalidKey)
	require.ErrorIs(t, method.Verify("input", nil, (*mldsa.PublicKey)(nil)), jwt.ErrInvalidKey)
	require.ErrorIs(t, method.Verify("input", nil, &mustRSAKey(t).PublicKey), jwt.ErrInvalidKeyType)

	for alg := range mldsaParameterSets {
		require.Equal(t, string(alg), jwt.GetSigningMethod(string(alg)).Alg(), "jwt.Parse resolves the algorithm by name")
	}
}
