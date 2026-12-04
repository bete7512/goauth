//go:build integration

package integration_test

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bete7512/goauth/pkg/auth"
	"github.com/bete7512/goauth/pkg/config"
	"github.com/bete7512/goauth/pkg/models"
	"github.com/bete7512/goauth/pkg/types"
	h "github.com/bete7512/goauth/tests/integration/testhelpers"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// maxCookieBytes is the largest cookie a browser stores, name and value
// together.
const maxCookieBytes = 4096

func mldsaPrivateKeyPEM(t *testing.T, params mldsa.Parameters) []byte {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func cookieRequest(method, path string, cookies []*http.Cookie) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// TestMLDSA_CookieSignInAndPublishedKey signs in with ML-DSA-44 in the default
// transport (cookies and bearer): the credential cookies must be small enough
// for a browser to keep, must authenticate requests and refresh on their own,
// and the token must verify against the key the JWKS endpoint publishes.
func TestMLDSA_CookieSignInAndPublishedKey(t *testing.T) {
	_, handler := h.SetupStatelessAuthWithSecurity(t, func(s *types.SecurityConfig) {
		s.JWTAlgorithm = types.JWTAlgorithmMLDSA44
		s.JWTPrivateKeyPEM = mldsaPrivateKeyPEM(t, mldsa.MLDSA44())
	})

	cookies := credentialCookies(t, handler, "mldsa-cookies@example.com")
	byName := map[string]*http.Cookie{}
	for _, c := range cookies {
		byName[c.Name] = c
		require.LessOrEqual(t, len(c.Name)+1+len(c.Value), maxCookieBytes, "browsers drop cookie %s above %d bytes", c.Name, maxCookieBytes)
		t.Logf("%s: %d bytes", c.Name, len(c.Name)+1+len(c.Value))
	}
	access := byName["goauth_access_session"]
	require.NotNil(t, access)
	require.NotNil(t, byName["goauth_refresh_session"])

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, cookieRequest(http.MethodGet, "/auth/me", cookies))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, cookieRequest(http.MethodPost, "/auth/refresh", cookies))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var refreshed []*http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, "goauth_") {
			require.LessOrEqual(t, len(c.Name)+1+len(c.Value), maxCookieBytes)
			refreshed = append(refreshed, c)
		}
	}
	require.Len(t, refreshed, 2, "a refresh issues both credentials again")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, cookieRequest(http.MethodGet, "/auth/me", refreshed))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// The published key, read the way a downstream verifier would.
	w = h.JSONGet(handler, "/auth/.well-known/jwks.json")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &set))
	require.Len(t, set.Keys, 1)
	key := set.Keys[0]
	require.Equal(t, "AKP", key["kty"])
	require.Equal(t, "ML-DSA-44", key["alg"])
	require.Equal(t, "sig", key["use"])
	require.NotContains(t, key, "priv")

	parts := strings.Split(access.Value, ".")
	require.Len(t, parts, 3)
	var header map[string]string
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(headerJSON, &header))
	require.Equal(t, "ML-DSA-44", header["alg"])
	require.Equal(t, key["kid"], header["kid"])

	publicBytes, err := base64.RawURLEncoding.DecodeString(key["pub"])
	require.NoError(t, err)
	public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), publicBytes)
	require.NoError(t, err)
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(public, []byte(parts[0]+"."+parts[1]), signature, &mldsa.Options{}))
}

// TestMLDSA_LargerParameterSetsNeedBearer: ML-DSA-65 and ML-DSA-87 tokens are
// larger than a cookie may be, so they are refused with cookies and work as
// bearer tokens.
func TestMLDSA_LargerParameterSetsNeedBearer(t *testing.T) {
	for alg, params := range map[types.JWTAlgorithm]mldsa.Parameters{
		types.JWTAlgorithmMLDSA65: mldsa.MLDSA65(),
		types.JWTAlgorithmMLDSA87: mldsa.MLDSA87(),
	} {
		t.Run(string(alg), func(t *testing.T) {
			key := mldsaPrivateKeyPEM(t, params)

			_, err := auth.New(&config.Config{
				Storage: &types.StorageSet{},
				Security: types.SecurityConfig{
					JwtSecretKey: "security-test-secret-key-32chars", EncryptionKey: "security-test-encryption-key-32!",
					JWTAlgorithm: alg, JWTPrivateKeyPEM: key,
				},
			})
			require.ErrorContains(t, err, "too large for a cookie")

			_, handler := h.SetupStatelessAuthWithSecurity(t, func(s *types.SecurityConfig) {
				s.JWTAlgorithm = alg
				s.JWTPrivateKeyPEM = key
				s.AuthMode = types.AuthModeBearer
			})
			h.Signup(t, handler, "bearer@example.com", "Test1234", "Bearer User")
			w := h.JSONPost(handler, "/auth/login", map[string]interface{}{"email": "bearer@example.com", "password": "Test1234"})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			for _, c := range w.Result().Cookies() {
				require.False(t, strings.HasPrefix(c.Name, "goauth_"), "bearer mode sets no credential cookie")
			}
			data := h.ParseJSON(t, w.Body)["data"].(map[string]interface{})
			accessToken := data["access_token"].(string)
			require.Greater(t, len(accessToken), maxCookieBytes)
			h.Me(t, handler, accessToken)

			w = h.JSONPost(handler, "/auth/refresh", map[string]interface{}{"refresh_token": data["refresh_token"]})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
	}
}

type largeClaims struct{ size int }

func (c largeClaims) GetClaims(*models.User) (jwt.MapClaims, error) {
	return jwt.MapClaims{"profile": strings.Repeat("a", c.size)}, nil
}

// TestMLDSA_ClaimsTooLargeForACookie: custom claims that push an ML-DSA-44
// token past the size of a cookie fail the sign-in. Issuing the credential
// would look like success while the browser drops the cookie.
func TestMLDSA_ClaimsTooLargeForACookie(t *testing.T) {
	key := mldsaPrivateKeyPEM(t, mldsa.MLDSA44())
	setup := func(size int, mode types.AuthMode) http.Handler {
		_, handler := h.SetupStatelessAuthWithSecurity(t, func(s *types.SecurityConfig) {
			s.JWTAlgorithm = types.JWTAlgorithmMLDSA44
			s.JWTPrivateKeyPEM = key
			s.AuthMode = mode
			s.CustomClaimsProvider = largeClaims{size}
		})
		h.Signup(t, handler, "claims@example.com", "Test1234", "Claims User")
		return handler
	}
	login := map[string]interface{}{"email": "claims@example.com", "password": "Test1234"}

	w := h.JSONPost(setup(200, types.AuthModeBoth), "/auth/login", login)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = h.JSONPost(setup(600, types.AuthModeBoth), "/auth/login", login)
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	require.Empty(t, w.Result().Cookies(), "no credential is issued")
	t.Logf("response: %s", w.Body.String())

	w = h.JSONPost(setup(600, types.AuthModeBearer), "/auth/login", login)
	require.Equal(t, http.StatusOK, w.Code, "the limit is about cookies: %s", w.Body.String())
}
