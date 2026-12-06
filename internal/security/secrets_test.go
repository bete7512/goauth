package security

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bete7512/goauth/pkg/models"
	"github.com/bete7512/goauth/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestTokenDigestIsStableAndPrefixed(t *testing.T) {
	d := TokenDigest("abc")
	require.True(t, strings.HasPrefix(d, tokenDigestPrefix))
	require.Equal(t, d, TokenDigest("abc"))
	require.NotEqual(t, d, TokenDigest("abd"))
	require.NotContains(t, d, "abc")
}

func TestFindByTokenDigest(t *testing.T) {
	stored := map[string]string{
		TokenDigest("fresh"): "digest-row",
		"rawvalue":           "raw-row",
	}
	var lookups []string
	find := func(_ context.Context, value string) (string, error) {
		lookups = append(lookups, value)
		if row, ok := stored[value]; ok {
			return row, nil
		}
		return "", models.ErrNotFound
	}
	ctx := context.Background()

	row, err := FindByTokenDigest(ctx, "fresh", find)
	require.NoError(t, err)
	require.Equal(t, "digest-row", row)
	require.Equal(t, []string{TokenDigest("fresh")}, lookups, "a token is looked up once, by its digest")

	lookups = nil
	_, err = FindByTokenDigest(ctx, "rawvalue", find)
	require.ErrorIs(t, err, models.ErrNotFound, "a row holding a raw value is never matched")
	require.Equal(t, []string{TokenDigest("rawvalue")}, lookups)

	_, err = FindByTokenDigest(ctx, TokenDigest("fresh"), find)
	require.ErrorIs(t, err, models.ErrNotFound, "a digest copied from the database is not a token")

	boom := errors.New("db down")
	_, err = FindByTokenDigest(ctx, "x", func(context.Context, string) (string, error) { return "", boom })
	require.ErrorIs(t, err, boom)
}

func TestCodeDigestAndMatches(t *testing.T) {
	key := CodeKey(types.SecurityConfig{JwtSecretKey: "a-secret-of-at-least-32-characters!"})
	stored := CodeDigest(key, "token-1", "123456")
	require.True(t, strings.HasPrefix(stored, codeDigestPrefix))
	require.NotContains(t, stored, "123456")

	require.True(t, CodeMatches(key, "token-1", stored, "123456"))
	require.False(t, CodeMatches(key, "token-1", stored, "000000"), "wrong code")
	require.False(t, CodeMatches(key, "token-2", stored, "123456"), "digest is bound to its row")
	require.False(t, CodeMatches(key, "token-1", stored, stored), "the stored digest is not a code")

	other := CodeKey(types.SecurityConfig{JwtSecretKey: "another-secret-of-at-least-32-chars"})
	require.False(t, CodeMatches(other, "token-1", stored, "123456"), "digest depends on the server secret")

	require.False(t, CodeMatches(key, "token-1", "654321", "654321"), "a plain stored code never matches")
	require.False(t, CodeMatches(key, "token-1", "", ""), "empty values never match")
}
