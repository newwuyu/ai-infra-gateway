package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const AgentTokenPrefix = "agw_"

// GenerateAgentToken generates a cryptographically random Agent API token,
// returning (plaintextToken, sha256HashHex, displayPrefix, err).
func GenerateAgentToken() (string, string, string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", fmt.Errorf("rand agent token: %w", err)
	}
	token := AgentTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	hash := HashToken(token)
	prefix := token
	if len(prefix) > 10 {
		prefix = prefix[:10]
	}
	return token, hash, prefix, nil
}

// HashToken returns hex-encoded SHA-256 of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// HashPassword hashes a plaintext admin password with bcrypt.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// VerifyPassword compares a bcrypt hash with a plaintext password.
func VerifyPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// RandomPassword generates a readable random initial password.
func RandomPassword(length int) (string, error) {
	const charset = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%"
	if length <= 0 {
		length = 16
	}
	b := make([]byte, length)
	rb := make([]byte, length)
	if _, err := io.ReadFull(rand.Reader, rb); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = charset[int(rb[i])%len(charset)]
	}
	return string(b), nil
}

// DeriveSubKey deterministically derives a 32-byte key from a master key and purpose label.
func DeriveSubKey(masterKey []byte, label string) []byte {
	h := sha256.New()
	h.Write(masterKey)
	h.Write([]byte(":"))
	h.Write([]byte(label))
	return h.Sum(nil)
}

type AdminClaims struct {
	UserID       string `json:"uid"`
	Username     string `json:"usr"`
	Role         string `json:"role"`
	TokenVersion int    `json:"ver"`
	jwt.RegisteredClaims
}

// SignAdminJWT issues a signed HS256 JWT for an admin console user bound to tokenVersion.
func SignAdminJWT(secret []byte, userID, username, role string, tokenVersion int, ttl time.Duration) (string, error) {
	now := time.Now()
	claims := AdminClaims{
		UserID:       userID,
		Username:     username,
		Role:         role,
		TokenVersion: tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			Issuer:    "ai-infra-gateway",
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(secret)
}

// VerifyAdminJWT parses and verifies an admin console JWT.
func VerifyAdminJWT(secret []byte, tokenStr string) (*AdminClaims, error) {
	tok, err := jwt.ParseWithClaims(tokenStr, &AdminClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return secret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*AdminClaims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid jwt claims")
	}
	return claims, nil
}
