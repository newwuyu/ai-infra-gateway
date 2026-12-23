package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const cipherPrefix = "v1:"

// Cipher provides AES-256-GCM authenticated encryption with AAD support.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher validates a 32-byte key and constructs a Cipher.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// ParseMasterKey parses a 32-byte master key encoded as base64 (standard/URL) or hex.
func ParseMasterKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty master key")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("master key must decode to exactly 32 bytes (64 hex chars or base64)")
}

// LoadExistingMasterKey loads the master key from envKey or keyFile without creating one.
// Returns (key, keyPathUsed, found, err).
func LoadExistingMasterKey(envKey, keyFile string) ([]byte, string, bool, error) {
	if strings.TrimSpace(envKey) != "" {
		k, err := ParseMasterKey(envKey)
		if err != nil {
			return nil, "", false, fmt.Errorf("parse GATEWAY_MASTER_KEY: %w", err)
		}
		return k, "env:GATEWAY_MASTER_KEY", true, nil
	}
	if strings.TrimSpace(keyFile) == "" {
		return nil, "", false, errors.New("neither GATEWAY_MASTER_KEY nor master key file configured")
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, keyFile, false, nil
		}
		return nil, keyFile, false, fmt.Errorf("read master key file %s: %w", keyFile, err)
	}
	k, err := ParseMasterKey(string(data))
	if err != nil {
		return nil, keyFile, false, fmt.Errorf("parse master key file %s: %w", keyFile, err)
	}
	return k, keyFile, true, nil
}

// WriteFileExclusive0600 creates path exclusively with mode 0600 and syncs it to disk.
// It refuses to overwrite an existing file so pre-existing loose permissions are never preserved.
func WriteFileExclusive0600(path string, data []byte) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("file path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create dir for %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s: %w", path, err)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// GenerateAndSaveMasterKey generates a new random 32-byte key and saves it exclusively to keyFile (0600).
// If another process creates keyFile concurrently, it waits briefly and reads back the winning key
// instead of overwriting it.
func GenerateAndSaveMasterKey(keyFile string) ([]byte, string, error) {
	if strings.TrimSpace(keyFile) == "" {
		return nil, "", errors.New("master key file path is empty")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, keyFile, fmt.Errorf("generate random master key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	if err := WriteFileExclusive0600(keyFile, []byte(encoded)); err != nil {
		if errors.Is(err, os.ErrExist) {
			var lastErr error
			for i := 0; i < 15; i++ {
				existing, src, found, loadErr := LoadExistingMasterKey("", keyFile)
				if found && loadErr == nil {
					ZeroBytes(key)
					return existing, src, nil
				}
				if loadErr != nil {
					lastErr = loadErr
				}
				time.Sleep(20 * time.Millisecond)
			}
			ZeroBytes(key)
			if lastErr != nil {
				return nil, keyFile, fmt.Errorf("master key file %s already exists but failed to load after concurrent creation: %w", keyFile, lastErr)
			}
			return nil, keyFile, fmt.Errorf("master key file %s already exists but could not be read", keyFile)
		}
		ZeroBytes(key)
		return nil, keyFile, fmt.Errorf("write master key file %s: %w", keyFile, err)
	}
	return key, keyFile, nil
}

// LoadOrGenerateMasterKey loads the master key from envKey, or keyFile, or generates
// a new random 32-byte key and saves it to keyFile (0600 permissions).
// Returns (key, generated, keyPathUsed, err).
func LoadOrGenerateMasterKey(envKey, keyFile string) ([]byte, bool, string, error) {
	key, src, found, err := LoadExistingMasterKey(envKey, keyFile)
	if err != nil || found {
		return key, false, src, err
	}
	key, src, err = GenerateAndSaveMasterKey(keyFile)
	if err != nil {
		return nil, false, src, err
	}
	return key, true, src, nil
}

// Encrypt encrypts plaintext with AES-256-GCM bound to aad.
// Output format: v1:<base64(nonce || ciphertext || tag)>.
func (c *Cipher) Encrypt(plaintext []byte, aad string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	ct := c.aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return cipherPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts a v1: AES-256-GCM ciphertext verifying aad.
func (c *Cipher) Decrypt(encoded string, aad string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("empty ciphertext")
	}
	if !strings.HasPrefix(encoded, cipherPrefix) {
		return nil, errors.New("unsupported ciphertext version")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	ns := c.aead.NonceSize()
	if len(raw) < ns+c.aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	pt, err := c.aead.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, errors.New("decryption failed: authentication error or wrong key/AAD")
	}
	return pt, nil
}

// ZeroBytes overwrites a byte slice with zeros to minimize secret retention in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
