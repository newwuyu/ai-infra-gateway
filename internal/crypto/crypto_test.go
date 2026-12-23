package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestEncryptDecryptAndAAD(t *testing.T) {
	key, err := ParseMasterKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	plain := []byte(`{"password":"super-secret-password"}`)
	ct, err := c.Encrypt(plain, "instance:abc-123")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ct == string(plain) {
		t.Fatal("ciphertext must not equal plaintext")
	}

	// Valid AAD succeeds
	got, err := c.Decrypt(ct, "instance:abc-123")
	if err != nil {
		t.Fatalf("Decrypt valid AAD: %v", err)
	}
	if string(got) != string(plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}

	// Swapped AAD must fail
	if _, err := c.Decrypt(ct, "instance:other-999"); err == nil {
		t.Fatal("expected decryption failure when AAD is tampered")
	}
}

func TestRedactAndMask(t *testing.T) {
	raw := "connect failed: root:MyP@ssw0rd@tcp(10.0.0.1:3306)/db token=agw_abcdefghijklmno1234"
	redacted := RedactSecrets(raw, "MyP@ssw0rd")
	if redacted == raw || len(redacted) == 0 {
		t.Fatalf("expected redaction, got %q", redacted)
	}
	if got := MaskColumnValue("13812345678", "phone_mask"); got != "138****5678" {
		t.Fatalf("phone_mask got %q", got)
	}
	if got := MaskColumnValue("alice@example.com", "email_mask"); got != "al***@example.com" {
		t.Fatalf("email_mask got %q", got)
	}
}

func TestWriteFileExclusiveAndConcurrentMasterKey(t *testing.T) {
	dir := t.TempDir()

	// #51: WriteFileExclusive0600 refuses to overwrite a pre-existing file.
	pwFile := filepath.Join(dir, "initial-admin-password.txt")
	if err := os.WriteFile(pwFile, []byte("preexisting"), 0644); err != nil {
		t.Fatalf("seed preexisting file: %v", err)
	}
	if err := WriteFileExclusive0600(pwFile, []byte("new-secret")); err == nil {
		t.Fatal("#51 expected error refusing to overwrite existing file")
	}
	got, err := os.ReadFile(pwFile)
	if err != nil || string(got) != "preexisting" {
		t.Fatalf("#51 preexisting file modified: %q err=%v", string(got), err)
	}

	freshFile := filepath.Join(dir, "sub", "fresh.txt")
	if err := WriteFileExclusive0600(freshFile, []byte("ok")); err != nil {
		t.Fatalf("#51 WriteFileExclusive0600 fresh: %v", err)
	}

	// #50: Concurrent GenerateAndSaveMasterKey calls converge on the exact same key on disk.
	keyFile := filepath.Join(dir, "secrets", "master.key")
	const workers = 8
	keys := make([][]byte, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			k, _, err := GenerateAndSaveMasterKey(keyFile)
			keys[idx] = k
			errs[idx] = err
		}(i)
	}
	close(start)
	wg.Wait()

	diskKey, _, found, err := LoadExistingMasterKey("", keyFile)
	if err != nil || !found {
		t.Fatalf("#50 LoadExistingMasterKey failed: found=%v err=%v", found, err)
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("#50 worker %d failed: %v", i, errs[i])
		}
		if !bytes.Equal(keys[i], diskKey) {
			t.Fatalf("#50 worker %d got divergent key from disk", i)
		}
	}
}
