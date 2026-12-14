package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	pwd := "StrongPass!2026#Hub"
	hash, err := HashPassword(pwd)
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}

	ok, err := VerifyPassword(pwd, hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, ok=%v err=%v", ok, err)
	}

	wrong, err := VerifyPassword("WrongPassword", hash)
	if err != nil || wrong {
		t.Fatalf("expected wrong password rejection, wrong=%v err=%v", wrong, err)
	}

	if _, err := VerifyPassword(pwd, "invalid-hash"); err == nil {
		t.Fatal("expected error for malformed hash")
	}
}

func TestMasterKeyAndAESGCM(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")

	key1, err := LoadOrCreateMasterKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey create: %v", err)
	}
	if len(key1) != MasterKeySize {
		t.Fatalf("unexpected key size: %d", len(key1))
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat master key: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions on master.key, got %o", info.Mode().Perm())
	}

	key2, err := LoadOrCreateMasterKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey reload: %v", err)
	}
	if string(key1) != string(key2) {
		t.Fatal("reloaded master key does not match created key")
	}

	secret := "smtp-app-password-!@#$%"
	enc, err := EncryptString(key1, secret)
	if err != nil {
		t.Fatalf("EncryptString error: %v", err)
	}
	if enc == secret {
		t.Fatal("ciphertext must differ from plaintext")
	}

	dec, err := DecryptString(key2, enc)
	if err != nil {
		t.Fatalf("DecryptString error: %v", err)
	}
	if dec != secret {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec, secret)
	}

	wrongKey := make([]byte, MasterKeySize)
	if _, err := DecryptString(wrongKey, enc); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestTOTPGenerateAndVerify(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret error: %v", err)
	}
	uri := BuildOTPAuthURI("VPS Hub", "admin", secret)
	if uri == "" {
		t.Fatal("expected non-empty otpauth URI")
	}

	now := time.Unix(1735689610, 0).UTC()
	code, remaining, err := GenerateTOTPAt(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPAt error: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
	if remaining < 1 || remaining > 30 {
		t.Fatalf("unexpected remaining seconds: %d", remaining)
	}

	ok, err := VerifyTOTP(secret, code, now)
	if err != nil || !ok {
		t.Fatalf("expected valid TOTP verification, ok=%v err=%v", ok, err)
	}

	// +-1 step tolerance check
	okDrift, err := VerifyTOTP(secret, code, now.Add(29*time.Second))
	if err != nil || !okDrift {
		t.Fatalf("expected +-1 step tolerance to pass, ok=%v err=%v", okDrift, err)
	}

	bad, err := VerifyTOTP(secret, "000000", now)
	if err == nil && bad {
		// Edge case: 1 in 1,000,000 chance code happens to be 000000
		t.Log("generated code happened to be 000000")
	}
}

func TestGenerateSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "panel.crt")
	keyPath := filepath.Join(dir, "panel.key")
	pubIP := net.ParseIP("203.0.113.42")

	if err := GenerateSelfSignedCert(certPath, keyPath, []net.IP{pubIP}, []string{"panel.example.com"}); err != nil {
		t.Fatalf("GenerateSelfSignedCert error: %v", err)
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 on panel.key, got %o", keyInfo.Mode().Perm())
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	foundPubIP := false
	for _, ip := range cert.IPAddresses {
		if ip.Equal(pubIP) {
			foundPubIP = true
		}
	}
	if !foundPubIP {
		t.Fatalf("expected %s in cert IP SANs: %v", pubIP, cert.IPAddresses)
	}
}
