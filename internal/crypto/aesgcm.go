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
)

const MasterKeySize = 32

// LoadOrCreateMasterKey loads a 32-byte master key from path or generates one with 0600 permissions.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		trimmed := strings.TrimSpace(string(data))
		if len(trimmed) == MasterKeySize*2 {
			decoded, hexErr := hex.DecodeString(trimmed)
			if hexErr == nil && len(decoded) == MasterKeySize {
				return decoded, nil
			}
		}
		if len(data) == MasterKeySize {
			return data, nil
		}
		return nil, fmt.Errorf("invalid master key length in %s", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read master key: %w", err)
	}

	if mkErr := os.MkdirAll(filepath.Dir(path), 0700); mkErr != nil {
		return nil, fmt.Errorf("create master key directory: %w", mkErr)
	}
	key := make([]byte, MasterKeySize)
	if _, randErr := rand.Read(key); randErr != nil {
		return nil, fmt.Errorf("generate master key: %w", randErr)
	}
	hexPayload := hex.EncodeToString(key) + "\n"
	if writeErr := os.WriteFile(path, []byte(hexPayload), 0600); writeErr != nil {
		return nil, fmt.Errorf("write master key: %w", writeErr)
	}
	return key, nil
}

// EncryptString encrypts plaintext using AES-256-GCM and encodes nonce+ciphertext as base64.
func EncryptString(key []byte, plaintext string) (string, error) {
	if len(key) != MasterKeySize {
		return "", errors.New("invalid AES-256 key size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptString decodes base64(nonce+ciphertext) and decrypts it with AES-256-GCM.
func DecryptString(key []byte, encoded string) (string, error) {
	if len(key) != MasterKeySize {
		return "", errors.New("invalid AES-256 key size")
	}
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext too short")
	}
	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	plain, err := gcm.Open(nil, nonce, payload, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(plain), nil
}
