package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriodSeconds = 30

// GenerateTOTPSecret generates a random base32-encoded 160-bit TOTP secret.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// BuildOTPAuthURI formats an otpauth://totp/ URI for authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateTOTPAt computes the 6-digit RFC 6238 TOTP code at t and returns remaining seconds in the window.
func GenerateTOTPAt(secret string, t time.Time) (string, int, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", 0, fmt.Errorf("decode totp secret: %w", err)
	}
	unixSec := t.Unix()
	counter := uint64(unixSec / totpPeriodSeconds)
	remaining := totpPeriodSeconds - int(unixSec%totpPeriodSeconds)

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1000000
	return fmt.Sprintf("%06d", otp), remaining, nil
}

// VerifyTOTP checks a 6-digit TOTP code allowing +-1 step (30s) clock drift.
func VerifyTOTP(secret, code string, now time.Time) (bool, error) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 {
		return false, nil
	}
	for delta := -1; delta <= 1; delta++ {
		candidateTime := now.Add(time.Duration(delta*totpPeriodSeconds) * time.Second)
		expected, _, err := GenerateTOTPAt(secret, candidateTime)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
			return true, nil
		}
	}
	return false, nil
}
