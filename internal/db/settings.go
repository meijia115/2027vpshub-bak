package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// GetSetting retrieves a setting by key, decrypting it automatically if stored encrypted.
func (s *Store) GetSetting(key string) (string, bool, error) {
	var raw string
	var isEnc int
	err := s.sqlDB.QueryRow(`SELECT value, is_encrypted FROM settings WHERE key = ?`, key).Scan(&raw, &isEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get setting %q: %w", key, err)
	}
	if isEnc == 1 && raw != "" {
		plain, decErr := s.Decrypt(raw)
		if decErr != nil {
			return "", true, fmt.Errorf("decrypt setting %q: %w", key, decErr)
		}
		return plain, true, nil
	}
	return raw, true, nil
}

// GetSettingOrDefault retrieves a setting or returns fallback if missing or empty.
func (s *Store) GetSettingOrDefault(key, fallback string) (string, error) {
	val, found, err := s.GetSetting(key)
	if err != nil {
		return "", err
	}
	if !found || val == "" {
		return fallback, nil
	}
	return val, nil
}

// SetSetting upserts a setting key. When encrypt is true, value is encrypted with AES-256-GCM.
func (s *Store) SetSetting(key, value string, encrypt bool) error {
	stored := value
	encFlag := 0
	if encrypt {
		encFlag = 1
		if value != "" {
			var err error
			stored, err = s.Encrypt(value)
			if err != nil {
				return fmt.Errorf("encrypt setting %q: %w", key, err)
			}
		}
	}
	_, err := s.sqlDB.Exec(`
		INSERT INTO settings (key, value, is_encrypted, updated_at)
		VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET
			value = excluded.value,
			is_encrypted = excluded.is_encrypted,
			updated_at = CURRENT_TIMESTAMP
	`, key, stored, encFlag)
	if err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}

// DeleteSetting deletes a setting entry by key.
func (s *Store) DeleteSetting(key string) error {
	_, err := s.sqlDB.Exec(`DELETE FROM settings WHERE key = ?`, key)
	if err != nil {
		return fmt.Errorf("delete setting %q: %w", key, err)
	}
	return nil
}
