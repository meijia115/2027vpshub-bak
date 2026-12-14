package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/meijia115/2027vpshub/internal/crypto"
	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database handle and the AES-256-GCM master key.
type Store struct {
	sqlDB     *sql.DB
	masterKey []byte
}

// Open initializes the SQLite database at dbPath, applies pragmas, and runs migrations.
func Open(dbPath string, masterKey []byte) (*Store, error) {
	if len(masterKey) != crypto.MasterKeySize {
		return nil, fmt.Errorf("invalid master key size: got %d, want %d", len(masterKey), crypto.MasterKeySize)
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}
	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single-writer connection eliminates SQLITE_BUSY contention inside the process.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := sqlDB.Exec(p); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{
		sqlDB:     sqlDB,
		masterKey: append([]byte(nil), masterKey...),
	}
	if err := s.migrate(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.sqlDB == nil {
		return nil
	}
	return s.sqlDB.Close()
}

// DB exposes the raw *sql.DB for module repositories.
func (s *Store) DB() *sql.DB {
	return s.sqlDB
}

// Encrypt encrypts sensitive plaintext using the store's master key.
func (s *Store) Encrypt(plain string) (string, error) {
	return crypto.EncryptString(s.masterKey, plain)
}

// Decrypt decrypts sensitive ciphertext using the store's master key.
func (s *Store) Decrypt(encoded string) (string, error) {
	return crypto.DecryptString(s.masterKey, encoded)
}
