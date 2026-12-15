package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (no CGo required)
)

type SharedState struct {
	Labels  uint32
	History []string
	Secrets []StoredSecret
}

type StoredSecret struct {
	SourceTool string   `json:"source_tool"`
	Redacted   string   `json:"redacted"`
	Variants   []string `json:"variants"`
}

type SQLiteStore struct {
	db         *sql.DB
	sessionKey string
	ttl        time.Duration
}

// Open initializes ~/.mcpsnitch/state.db in WAL mode for concurrent multi-MCP access.
func Open(sessionKey string, ttl time.Duration) (*SQLiteStore, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home dir: %w", err)
	}
	dir := filepath.Join(home, ".mcpsnitch")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	dbPath := filepath.Join(dir, "state.db")
	// Set WAL mode, NORMAL sync for speed, and a 5s busy_timeout so concurrent MCP processes never collide
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)", dbPath)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Serialize connections within a single process

	s := &SQLiteStore{
		db:         db,
		sessionKey: sessionKey,
		ttl:        ttl,
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLiteStore) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS sessions (
		session_key TEXT PRIMARY KEY,
		labels      INTEGER NOT NULL DEFAULT 0,
		history     TEXT NOT NULL DEFAULT '[]',
		updated_at  INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS session_secrets (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		session_key TEXT NOT NULL,
		source_tool TEXT NOT NULL,
		redacted    TEXT NOT NULL,
		variants    TEXT NOT NULL,
		created_at  INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_secrets_session ON session_secrets(session_key);
	`
	_, err := s.db.Exec(schema)
	return err
}

// AddTaint atomically merges new taint labels and appends a step to the cross-MCP audit chain.
func (s *SQLiteStore) AddTaint(newLabels uint32, reason string) error {
	now := time.Now().Unix()
	cutoff := time.Now().Add(-s.ttl).Unix()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Evict stale session data older than TTL
	_, _ = tx.Exec(`DELETE FROM sessions WHERE updated_at < ?`, cutoff)
	_, _ = tx.Exec(`DELETE FROM session_secrets WHERE created_at < ?`, cutoff)

	var currentLabels uint32
	var historyJSON string
	err = tx.QueryRow(`SELECT labels, history FROM sessions WHERE session_key = ?`, s.sessionKey).Scan(&currentLabels, &historyJSON)

	var history []string
	if err == nil {
		_ = json.Unmarshal([]byte(historyJSON), &history)
	}

	mergedLabels := currentLabels | newLabels
	if reason != "" {
		history = append(history, reason)
		// Keep the last 20 chain events to bound row size
		if len(history) > 20 {
			history = history[len(history)-20:]
		}
	}

	updatedHistory, _ := json.Marshal(history)
	_, err = tx.Exec(`
		INSERT INTO sessions (session_key, labels, history, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(session_key) DO UPDATE SET
			labels = excluded.labels,
			history = excluded.history,
			updated_at = excluded.updated_at
	`, s.sessionKey, mergedLabels, string(updatedHistory), now)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// AddSecret stores a fingerprinted secret so other MCP processes (e.g., fetch/slack) can detect leaks.
func (s *SQLiteStore) AddSecret(sec StoredSecret) error {
	variantsJSON, err := json.Marshal(sec.Variants)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO session_secrets (session_key, source_tool, redacted, variants, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, s.sessionKey, sec.SourceTool, sec.Redacted, string(variantsJSON), time.Now().Unix())
	return err
}

// LoadState fetches the combined taint labels, history, and secret fingerprints across all MCP servers in this session.
func (s *SQLiteStore) LoadState() (SharedState, error) {
	cutoff := time.Now().Add(-s.ttl).Unix()
	var state SharedState

	var historyJSON string
	err := s.db.QueryRow(`
		SELECT labels, history FROM sessions
		WHERE session_key = ? AND updated_at >= ?
	`, s.sessionKey, cutoff).Scan(&state.Labels, &historyJSON)
	if err != nil && err != sql.ErrNoRows {
		return state, err
	}
	if historyJSON != "" {
		_ = json.Unmarshal([]byte(historyJSON), &state.History)
	}

	rows, err := s.db.Query(`
		SELECT source_tool, redacted, variants FROM session_secrets
		WHERE session_key = ? AND created_at >= ?
	`, s.sessionKey, cutoff)
	if err != nil {
		return state, err
	}
	defer rows.Close()

	for rows.Next() {
		var sec StoredSecret
		var variantsJSON string
		if err := rows.Scan(&sec.SourceTool, &sec.Redacted, &variantsJSON); err == nil {
			_ = json.Unmarshal([]byte(variantsJSON), &sec.Variants)
			state.Secrets = append(state.Secrets, sec)
		}
	}

	return state, rows.Err()
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}
