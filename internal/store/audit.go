package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

type AuditEvent struct {
	ID          int64    `json:"id"`
	Timestamp   int64    `json:"timestamp"`
	SessionKey  string   `json:"session_key"`
	Decision    string   `json:"decision"` // BLOCK, ALLOW_ONCE, ALLOW_SESSION, AUTO_ALLOW
	ToolName    string   `json:"tool_name"`
	ArgsPreview string   `json:"args_preview"`
	TaintLabels uint32   `json:"taint_labels"`
	Reason      string   `json:"reason"`
	Chain       []string `json:"chain"`
}

type ActiveSession struct {
	SessionKey  string   `json:"session_key"`
	Labels      uint32   `json:"labels"`
	History     []string `json:"history"`
	SecretCount int      `json:"secret_count"`
	UpdatedAt   int64    `json:"updated_at"`
}

// MigrateAudit creates the audit_events table (call inside SQLiteStore.migrate()).
func (s *SQLiteStore) MigrateAudit() error {
	schema := `
	CREATE TABLE IF NOT EXISTS audit_events (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp    INTEGER NOT NULL,
		session_key  TEXT NOT NULL,
		decision     TEXT NOT NULL,
		tool_name    TEXT NOT NULL,
		args_preview TEXT NOT NULL,
		taint_labels INTEGER NOT NULL DEFAULT 0,
		reason       TEXT NOT NULL,
		chain        TEXT NOT NULL DEFAULT '[]'
	);
	CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp DESC);
	`
	_, err := s.db.Exec(schema)
	return err
}

// LogAudit records a firewall decision and prunes logs older than 7 days.
func (s *SQLiteStore) LogAudit(ev AuditEvent) error {
	now := time.Now().Unix()
	sevenDaysAgo := time.Now().Add(-7 * 24 * time.Hour).Unix()

	if len(ev.ArgsPreview) > 300 {
		ev.ArgsPreview = ev.ArgsPreview[:300] + "..."
	}
	chainJSON, _ := json.Marshal(ev.Chain)

	_, _ = s.db.Exec(`DELETE FROM audit_events WHERE timestamp < ?`, sevenDaysAgo)
	_, err := s.db.Exec(`
		INSERT INTO audit_events (timestamp, session_key, decision, tool_name, args_preview, taint_labels, reason, chain)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, now, s.sessionKey, ev.Decision, ev.ToolName, ev.ArgsPreview, ev.TaintLabels, ev.Reason, string(chainJSON))
	return err
}

// ListAuditEvents fetches the N most recent firewall events (optionally filtered to blocks only).
func (s *SQLiteStore) ListAuditEvents(limit int, blocksOnly bool) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = 25
	}

	query := `SELECT id, timestamp, session_key, decision, tool_name, args_preview, taint_labels, reason, chain FROM audit_events`
	if blocksOnly {
		query += ` WHERE decision = 'BLOCK'`
	}
	query += ` ORDER BY timestamp DESC LIMIT ?`

	rows, err := s.db.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var ev AuditEvent
		var chainJSON string
		if err := rows.Scan(&ev.ID, &ev.Timestamp, &ev.SessionKey, &ev.Decision, &ev.ToolName, &ev.ArgsPreview, &ev.TaintLabels, &ev.Reason, &chainJSON); err == nil {
			_ = json.Unmarshal([]byte(chainJSON), &ev.Chain)
			events = append(events, ev)
		}
	}
	return events, rows.Err()
}

// ListActiveSessions returns non-expired tainted IDE sessions currently tracked in SQLite.
func (s *SQLiteStore) ListActiveSessions() ([]ActiveSession, error) {
	cutoff := time.Now().Add(-s.ttl).Unix()
	rows, err := s.db.Query(`
		SELECT s.session_key, s.labels, s.history, s.updated_at,
		       (SELECT COUNT(*) FROM session_secrets ss WHERE ss.session_key = s.session_key AND ss.created_at >= ?)
		FROM sessions s
		WHERE s.updated_at >= ?
		ORDER BY s.updated_at DESC
	`, cutoff, cutoff)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	defer rows.Close()

	var out []ActiveSession
	for rows.Next() {
		var sess ActiveSession
		var histJSON string
		if err := rows.Scan(&sess.SessionKey, &sess.Labels, &histJSON, &sess.UpdatedAt, &sess.SecretCount); err == nil {
			_ = json.Unmarshal([]byte(histJSON), &sess.History)
			out = append(out, sess)
		}
	}
	return out, rows.Err()
}

// ClearSessionState lets a developer manually reset taint state (`mcpsnitch status --reset`).
func (s *SQLiteStore) ClearSessionState() error {
	if _, err := s.db.Exec(`DELETE FROM sessions`); err != nil {
		return fmt.Errorf("clear sessions: %w", err)
	}
	_, err := s.db.Exec(`DELETE FROM session_secrets`)
	return err
}
