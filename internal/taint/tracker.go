package taint

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Label represents a bitmask of session-level taint states.
type Label uint32

const (
	TaintNone         Label = 0
	TaintUntrustedWeb Label = 1 << iota // Session ingested external/untrusted content
	TaintSecretFile                     // Session read a sensitive local file (.env, .ssh, etc.)
	TaintSecretToken                    // Session observed a high-confidence API key or token
)

func (l Label) String() string {
	var parts []string
	if l&TaintUntrustedWeb != 0 {
		parts = append(parts, "UNTRUSTED_WEB")
	}
	if l&TaintSecretFile != 0 {
		parts = append(parts, "SECRET_FILE")
	}
	if l&TaintSecretToken != 0 {
		parts = append(parts, "SECRET_TOKEN")
	}
	if len(parts) == 0 {
		return "CLEAN"
	}
	return strings.Join(parts, "|")
}

// SecretFingerprint holds a discovered secret and its common exfiltration encodings.
type SecretFingerprint struct {
	SourceTool string
	Redacted   string
	Variants   []string // Raw, Base64, URL-encoded
}

type Tracker struct {
	mu           sync.RWMutex
	labels       Label
	taintHistory []string
	secrets      []SecretFingerprint

	// Precompiled secret patterns (OpenAI, GitHub, AWS, Private Keys, generic assignments)
	secretPatterns []*regexp.Regexp
}

func NewTracker() *Tracker {
	return &Tracker{
		secretPatterns: []*regexp.Regexp{
			regexp.MustCompile(`sk-[a-zA-Z0-9_-]{20,}`),
			regexp.MustCompile(`gh[pousr]_[a-zA-Z0-9]{36,}`),
			regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			regexp.MustCompile(`-----BEGIN [A-Z ]+ PRIVATE KEY-----`),
			regexp.MustCompile(`(?i)(?:api_key|secret|token|password|passwd)["'\s:=]+([a-zA-Z0-9_\-\.]{16,})`),
		},
	}
}

// RecordToolCall inspects input arguments before execution (e.g., catching sensitive file paths).
func (t *Tracker) RecordToolCall(toolName string, args json.RawMessage) {
	argStr := strings.ToLower(string(args))

	t.mu.Lock()
	defer t.mu.Unlock()

	if isWebSource(toolName) {
		t.addLabelLocked(TaintUntrustedWeb, fmt.Sprintf("called external source tool %q", toolName))
	}

	if isSensitiveFilePath(argStr) {
		t.addLabelLocked(TaintSecretFile, fmt.Sprintf("tool %q accessed sensitive file path", toolName))
	}
}

// RecordToolResult inspects the response payload from an MCP server and extracts secrets.
func (t *Tracker) RecordToolResult(toolName string, result json.RawMessage) {
	payload := string(result)

	t.mu.Lock()
	defer t.mu.Unlock()

	if isWebSource(toolName) {
		t.addLabelLocked(TaintUntrustedWeb, fmt.Sprintf("ingested output from %q", toolName))
	}

	for _, re := range t.secretPatterns {
		matches := re.FindAllStringSubmatch(payload, -1)
		for _, m := range matches {
			// Use capture group 1 if present (for key=value patterns), otherwise full match
			secret := m[0]
			if len(m) > 1 && m[1] != "" {
				secret = m[1]
			}
			t.registerSecretLocked(toolName, secret)
		}
	}
}

func (t *Tracker) addLabelLocked(l Label, reason string) {
	t.labels |= l
	t.taintHistory = append(t.taintHistory, reason)
}

func (t *Tracker) registerSecretLocked(sourceTool, rawSecret string) {
	if len(rawSecret) < 8 {
		return
	}
	t.addLabelLocked(TaintSecretToken, fmt.Sprintf("extracted secret token from %q", sourceTool))

	// Generate common exfiltration encodings upfront for O(1) substring checks later
	b64 := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	b64Raw := base64.RawURLEncoding.EncodeToString([]byte(rawSecret))
	urlEsc := url.QueryEscape(rawSecret)

	fp := SecretFingerprint{
		SourceTool: sourceTool,
		Redacted:   rawSecret[:4] + "..." + rawSecret[len(rawSecret)-3:],
		Variants:   []string{rawSecret, b64, b64Raw, urlEsc},
	}
	t.secrets = append(t.secrets, fp)
}

// CheckExfiltration checks if outbound arguments contain any fingerprinted secret (raw or encoded).
func (t *Tracker) CheckExfiltration(args json.RawMessage) (bool, string) {
	out := string(args)

	t.mu.RLock()
	defer t.mu.RUnlock()

	for _, fp := range t.secrets {
		for _, variant := range fp.Variants {
			if len(variant) >= 8 && strings.Contains(out, variant) {
				return true, fmt.Sprintf("detected exfiltration of secret (%s) originally read via %q", fp.Redacted, fp.SourceTool)
			}
		}
	}
	return false, ""
}

func (t *Tracker) State() (Label, []string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	histCopy := append([]string(nil), t.taintHistory...)
	return t.labels, histCopy
}
