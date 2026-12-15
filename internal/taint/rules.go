package taint

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Action int

const (
	ActionAllow Action = iota
	ActionPromptUser
	ActionBlock
)

type PolicyVerdict struct {
	Action Action
	Reason string
	Chain  []string
}

// EvaluateSink decides whether a tool call should proceed, prompt the user, or block.
func (t *Tracker) EvaluateSink(toolName string, args json.RawMessage) PolicyVerdict {
	labels, history := t.State()

	// Rule 1: Hard catch on exact secret exfiltration (even in Base64/URL-encoded form)
	if isSinkTool(toolName) {
		if leaked, detail := t.CheckExfiltration(args); leaked {
			return PolicyVerdict{
				Action: ActionPromptUser, // Or ActionBlock in strict mode
				Reason: detail,
				Chain:  history,
			}
		}
	}

	// Rule 2: Session read a secret file AND is now calling a network/shell sink
	if (labels&TaintSecretFile != 0) && isSinkTool(toolName) {
		return PolicyVerdict{
			Action: ActionPromptUser,
			Reason: fmt.Sprintf("session has %s taint and is invoking sink %q", labels.String(), toolName),
			Chain:  history,
		}
	}

	// Rule 3: Prompt-injection guard — session ingested untrusted web data and calls an external sink
	if (labels&TaintUntrustedWeb != 0) && isSinkTool(toolName) {
		return PolicyVerdict{
			Action: ActionPromptUser,
			Reason: fmt.Sprintf("session ingested untrusted external data and is calling %q", toolName),
			Chain:  history,
		}
	}

	return PolicyVerdict{Action: ActionAllow}
}

func isWebSource(tool string) bool {
	t := strings.ToLower(tool)
	keywords := []string{"fetch", "http", "curl", "scrape", "search", "github", "issue", "pr", "slack", "email", "read_url"}
	for _, kw := range keywords {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

func isSinkTool(tool string) bool {
	t := strings.ToLower(tool)
	sinks := []string{"fetch", "http", "curl", "post", "send", "slack", "email", "bash", "exec", "shell", "run_command", "git_push"}
	for _, s := range sinks {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

func isSensitiveFilePath(args string) bool {
	sensitive := []string{".env", ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".npmrc", ".pypirc", "kubeconfig", "keychain"}
	for _, s := range sensitive {
		if strings.Contains(args, s) {
			return true
		}
	}
	return false
}
