package prompt

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

type UserChoice int

const (
	ChoiceBlock UserChoice = iota
	ChoiceAllowOnce
	ChoiceAllowSession
)

type AlertRequest struct {
	ToolName string
	ArgsJSON string
	Reason   string
	Chain    []string
}

type Prompter struct {
	mu             sync.RWMutex
	sessionAllowed map[string]bool
	timeout        time.Duration
}

func NewPrompter(timeout time.Duration) *Prompter {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &Prompter{
		sessionAllowed: make(map[string]bool),
		timeout:        timeout,
	}
}

// Ask checks if the tool was already approved for this session; otherwise, pops a native OS dialog.
func (p *Prompter) Ask(ctx context.Context, req AlertRequest) UserChoice {
	p.mu.RLock()
	if p.sessionAllowed[req.ToolName] {
		p.mu.RUnlock()
		return ChoiceAllowOnce
	}
	p.mu.RUnlock()

	promptCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	choice := showNativeDialog(promptCtx, formatDialogBody(req))
	if choice == ChoiceAllowSession {
		p.mu.Lock()
		p.sessionAllowed[req.ToolName] = true
		p.mu.Unlock()
	}
	return choice
}

func formatDialogBody(req AlertRequest) string {
	argsPreview := req.ArgsJSON
	if len(argsPreview) > 220 {
		argsPreview = argsPreview[:220] + "..."
	}

	var chainLines []string
	start := 0
	if len(req.Chain) > 4 {
		start = len(req.Chain) - 4 // Show most recent 4 steps to fit dialog cleanly
	}
	for i, step := range req.Chain[start:] {
		chainLines = append(chainLines, fmt.Sprintf("%d. %s", i+1, step))
	}
	if len(chainLines) == 0 {
		chainLines = append(chainLines, "1. Direct call to sensitive sink")
	}

	return fmt.Sprintf(
		"Tool: %s\nReason: %s\n\nTaint Chain:\n%s\n\nArguments:\n%s",
		req.ToolName,
		req.Reason,
		strings.Join(chainLines, "\n"),
		argsPreview,
	)
}
