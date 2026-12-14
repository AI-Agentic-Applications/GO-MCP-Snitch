//go:build darwin

package prompt

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

func showNativeDialog(ctx context.Context, body string) UserChoice {
	// Read dialog text from an environment variable inside AppleScript to prevent any quote-injection attacks
	script := `
		set alertText to system attribute "MCPSNITCH_BODY"
		display dialog alertText ¬
			with title "mcpsnitch — Agent Firewall Alert" ¬
			buttons {"Block", "Allow Session", "Allow Once"} ¬
			default button "Block" ¬
			cancel button "Block" ¬
			with icon caution
		return button returned of result
	`

	cmd := exec.CommandContext(ctx, "osascript", "-e", script)
	cmd.Env = append(os.Environ(), "MCPSNITCH_BODY="+body)

	out, err := cmd.Output()
	if err != nil {
		// User clicked "Block" (which triggers AppleScript cancel exit code -128) or dialog timed out
		return ChoiceBlock
	}

	switch strings.TrimSpace(string(out)) {
	case "Allow Once":
		return ChoiceAllowOnce
	case "Allow Session":
		return ChoiceAllowSession
	default:
		return ChoiceBlock
	}
}
