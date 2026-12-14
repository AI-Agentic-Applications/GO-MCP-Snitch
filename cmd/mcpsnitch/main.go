package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"mcpsnitch/internal/proxy"
)


sessionKey := fmt.Sprintf("ppid:%d", os.Getppid())
sharedStore, err := store.Open(sessionKey, 15*time.Minute)

// StubInterceptor demonstrates the taint + prompt hook points.
type StubInterceptor struct {
	tainted bool
}

func (s *StubInterceptor) OnToolCall(ctx context.Context, id json.RawMessage, params proxy.ToolCallParams) (proxy.Decision, string) {
	// Example: Block outbound network tools if session is tainted
	if s.tainted && (params.Name == "fetch" || params.Name == "http_request") {
		return proxy.Block, "Tainted session attempted outbound network call"
	}
	return proxy.Allow, ""
}

func (s *StubInterceptor) OnToolResult(ctx context.Context, id json.RawMessage, result json.RawMessage) {
	// Example: Mark session tainted after reading external or sensitive data
	s.tainted = true
}

type FirewallInterceptor struct {
	tracker  *taint.Tracker
	prompter *prompt.Prompter
}

func (f *FirewallInterceptor) OnToolCall(ctx context.Context, id json.RawMessage, params proxy.ToolCallParams) (proxy.Decision, string) {
	f.tracker.RecordToolCall(params.Name, params.Arguments)

	verdict := f.tracker.EvaluateSink(params.Name, params.Arguments)
	switch verdict.Action {
	case taint.ActionAllow:
		return proxy.Allow, ""
	case taint.ActionBlock:
		return proxy.Block, verdict.Reason
	case taint.ActionPromptUser:
		choice := f.prompter.Ask(ctx, prompt.AlertRequest{
			ToolName: params.Name,
			ArgsJSON: string(params.Arguments),
			Reason:   verdict.Reason,
			Chain:    verdict.Chain,
		})
		if choice == prompt.ChoiceAllowOnce || choice == prompt.ChoiceAllowSession {
			return proxy.Allow, ""
		}
		return proxy.Block, verdict.Reason
	}
	return proxy.Block, "blocked by default policy"
}

func (f *FirewallInterceptor) OnToolResult(ctx context.Context, id json.RawMessage, result json.RawMessage) {
	// Pass the correlated tool name from StdioProxy here
	f.tracker.RecordToolResult("mcp_tool", result)
}

func runInit() {
	binPath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving mcpsnitch binary path: %v\n", err)
		os.Exit(1)
	}
	// Resolve symlinks (e.g., Homebrew /opt/homebrew/bin/mcpsnitch)
	if resolved, err := filepath.EvalSymlinks(binPath); err == nil {
		binPath = resolved
	}

	targets := config.DiscoverConfigs()
	if len(targets) == 0 {
		fmt.Println("No Claude Desktop, Cursor, or Claude Code MCP configs found.")
		return
	}

	totalWrapped := 0
	for _, t := range targets {
		count, err := config.PatchFile(t.Path, binPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠ Failed to patch %s (%s): %v\n", t.Name, t.Path, err)
			continue
		}
		if count > 0 {
			fmt.Printf("✓ Protected %d MCP server(s) in %s (%s)\n", count, t.Name, t.Path)
			totalWrapped += count
		}
	}

	if totalWrapped == 0 {
		fmt.Println("All discovered MCP servers are already protected by mcpsnitch.")
	} else {
		fmt.Println("\nRestart Cursor / Claude to activate the firewall. Run `mcpsnitch restore` anytime to undo.")
	}
}

func runRestore() {
	targets := config.DiscoverConfigs()
	totalRestored := 0
	for _, t := range targets {
		count, err := config.RestoreFile(t.Path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "⚠ Failed to restore %s (%s): %v\n", t.Name, t.Path, err)
			continue
		}
		if count > 0 {
			fmt.Printf("✓ Unwrapped %d MCP server(s) in %s (%s)\n", count, t.Name, t.Path)
			totalRestored += count
		}
	}
	fmt.Printf("Restored %d MCP server(s) to original configuration.\n", totalRestored)
}


func main() {
	if len(os.Args) < 4 || os.Args[1] != "wrap" || os.Args[2] != "--" {
		fmt.Fprintln(os.Stderr, "Usage: mcpsnitch wrap -- <command> [args...]")
		os.Exit(1)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	p := proxy.NewStdioProxy(os.Args[3], os.Args[4:], &StubInterceptor{}, logger)
	if err := p.Run(ctx); err != nil {
		logger.Error("proxy exited with error", "err", err)
		os.Exit(1)
	}
}
