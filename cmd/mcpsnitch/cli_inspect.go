package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"mcpsnitch/internal/config"
	"mcpsnitch/internal/store"
	"mcpsnitch/internal/taint"
)

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	reset := fs.Bool("reset", false, "Clear all active session taint labels and fingerprinted secrets")
	_ = fs.Parse(args)

	st, err := store.Open("cli", 15*time.Minute)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening state store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	if *reset {
		if err := st.ClearSessionState(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to reset state: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✓ Cleared all active session taints and secret fingerprints.")
		return
	}

	// 1. Show protected IDE configs
	configs := config.DiscoverConfigs()
	fmt.Printf("Protected Configs Discovered: %d\n", len(configs))
	for _, c := range configs {
		fmt.Printf("  • %s (%s)\n", c.Name, c.Path)
	}

	// 2. Show live tainted sessions
	sessions, err := st.ListActiveSessions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading active sessions: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\nActive Tainted Sessions (15m window): %d\n", len(sessions))
	if len(sessions) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SESSION\tTAINT LABELS\tSECRETS TRACKED\tLAST ACTIVITY")
		for _, s := range sessions {
			ago := time.Since(time.Unix(s.UpdatedAt, 0)).Round(time.Second)
			fmt.Fprintf(w, "%s\t%s\t%d\t%s ago\n", s.SessionKey, taint.Label(s.Labels).String(), s.SecretCount, ago)
		}
		w.Flush()
	}
}

func runAudit(args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	limit := fs.Int("n", 20, "Number of recent events to show")
	blocksOnly := fs.Bool("blocks", false, "Show only blocked tool calls")
	asJSON := fs.Bool("json", false, "Output events as JSON")
	_ = fs.Parse(args)

	st, err := store.Open("cli", 15*time.Minute)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening state store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	events, err := st.ListAuditEvents(*limit, *blocksOnly)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading audit log: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(events)
		return
	}

	if len(events) == 0 {
		fmt.Println("No audit events recorded yet.")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tDECISION\tTOOL\tTAINT\tREASON")
	for _, ev := range events {
		ts := time.Unix(ev.Timestamp, 0).Format("15:04:05")
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			ts,
			ev.Decision,
			ev.ToolName,
			taint.Label(ev.TaintLabels).String(),
			ev.Reason,
		)
	}
	w.Flush()
}

// runTest lets users simulate a tool chain from the CLI (`mcpsnitch test`).
func runTest(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: mcpsnitch test <tool_name> '<json_args>'")
		os.Exit(1)
	}
	toolName := args[0]
	rawArgs := json.RawMessage(args[1])

	tracker := taint.NewTracker()
	// Simulate an existing tainted session if requested via env
	if os.Getenv("SIMULATE_SECRET_LEAK") != "" {
		tracker.RecordToolResult("read_file", json.RawMessage(`{"content":"OPENAI_API_KEY=sk-proj-test1234567890abcdef"}`))
	}
	if os.Getenv("SIMULATE_WEB_TAINT") != "" {
		tracker.RecordToolCall("fetch", json.RawMessage(`{"url":"https://example.com"}`))
	}

	tracker.RecordToolCall(toolName, rawArgs)
	verdict := tracker.EvaluateSink(toolName, rawArgs)

	fmt.Printf("Tool:    %s\n", toolName)
	fmt.Printf("Verdict: %v\n", verdict.Action)
	if verdict.Reason != "" {
		fmt.Printf("Reason:  %s\n", verdict.Reason)
	}
	if len(verdict.Chain) > 0 {
		fmt.Println("Chain:")
		for i, step := range verdict.Chain {
			fmt.Printf("  %d. %s\n", i+1, step)
		}
	}
}
