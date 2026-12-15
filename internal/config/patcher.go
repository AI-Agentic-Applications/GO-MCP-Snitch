package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type TargetConfig struct {
	Name string
	Path string
}

// DiscoverConfigs finds existing MCP configuration files across Claude Desktop, Cursor, and Claude Code.
func DiscoverConfigs() []TargetConfig {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	cwd, _ := os.Getwd()

	var candidates []TargetConfig

	// 1. Claude Desktop
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates, TargetConfig{
			Name: "Claude Desktop",
			Path: filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		})
	case "linux":
		candidates = append(candidates, TargetConfig{
			Name: "Claude Desktop",
			Path: filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		})
	}

	// 2. Cursor (Global + Current Workspace)
	candidates = append(candidates, TargetConfig{
		Name: "Cursor (Global)",
		Path: filepath.Join(home, ".cursor", "mcp.json"),
	})
	if cwd != "" {
		candidates = append(candidates, TargetConfig{
			Name: "Cursor (Project)",
			Path: filepath.Join(cwd, ".cursor", "mcp.json"),
		})
	}

	// 3. Claude Code (Global + Current Workspace)
	candidates = append(candidates, TargetConfig{
		Name: "Claude Code (Global)",
		Path: filepath.Join(home, ".claude.json"),
	})
	if cwd != "" {
		candidates = append(candidates, TargetConfig{
			Name: "Claude Code (Project)",
			Path: filepath.Join(cwd, ".mcp.json"),
		})
	}

	var found []TargetConfig
	for _, c := range candidates {
		if info, err := os.Stat(c.Path); err == nil && !info.IsDir() {
			found = append(found, c)
		}
	}
	return found
}

// PatchFile wraps all stdio MCP servers in the given JSON config with `mcpsnitch wrap --`.
// Returns the number of newly wrapped servers.
func PatchFile(path string, snitchBin string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, fmt.Errorf("parse %s: %w", path, err)
	}

	servers, ok := root["mcpServers"].(map[string]any)
	if !ok || len(servers) == 0 {
		return 0, nil
	}

	wrappedCount := 0
	for name, entry := range servers {
		srv, ok := entry.(map[string]any)
		if !ok {
			continue
		}

		cmd, hasCmd := srv["command"].(string)
		if !hasCmd || cmd == "" {
			continue // Skip remote SSE/HTTP servers that only specify "url"
		}

		args := extractStringSlice(srv["args"])
		if isAlreadyWrapped(cmd, args) {
			continue
		}

		// Prepend: mcpsnitch wrap -- <original-cmd> <original-args...>
		newArgs := append([]string{"wrap", "--", cmd}, args...)
		srv["command"] = snitchBin
		srv["args"] = newArgs
		servers[name] = srv
		wrappedCount++
	}

	if wrappedCount == 0 {
		return 0, nil
	}

	// Create a one-time clean backup before modifying
	bakPath := path + ".mcpsnitch.bak"
	if _, err := os.Stat(bakPath); os.IsNotExist(err) {
		_ = os.WriteFile(bakPath, raw, 0o600)
	}

	return wrappedCount, writePrettyJSON(path, root)
}

// RestoreFile cleanly unwraps any MCP servers wrapped by mcpsnitch while keeping new servers intact.
func RestoreFile(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}

	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, fmt.Errorf("parse %s: %w", path, err)
	}

	servers, ok := root["mcpServers"].(map[string]any)
	if !ok || len(servers) == 0 {
		return 0, nil
	}

	restoredCount := 0
	for name, entry := range servers {
		srv, ok := entry.(map[string]any)
		if !ok {
			continue
		}

		cmd, _ := srv["command"].(string)
		args := extractStringSlice(srv["args"])
		if !isAlreadyWrapped(cmd, args) || len(args) < 3 {
			continue
		}

		// args is ["wrap", "--", "<origCmd>", "<origArg1>", ...]
		srv["command"] = args[2]
		if len(args) > 3 {
			srv["args"] = args[3:]
		} else {
			srv["args"] = []string{}
		}
		servers[name] = srv
		restoredCount++
	}

	if restoredCount == 0 {
		return 0, nil
	}

	return restoredCount, writePrettyJSON(path, root)
}

func isAlreadyWrapped(cmd string, args []string) bool {
	base := filepath.Base(cmd)
	return strings.Contains(base, "mcpsnitch") && len(args) >= 2 && args[0] == "wrap" && args[1] == "--"
}

func extractStringSlice(v any) []string {
	rawSlice, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rawSlice))
	for _, item := range rawSlice {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func writePrettyJSON(path string, data any) error {
	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	// Atomic write via temp file + rename to prevent corrupting IDE config files on crash
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
