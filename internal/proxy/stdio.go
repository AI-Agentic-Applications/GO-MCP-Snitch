package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
)

// RPCMessage represents a generic JSON-RPC 2.0 envelope.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Decision represents the firewall verdict for a tool call.
type Decision int

const (
	Allow Decision = iota
	Block
)

// Interceptor defines the hook interface for your taint engine and prompt UI.
type Interceptor interface {
	OnToolCall(ctx context.Context, id json.RawMessage, params ToolCallParams) (Decision, string)
	OnToolResult(ctx context.Context, id json.RawMessage, result json.RawMessage)
}

type StdioProxy struct {
	cmd         *exec.Cmd
	interceptor Interceptor
	logger      *slog.Logger

	// Track in-flight tool call IDs -> tool names so we know what produced a response
	mu       sync.Mutex
	inflight map[string]string
}

func NewStdioProxy(command string, args []string, interceptor Interceptor, logger *slog.Logger) *StdioProxy {
	return &StdioProxy{
		cmd:         exec.Command(command, args...),
		interceptor: interceptor,
		logger:      logger,
		inflight:    make(map[string]string),
	}
}

func (p *StdioProxy) Run(ctx context.Context) error {
	childStdin, err := p.cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("child stdin pipe: %w", err)
	}
	childStdout, err := p.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("child stdout pipe: %w", err)
	}
	// Forward child stderr directly to our stderr so MCP server errors remain visible
	p.cmd.Stderr = os.Stderr

	if err := p.cmd.Start(); err != nil {
		return fmt.Errorf("start child mcp server: %w", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// 1. Agent Harness (os.Stdin) -> Firewall -> Child MCP Server (childStdin)
	go func() {
		defer wg.Done()
		defer childStdin.Close()
		p.forwardClientToServer(ctx, os.Stdin, childStdin, os.Stdout)
	}()

	// 2. Child MCP Server (childStdout) -> Firewall -> Agent Harness (os.Stdout)
	go func() {
		defer wg.Done()
		p.forwardServerToClient(ctx, childStdout, os.Stdout)
	}()

	wg.Wait()
	return p.cmd.Wait()
}

func (p *StdioProxy) forwardClientToServer(ctx context.Context, clientIn io.Reader, serverOut io.Writer, clientOut io.Writer) {
	scanner := bufio.NewScanner(clientIn)
	// MCP payloads (like large file reads) often exceed bufio's default 64KB limit
	scanner.Buffer(make([]byte, 1024*1024), 50*1024*1024)

	var outMu sync.Mutex
	writeJSON := func(w io.Writer, raw []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		w.Write(append(raw, '\n'))
	}

	for scanner.Scan() {
		line := scanner.Bytes()
		var msg RPCMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			writeJSON(serverOut, line)
			continue
		}

		if msg.Method == "tools/call" {
			var params ToolCallParams
			if err := json.Unmarshal(msg.Params, &params); err == nil {
				decision, reason := p.interceptor.OnToolCall(ctx, msg.ID, params)
				if decision == Block {
					p.logger.Warn("blocked tool call", "tool", params.Name, "reason", reason)
					errResp := RPCMessage{
						JSONRPC: "2.0",
						ID:      msg.ID,
						Error: &RPCError{
							Code:    -32001, // Custom JSON-RPC server error code
							Message: fmt.Sprintf("[mcpsnitch] Blocked by security policy: %s", reason),
						},
					}
					respBytes, _ := json.Marshal(errResp)
					writeJSON(clientOut, respBytes)
					continue
				}

				// Record in-flight tool call so we can taint-label its response
				if len(msg.ID) > 0 {
					p.mu.Lock()
					p.inflight[string(msg.ID)] = params.Name
					p.mu.Unlock()
				}
			}
		}

		writeJSON(serverOut, line)
	}
}

func (p *StdioProxy) forwardServerToClient(ctx context.Context, serverIn io.Reader, clientOut io.Writer) {
	scanner := bufio.NewScanner(serverIn)
	scanner.Buffer(make([]byte, 1024*1024), 50*1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		var msg RPCMessage
		if err := json.Unmarshal(line, &msg); err == nil && len(msg.ID) > 0 && len(msg.Result) > 0 {
			p.mu.Lock()
			toolName, ok := p.inflight[string(msg.ID)]
			if ok {
				delete(p.inflight, string(msg.ID))
			}
			p.mu.Unlock()

			if ok {
				p.logger.Debug("inspecting tool response", "tool", toolName)
				p.interceptor.OnToolResult(ctx, msg.ID, msg.Result)
			}
		}

		clientOut.Write(append(line, '\n'))
	}
}
