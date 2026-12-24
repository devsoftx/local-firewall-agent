package agent

import (
	"context"
	"encoding/json"
)

// LLMProvider is the one interface between the agent and an LLM (SPEC
// section 10, A4). An adapter makes one call per Complete; the agent runs
// the tool rounds, so it can check every tool argument, count every call
// against the budget and stop at the configured number of rounds. No
// provider-specific type appears outside its adapter package.
type LLMProvider interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// Request is one call.
type Request struct {
	System   string
	Messages []Message
	Tools    []ToolSpec
	// NoTools forbids tool calls in this answer: the last round. The tools
	// are still described, since earlier turns used them.
	NoTools bool
	// Output is the JSON schema the final answer must follow.
	Output map[string]any
}

// Role is who speaks in a message.
type Role string

// Roles.
const (
	User      Role = "user"
	Assistant Role = "assistant"
)

// Message is one turn of the conversation.
type Message struct {
	Role Role
	// Text is a user turn's text.
	Text string
	// ToolResults answer the previous assistant turn's tool calls, all in
	// one user turn.
	ToolResults []ToolResult
	// Turn is an assistant turn exactly as the adapter returned it in
	// Response.Turn. The agent passes it back unchanged: providers may
	// require their own blocks (reasoning, for one) to come back as sent.
	Turn any
}

// ToolSpec describes a tool to the model.
type ToolSpec struct {
	Name        string
	Description string
	Schema      map[string]any // JSON schema of the input; strict
}

// ToolCall is a tool use the model asked for. Input is untrusted: the
// agent checks it before running anything (SPEC section 9).
type ToolCall struct {
	ID    string
	Name  string
	Input json.RawMessage
}

// ToolResult answers one tool call. Content is JSON.
type ToolResult struct {
	CallID  string
	Content string
	IsError bool
}

// Stop says why the model stopped.
type Stop string

// Stop reasons, provider-neutral.
const (
	StopAnswer    Stop = "answer"     // a final answer in Text
	StopToolUse   Stop = "tool_use"   // tool calls in ToolCalls
	StopMaxTokens Stop = "max_tokens" // cut off
	StopRefusal   Stop = "refusal"    // declined by the provider's safety systems
	StopOther     Stop = "other"      // anything else: not a finished answer
)

// Usage is what a call cost.
type Usage struct {
	InputTokens  int64
	OutputTokens int64
}

// Response is one call's answer.
type Response struct {
	Text      string
	ToolCalls []ToolCall
	Stop      Stop
	Usage     Usage
	Model     string // the model that answered, which a refusal fallback may change
	Turn      any    // pass back as Message.Turn
}
