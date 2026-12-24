// Package anthropic is the agent's adapter for the Anthropic Messages API
// (SPEC section 10, A4), through the official Go SDK (DECISIONS.md D-067).
// No type of the SDK appears outside this package.
package anthropic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	sdk "github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/devsoftx/local-firewall-agent/internal/agent"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// Name is the provider's name in config and in llm_usage.
const Name = "anthropic"

// Config configures the adapter. The model, key and hosts come from config
// and secrets, never from the code (SPEC A4) nor from the environment the
// SDK would read by default.
type Config struct {
	Model           string
	MaxTokens       int
	Effort          string // low | medium | high | xhigh | max
	RefusalFallback bool
	APIKey          string
	// HTTPClient must come from the allowlisted dialer (invariant I4). The
	// SDK never builds its own.
	HTTPClient       *http.Client
	MaxResponseBytes int64
	// BaseURL overrides https://api.anthropic.com (tests).
	BaseURL string
}

// Provider implements agent.LLMProvider.
type Provider struct {
	c   sdk.Client
	cfg Config
}

// New returns the adapter.
func New(cfg Config) (*Provider, error) {
	switch {
	case cfg.HTTPClient == nil:
		return nil, errors.New("anthropic: an HTTP client from the allowlisted dialer is required")
	case cfg.APIKey == "":
		return nil, errors.New("anthropic: no API key")
	case cfg.Model == "":
		return nil, errors.New("anthropic: no model")
	case cfg.MaxResponseBytes <= 0:
		return nil, errors.New("anthropic: no response size limit")
	}
	opts := []option.RequestOption{
		// No ANTHROPIC_* variables, profile files or federation: the key is
		// the one configured.
		option.WithoutEnvironmentDefaults(),
		option.WithAPIKey(cfg.APIKey),
		option.WithHTTPClient(cfg.HTTPClient),
		// A failed call takes the fallback (invariant I3); the job timeout
		// bounds the wait, not retries.
		option.WithMaxRetries(0),
		option.WithoutOpenTelemetry(),
		option.WithOpenTelemetryPropagation(false),
		option.WithMiddleware(capBody(cfg.MaxResponseBytes)),
	}
	if cfg.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(cfg.BaseURL))
	}
	return &Provider{c: sdk.NewClient(opts...), cfg: cfg}, nil
}

// Complete makes one Messages API call.
func (p *Provider) Complete(ctx context.Context, req agent.Request) (agent.Response, error) {
	msgs, err := messages(req.Messages)
	if err != nil {
		return agent.Response{}, err
	}
	params := sdk.BetaMessageNewParams{
		Model:     sdk.Model(p.cfg.Model),
		MaxTokens: int64(p.cfg.MaxTokens),
		System:    []sdk.BetaTextBlockParam{{Text: req.System}},
		Messages:  msgs,
		Tools:     tools(req.Tools),
		// The stable prefix (tools, system, earlier rounds) is cached.
		CacheControl: sdk.NewBetaCacheControlEphemeralParam(),
		OutputConfig: sdk.BetaOutputConfigParam{Effort: sdk.BetaOutputConfigEffort(p.cfg.Effort)},
	}
	if req.Output != nil {
		params.OutputConfig.Format = sdk.BetaJSONOutputFormatParam{Schema: req.Output}
	}
	if req.NoTools {
		params.ToolChoice = sdk.BetaToolChoiceUnionParam{OfNone: &sdk.BetaToolChoiceNoneParam{}}
	}
	if p.cfg.RefusalFallback {
		params.Fallbacks = sdk.BetaFallbacksParamOfDefault()
		params.Betas = append(params.Betas, sdk.AnthropicBetaServerSideFallback2026_07_01)
	}
	msg, err := p.c.Beta.Messages.New(ctx, params)
	if err != nil {
		return agent.Response{}, p.wrap(ctx, err)
	}
	return response(msg), nil
}

func messages(in []agent.Message) ([]sdk.BetaMessageParam, error) {
	out := make([]sdk.BetaMessageParam, 0, len(in))
	for i, m := range in {
		switch m.Role {
		case agent.User:
			var blocks []sdk.BetaContentBlockParamUnion
			for _, r := range m.ToolResults {
				blocks = append(blocks, sdk.NewBetaToolResultBlock(r.CallID, r.Content, r.IsError))
			}
			if m.Text != "" {
				blocks = append(blocks, sdk.NewBetaTextBlock(m.Text))
			}
			out = append(out, sdk.NewBetaUserMessage(blocks...))
		case agent.Assistant:
			turn, ok := m.Turn.(sdk.BetaMessageParam)
			if !ok {
				return nil, fmt.Errorf("anthropic: message %d is an assistant turn this adapter did not return", i)
			}
			out = append(out, turn)
		default:
			return nil, fmt.Errorf("anthropic: message %d has role %q", i, m.Role)
		}
	}
	return out, nil
}

func tools(specs []agent.ToolSpec) []sdk.BetaToolUnionParam {
	out := make([]sdk.BetaToolUnionParam, 0, len(specs))
	for _, s := range specs {
		req, _ := s.Schema["required"].([]string)
		t := &sdk.BetaToolParam{
			Name:        s.Name,
			Description: sdk.String(s.Description),
			InputSchema: sdk.BetaToolInputSchemaParam{
				Properties:  s.Schema["properties"],
				Required:    req,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
			Strict: sdk.Bool(true),
		}
		out = append(out, sdk.BetaToolUnionParam{OfTool: t})
	}
	return out
}

func response(msg *sdk.BetaMessage) agent.Response {
	var text string
	var calls []agent.ToolCall
	for _, b := range msg.Content {
		switch v := b.AsAny().(type) {
		case sdk.BetaTextBlock:
			text = v.Text // the last block is the answer; an earlier one can be unfinished
		case sdk.BetaToolUseBlock:
			calls = append(calls, agent.ToolCall{ID: v.ID, Name: v.Name, Input: json.RawMessage(v.JSON.Input.Raw())})
		}
	}
	u := msg.Usage
	return agent.Response{
		Text: text, ToolCalls: calls, Stop: stop(msg.StopReason), Model: string(msg.Model), Turn: msg.ToParam(),
		Usage: agent.Usage{InputTokens: u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens, OutputTokens: u.OutputTokens},
	}
}

func stop(r sdk.BetaStopReason) agent.Stop {
	switch r {
	case sdk.BetaStopReasonEndTurn, sdk.BetaStopReasonStopSequence:
		return agent.StopAnswer
	case sdk.BetaStopReasonToolUse:
		return agent.StopToolUse
	case sdk.BetaStopReasonMaxTokens, sdk.BetaStopReasonModelContextWindowExceeded:
		return agent.StopMaxTokens
	case sdk.BetaStopReasonRefusal:
		return agent.StopRefusal
	}
	// Among them schema_enforcement_failed, which Claude Sonnet 5.6 and Opus
	// 5.6 can return and this SDK version has no name for.
	return agent.StopOther
}

// wrap turns an SDK error into one that names the status and error type
// only: the response body is remote text (invariant I6) and the request
// carries the key.
func (p *Provider) wrap(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var apiErr *sdk.Error
	if errors.As(err, &apiErr) {
		return fmt.Errorf("anthropic: HTTP %d %s", apiErr.StatusCode, intel.Clean(string(apiErr.Type()), 40))
	}
	if errors.Is(err, intel.ErrTooLarge) {
		return fmt.Errorf("anthropic: %w", intel.ErrTooLarge)
	}
	msg := err.Error()
	if p.cfg.APIKey != "" {
		msg = strings.ReplaceAll(msg, p.cfg.APIKey, "[secret]")
	}
	return &callError{msg: "anthropic: " + intel.Clean(msg, 300), cause: err}
}

type callError struct {
	msg   string
	cause error
}

func (e *callError) Error() string { return e.msg }
func (e *callError) Unwrap() error { return e.cause }

// capBody limits a response body to limit bytes, after decompression: a
// longer one fails with intel.ErrTooLarge (SPEC section 9).
func capBody(limit int64) option.Middleware {
	return func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
		resp, err := next(req)
		if err != nil || resp == nil {
			return resp, err
		}
		if resp.ContentLength > limit {
			resp.Body.Close()
			return nil, intel.ErrTooLarge
		}
		resp.Body = &cappedBody{rc: resp.Body, left: limit}
		return resp, nil
	}
}

type cappedBody struct {
	rc   io.ReadCloser
	left int64
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var b [1]byte
		n, err := c.rc.Read(b[:])
		if n > 0 {
			return 0, intel.ErrTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.rc.Read(p)
	c.left -= int64(n)
	return n, err
}

func (c *cappedBody) Close() error { return c.rc.Close() }
