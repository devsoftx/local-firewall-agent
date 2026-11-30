package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// Lookups answers the lookup tools (SPEC section 9). *intel.Lookups
// implements it; every lookup checks its argument by type first and
// refuses internal ones (invariant I5).
type Lookups interface {
	IP(ctx context.Context, arg string) intel.IPResult
	IOC(ctx context.Context, arg string) intel.IOCResult
	CVE(ctx context.Context, arg string) intel.CVEResult
}

// The agent's tools (SPEC section 10). All of them only read (invariant
// I7): there is no tool that changes rules, config, baselines or network
// state.
const (
	toolLookupIP         = "lookup_ip"
	toolLookupIOC        = "lookup_ioc"
	toolLookupCVE        = "lookup_cve"
	toolDeviceHistory    = "get_device_history"
	toolRelatedEvents    = "get_related_events"
	maxToolCallsPerRound = 8
	maxToolInput         = 2 << 10
	maxHistoryHours      = 168
	historyEvents        = 50
	relatedWindow        = time.Hour
	relatedEvents        = 20
)

// ToolSpecs returns the tool list sent with every call.
func ToolSpecs() []ToolSpec {
	obj := func(props map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	return []ToolSpec{
		{Name: toolLookupIP, Schema: obj(map[string]any{"ip": str("a public IPv4 or IPv6 address")}, "ip"),
			Description: "Look up a public IP address on AbuseIPDB: abuse reports, confidence score, ISP and usage type. Call it for a public address in the event whose reputation would change the verdict. Internal addresses and pseudonyms are refused."},
		{Name: toolLookupIOC, Schema: obj(map[string]any{"value": str("a public domain name, a public IP address, or an MD5, SHA-1 or SHA-256 hash")}, "value"),
			Description: "Look up an indicator on abuse.ch: ThreatFox for domains and addresses, MalwareBazaar for file hashes. Call it when a destination or a hash might be known malware infrastructure. Internal names and pseudonyms are refused."},
		{Name: toolLookupCVE, Schema: obj(map[string]any{"cve_id": str("a CVE ID such as CVE-2024-12345")}, "cve_id"),
			Description: "Look up a CVE on NVD: description, CVSS score, and whether CISA lists it as exploited. Call it when the device's possible vulnerabilities matter to the verdict."},
		{Name: toolDeviceHistory, Schema: obj(map[string]any{
			"pseudonym": str("a device pseudonym from the data block, such as device-1"),
			"hours":     map[string]any{"type": "integer", "description": "how far back, 1 to 168"},
		}, "pseudonym", "hours"),
			Description: "Read the events LFA stored for a device (non-allowed events only) over the last hours before this event, newest first, at most 50. Call it to see whether the behavior is new for the device."},
		{Name: toolRelatedEvents, Schema: obj(map[string]any{"event_id": str("an event id from the data block or an earlier tool result")}, "event_id"),
			Description: "Read stored events within an hour of an event that share its device or its destination address, closest first, at most 20."},
	}
}

// toolbox runs one job's tool calls.
type toolbox struct {
	a     *Agent
	ps    *Pseudonyms
	known map[string]bool // event IDs the job has shown the model
	ref   time.Time       // the job's event time: history runs up to it
}

// run answers every tool call of one turn, in order. Errors are results,
// never failures of the job.
func (t *toolbox) run(ctx context.Context, calls []ToolCall) []ToolResult {
	out := make([]ToolResult, 0, len(calls))
	for i, c := range calls {
		if i >= maxToolCallsPerRound {
			out = append(out, errResult(c.ID, fmt.Sprintf("too many tool calls in one turn; at most %d are answered", maxToolCallsPerRound)))
			continue
		}
		out = append(out, t.call(ctx, c))
	}
	return out
}

func errResult(id, reason string) ToolResult {
	b, _ := json.Marshal(map[string]string{"status": string(intel.StatusInvalid), "reason": reason})
	return ToolResult{CallID: id, Content: string(b), IsError: true}
}

func (t *toolbox) call(ctx context.Context, c ToolCall) ToolResult {
	t.a.toolCalls.Add(1)
	var v any
	switch c.Name {
	case toolLookupIP:
		var in struct {
			IP string `json:"ip"`
		}
		if r := decodeArgs(c.Input, &in); r != "" {
			return errResult(c.ID, r)
		}
		if t.ps.IsInternal(in.IP) {
			return errResult(c.ID, "an internal identifier or a pseudonym, which is never looked up")
		}
		v = t.a.o.Lookups.IP(ctx, in.IP)
	case toolLookupIOC:
		var in struct {
			Value string `json:"value"`
		}
		if r := decodeArgs(c.Input, &in); r != "" {
			return errResult(c.ID, r)
		}
		if t.ps.IsInternal(in.Value) {
			return errResult(c.ID, "an internal identifier or a pseudonym, which is never looked up")
		}
		v = t.a.o.Lookups.IOC(ctx, in.Value)
	case toolLookupCVE:
		var in struct {
			CVEID string `json:"cve_id"`
		}
		if r := decodeArgs(c.Input, &in); r != "" {
			return errResult(c.ID, r)
		}
		v = t.a.o.Lookups.CVE(ctx, in.CVEID)
	case toolDeviceHistory:
		var in struct {
			Pseudonym string `json:"pseudonym"`
			Hours     int    `json:"hours"`
		}
		if r := decodeArgs(c.Input, &in); r != "" {
			return errResult(c.ID, r)
		}
		mac, ok := t.ps.Real(in.Pseudonym, kindDevice)
		if !ok {
			return errResult(c.ID, "not a device pseudonym from this job's data")
		}
		if in.Hours < 1 || in.Hours > maxHistoryHours {
			return errResult(c.ID, "hours must be from 1 to 168")
		}
		list, err := t.a.o.Store.DeviceEvents(ctx, mac, t.ref.Add(-time.Duration(in.Hours)*time.Hour), t.ref.Add(time.Millisecond), historyEvents)
		if err != nil {
			return t.unavailable(c.ID, "the stored events could not be read", err)
		}
		v = map[string]any{"status": "ok", "mac": mac, "hours": in.Hours, "events": t.summaries(list)}
	case toolRelatedEvents:
		var in struct {
			EventID string `json:"event_id"`
		}
		if r := decodeArgs(c.Input, &in); r != "" {
			return errResult(c.ID, r)
		}
		if !t.known[in.EventID] {
			return errResult(c.ID, "not an event id from this job's data or tool results")
		}
		list, err := t.a.o.Store.RelatedEvents(ctx, in.EventID, relatedWindow, relatedEvents)
		if err != nil {
			return t.unavailable(c.ID, "the stored events could not be read", err)
		}
		v = map[string]any{"status": "ok", "event_id": in.EventID, "events": t.summaries(list)}
	default:
		// Invariant I7: there is nothing else to call.
		return errResult(c.ID, "unknown tool; the tools are lookup_ip, lookup_ioc, lookup_cve, get_device_history and get_related_events")
	}
	b, err := scrubJSON(t.ps, v)
	if err != nil {
		return t.unavailable(c.ID, "the result could not be encoded", err)
	}
	return ToolResult{CallID: c.ID, Content: string(b)}
}

func (t *toolbox) unavailable(id, reason string, err error) ToolResult {
	t.a.log.Warn("Tier 2 tool failed", "reason", reason, "err", err)
	b, _ := json.Marshal(map[string]string{"status": string(intel.StatusUnavailable), "reason": reason})
	return ToolResult{CallID: id, Content: string(b), IsError: true}
}

func (t *toolbox) summaries(list []store.StoredEvent) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, se := range list {
		t.known[se.ID] = true
		out = append(out, summarize(se))
	}
	return out
}

// decodeArgs reads a tool input strictly: one JSON object, known fields
// only, within maxToolInput bytes. It returns the reason it was refused.
func decodeArgs(raw json.RawMessage, v any) string {
	if len(raw) > maxToolInput {
		return "the input is too long"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return "the input does not match the tool's schema"
	}
	if dec.More() {
		return "the input does not match the tool's schema"
	}
	return ""
}
