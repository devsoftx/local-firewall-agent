package rules

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// kind is a field's value type, which decides the matchers it accepts.
type kind uint8

const (
	kString  kind = iota // exact text
	kEnum                // text from a fixed list, checked when the rule is compiled
	kCountry             // an ISO 3166 code of two letters, case-insensitive
	kDomain              // a DNS name: case-insensitive; in_set matches parent domains
	kMAC                 // aa:bb:cc:dd:ee:ff, case-insensitive
	kInt
	kBool
	kIP
	kList // a list of text; a matcher matches when any element does
)

func (k kind) String() string {
	return [...]string{"text", "text", "two-letter country code", "domain name", "MAC address", "number", "true/false", "IP address", "list of text"}[k]
}

// value is a field's value in one event. Only the member for the field's
// kind is set.
type value struct {
	s  string
	n  int64
	b  bool
	ip netip.Addr
	l  []string
}

// key renders the value for rate keys and distinct counting.
func (v value) key(k kind) string {
	switch k {
	case kInt:
		return strconv.FormatInt(v.n, 10)
	case kBool:
		return strconv.FormatBool(v.b)
	case kIP:
		return v.ip.Unmap().String()
	}
	return v.s
}

// field is a path rules can match: an event attribute, a type-specific
// field (fields.*), or the inventory's enrichment (device.*, baseline.*,
// remote.*).
type field struct {
	kind  kind
	types []event.Type // event types that carry it; nil means all
	enum  []string     // allowed values, for kEnum
	ipish bool         // a kDomain field that may hold an IP address (baseline.destination)
	lower bool         // the event's values are in lower case (a kList of DNS names, a media type): rule values are folded to match
	get   func(*event.Event) (value, bool)
}

func (f *field) carriedBy(t event.Type) bool { return f.types == nil || slices.Contains(f.types, t) }

var (
	flowTypes  = []event.Type{event.FlowStart, event.FlowEnd}
	portTypes  = []event.Type{event.FlowStart, event.FlowEnd, event.DNSQuery, event.DNSAnswer, event.TLSHello}
	peerTypes  = []event.Type{event.FlowStart, event.FlowEnd, event.DNSQuery, event.DNSAnswer, event.TLSHello, event.ScanSuspected}
	eventTypes = []string{string(event.FlowStart), string(event.FlowEnd), string(event.DNSQuery), string(event.DNSAnswer),
		string(event.TLSHello), string(event.DeviceSeen), string(event.ScanSuspected)}
)

func str(s string) (value, bool)    { return value{s: s}, true }
func optStr(s string) (value, bool) { return value{s: s}, s != "" }
func num[T int | int64 | uint16 | uint64](n T) (value, bool) {
	if uint64(n) > 1<<62 {
		return value{n: 1 << 62}, true
	}
	return value{n: int64(n)}, true
}
func boolean(b bool) (value, bool)     { return value{b: b}, true }
func addr(a netip.Addr) (value, bool)  { return value{ip: a}, a.IsValid() }
func strList(l []string) (value, bool) { return value{l: l}, len(l) > 0 }

// fieldsOf returns the event's typed fields when they are of type T.
func fieldsOf[T any](e *event.Event) (*T, bool) {
	f, ok := any(e.Fields).(*T)
	return f, ok && f != nil
}

func flowField(start func(*event.FlowStartFields) (value, bool), end func(*event.FlowEndFields) (value, bool)) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if f, ok := fieldsOf[event.FlowStartFields](e); ok {
			return start(f)
		}
		if f, ok := fieldsOf[event.FlowEndFields](e); ok {
			return end(f)
		}
		return value{}, false
	}
}

func typed[T any](get func(*T) (value, bool)) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if f, ok := fieldsOf[T](e); ok {
			return get(f)
		}
		return value{}, false
	}
}

func details(get func(*event.DeviceDetails) (value, bool)) func(*event.Event) (value, bool) {
	return typed(func(f *event.DeviceSeenFields) (value, bool) { return get(&f.Details) })
}

// claimed reports the fields that a device, or whoever it talks to, fills
// in itself. An allow rule that matches one gets a warning: anyone can
// claim any value.
func claimed(path string) bool {
	switch path {
	case "fields.user_agent", "fields.content_type", "fields.kind", "fields.kind_from":
		return true
	}
	return strings.HasPrefix(path, "device.detected.") || strings.HasPrefix(path, "fields.certificate.")
}

func certificate(get func(*event.Certificate) (value, bool)) func(*event.Event) (value, bool) {
	return typed(func(f *event.FlowEndFields) (value, bool) {
		if f.Certificate == nil {
			return value{}, false
		}
		return get(f.Certificate)
	})
}

func remote(get func(*event.Remote) (value, bool)) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if e.Remote == nil {
			return value{}, false
		}
		return get(e.Remote)
	}
}

func detected(get func(*event.Detected) string) func(*event.Event) (value, bool) {
	return device(func(d *event.DeviceSnapshot) (value, bool) {
		if d.Detected == nil {
			return value{}, false
		}
		return optStr(get(d.Detected))
	})
}

func device(get func(*event.DeviceSnapshot) (value, bool)) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if e.Device == nil {
			return value{}, false
		}
		return get(e.Device)
	}
}

func baseline(get func(*event.BaselineResult) (value, bool)) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if e.Baseline == nil {
			return value{}, false
		}
		return get(e.Baseline)
	}
}

// peerMAC reads fields.peer_mac from any flow-derived event.
func peerMAC(e *event.Event) (value, bool) {
	var m string
	switch f := e.Fields.(type) {
	case *event.FlowStartFields:
		m = f.PeerMAC
	case *event.FlowEndFields:
		m = f.PeerMAC
	case *event.DNSQueryFields:
		m = f.PeerMAC
	case *event.DNSAnswerFields:
		m = f.PeerMAC
	case *event.TLSHelloFields:
		m = f.PeerMAC
	case *event.ScanFields:
		m = f.PeerMAC
	}
	return optStr(m)
}

// fieldTable lists every path a rule may name (SPEC sections 6, 7 and 8;
// DECISIONS.md D-045). A condition on a field the event does not carry is
// false.
var fieldTable = map[string]*field{
	"event": {kind: kEnum, enum: eventTypes, get: func(e *event.Event) (value, bool) { return str(string(e.Type)) }},
	"direction": {kind: kEnum, enum: []string{"ingress", "egress", "lateral", "unknown"},
		get: func(e *event.Event) (value, bool) { return str(string(e.Direction)) }},
	"device_mac": {kind: kMAC, get: func(e *event.Event) (value, bool) { return optStr(e.DeviceMAC) }},
	"src_ip":     {kind: kIP, get: func(e *event.Event) (value, bool) { return addr(e.SrcIP) }},
	"dst_ip":     {kind: kIP, get: func(e *event.Event) (value, bool) { return addr(e.DstIP) }},
	"src_port":   {kind: kInt, types: portTypes, get: port(func(e *event.Event) uint16 { return e.SrcPort })},
	"dst_port":   {kind: kInt, types: portTypes, get: port(func(e *event.Event) uint16 { return e.DstPort })},
	"proto":      {kind: kString, get: func(e *event.Event) (value, bool) { return optStr(e.Proto) }},

	"fields.dst_name": {kind: kDomain, types: flowTypes, get: flowField(
		func(f *event.FlowStartFields) (value, bool) { return optStr(f.DstName) },
		func(f *event.FlowEndFields) (value, bool) { return optStr(f.DstName) })},
	"fields.name_source": {kind: kEnum, types: flowTypes, enum: []string{"none", "dns", "sni"}, get: flowField(
		func(f *event.FlowStartFields) (value, bool) { return str(string(f.NameSource)) },
		func(f *event.FlowEndFields) (value, bool) { return str(string(f.NameSource)) })},
	"fields.midstream": {kind: kBool, types: flowTypes, get: flowField(
		func(f *event.FlowStartFields) (value, bool) { return boolean(f.Midstream) },
		func(f *event.FlowEndFields) (value, bool) { return boolean(f.Midstream) })},
	"fields.peer_mac": {kind: kMAC, types: peerTypes, get: peerMAC},

	"fields.bytes_out": {kind: kInt, types: []event.Type{event.FlowEnd}, get: typed(func(f *event.FlowEndFields) (value, bool) { return num(f.BytesOut) })},
	"fields.bytes_in":  {kind: kInt, types: []event.Type{event.FlowEnd}, get: typed(func(f *event.FlowEndFields) (value, bool) { return num(f.BytesIn) })},
	"fields.packets":   {kind: kInt, types: []event.Type{event.FlowEnd}, get: typed(func(f *event.FlowEndFields) (value, bool) { return num(f.Packets) })},
	"fields.duration_ms": {kind: kInt, types: []event.Type{event.FlowEnd},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return num(max(f.DurationMS, 0)) })},
	"fields.end_reason": {kind: kEnum, types: []event.Type{event.FlowEnd}, enum: []string{"idle", "fin", "rst", "active_timeout"},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return str(string(f.EndReason)) })},

	// What a connection showed in clear at its start (SPEC section 6).
	"fields.tls_version": {kind: kEnum, types: []event.Type{event.FlowEnd}, enum: []string{"ssl3", "tls1.0", "tls1.1", "tls1.2", "tls1.3"},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(string(f.TLSVersion)) })},
	"fields.user_agent": {kind: kString, types: []event.Type{event.FlowEnd},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(f.UserAgent) })},

	// What a flow carries, and a guess at what it is for (M11).
	"fields.app": {kind: kEnum, types: []event.Type{event.FlowEnd}, enum: []string{"tls", "http", "websocket", "quic", "stun", "ssh", "dns"},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(string(f.App)) })},
	"fields.content_type": {kind: kString, types: []event.Type{event.FlowEnd}, lower: true,
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(f.ContentType) })},
	"fields.kind": {kind: kEnum, types: []event.Type{event.FlowEnd}, enum: []string{"video", "audio", "call", "text_stream", "download", "upload"},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(string(f.Kind)) })},
	"fields.kind_from": {kind: kEnum, types: []event.Type{event.FlowEnd}, enum: []string{"content_type", "name", "shape"},
		get: typed(func(f *event.FlowEndFields) (value, bool) { return optStr(string(f.KindFrom)) })},
	"fields.certificate.subject": {kind: kString, types: []event.Type{event.FlowEnd},
		get: certificate(func(c *event.Certificate) (value, bool) { return optStr(c.Subject) })},
	"fields.certificate.names": {kind: kList, types: []event.Type{event.FlowEnd}, lower: true,
		get: certificate(func(c *event.Certificate) (value, bool) { return strList(c.Names) })},
	"fields.certificate.issuer": {kind: kString, types: []event.Type{event.FlowEnd},
		get: certificate(func(c *event.Certificate) (value, bool) { return optStr(c.Issuer) })},
	"fields.certificate.self_signed": {kind: kBool, types: []event.Type{event.FlowEnd},
		get: certificate(func(c *event.Certificate) (value, bool) { return boolean(c.SelfSigned) })},

	"fields.qname": {kind: kDomain, types: []event.Type{event.DNSQuery, event.DNSAnswer}, get: func(e *event.Event) (value, bool) {
		if f, ok := fieldsOf[event.DNSQueryFields](e); ok {
			return optStr(f.QName)
		}
		if f, ok := fieldsOf[event.DNSAnswerFields](e); ok {
			return optStr(f.QName)
		}
		return value{}, false
	}},
	"fields.qtype":       {kind: kString, types: []event.Type{event.DNSQuery}, get: typed(func(f *event.DNSQueryFields) (value, bool) { return optStr(f.QType) })},
	"fields.resolver_ip": {kind: kIP, types: []event.Type{event.DNSQuery}, get: typed(func(f *event.DNSQueryFields) (value, bool) { return addr(f.ResolverIP) })},
	"fields.rcode":       {kind: kString, types: []event.Type{event.DNSAnswer}, get: typed(func(f *event.DNSAnswerFields) (value, bool) { return optStr(f.RCode) })},

	"fields.sni":  {kind: kDomain, types: []event.Type{event.TLSHello}, get: typed(func(f *event.TLSHelloFields) (value, bool) { return optStr(f.SNI) })},
	"fields.ja4":  {kind: kString, types: []event.Type{event.TLSHello}, get: typed(func(f *event.TLSHelloFields) (value, bool) { return optStr(f.JA4) })},
	"fields.alpn": {kind: kList, types: []event.Type{event.TLSHello}, get: typed(func(f *event.TLSHelloFields) (value, bool) { return strList(f.ALPN) })},

	"fields.source": {kind: kEnum, types: []event.Type{event.DeviceSeen}, enum: []string{"frame", "arp", "dhcp", "mdns", "ssdp", "tcp"},
		get: typed(func(f *event.DeviceSeenFields) (value, bool) { return str(string(f.Source)) })},
	"fields.new_device":                {kind: kBool, types: []event.Type{event.DeviceSeen}, get: typed(func(f *event.DeviceSeenFields) (value, bool) { return boolean(f.NewDevice) })},
	"fields.details.hostname":          {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.Hostname) })},
	"fields.details.dhcp_fingerprint":  {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.DHCPFingerprint) })},
	"fields.details.dhcp_vendor_class": {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.DHCPVendorClass) })},
	"fields.details.services":          {kind: kList, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return strList(d.Services) })},
	"fields.details.server":            {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.Server) })},
	"fields.details.nt":                {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.NT) })},

	"fields.details.tcp_signature": {kind: kString, types: []event.Type{event.DeviceSeen}, get: details(func(d *event.DeviceDetails) (value, bool) { return optStr(d.TCPSignature) })},

	"fields.distinct_ports": {kind: kInt, types: []event.Type{event.ScanSuspected}, get: typed(func(f *event.ScanFields) (value, bool) { return num(f.DistinctPorts) })},
	"fields.distinct_hosts": {kind: kInt, types: []event.Type{event.ScanSuspected}, get: typed(func(f *event.ScanFields) (value, bool) { return num(f.DistinctHosts) })},
	"fields.window_s":       {kind: kInt, types: []event.Type{event.ScanSuspected}, get: typed(func(f *event.ScanFields) (value, bool) { return num(f.WindowS) })},

	"device.class": {kind: kEnum, enum: []string{"iot", "computer", "phone", "network", "unknown"},
		get: device(func(d *event.DeviceSnapshot) (value, bool) { return str(d.Class) })},
	"device.class_source": {kind: kEnum, enum: []string{"auto", "user"}, get: device(func(d *event.DeviceSnapshot) (value, bool) { return str(d.ClassSource) })},
	"device.vendor":       {kind: kString, get: device(func(d *event.DeviceSnapshot) (value, bool) { return optStr(d.Vendor) })},
	"device.label":        {kind: kString, get: device(func(d *event.DeviceSnapshot) (value, bool) { return optStr(d.Label) })},
	"device.model":        {kind: kString, get: device(func(d *event.DeviceSnapshot) (value, bool) { return optStr(d.Model) })},
	// What the device says about itself; see claimed.
	"device.detected.maker":    {kind: kString, get: detected(func(d *event.Detected) string { return d.Maker })},
	"device.detected.model":    {kind: kString, get: detected(func(d *event.Detected) string { return d.Model })},
	"device.detected.os":       {kind: kString, get: detected(func(d *event.Detected) string { return d.OS })},
	"device.detected.firmware": {kind: kString, get: detected(func(d *event.Detected) string { return d.Firmware })},
	"device.kev":               {kind: kBool, get: device(func(d *event.DeviceSnapshot) (value, bool) { return boolean(d.KEV) })},

	"baseline.destination":     {kind: kDomain, ipish: true, get: baseline(func(b *event.BaselineResult) (value, bool) { return optStr(b.Destination) })},
	"baseline.learning":        {kind: kBool, get: baseline(func(b *event.BaselineResult) (value, bool) { return boolean(b.Learning) })},
	"baseline.new_destination": {kind: kBool, get: baseline(func(b *event.BaselineResult) (value, bool) { return boolean(b.NewDestination) })},

	// The network of the public address on the other side.
	"remote.asn":     {kind: kInt, get: remote(func(r *event.Remote) (value, bool) { return value{n: int64(r.ASN)}, r.ASN != 0 })},
	"remote.owner":   {kind: kString, get: remote(func(r *event.Remote) (value, bool) { return optStr(r.Owner) })},
	"remote.country": {kind: kCountry, get: remote(func(r *event.Remote) (value, bool) { return optStr(r.Country) })},
}

// port reads a port, which events carry only for tcp and udp (D-015).
func port(get func(*event.Event) uint16) func(*event.Event) (value, bool) {
	return func(e *event.Event) (value, bool) {
		if e.Proto != "tcp" && e.Proto != "udp" {
			return value{}, false
		}
		return num(get(e))
	}
}

// FieldNames lists every field path rules may use, sorted.
func FieldNames() []string {
	out := make([]string, 0, len(fieldTable))
	for k := range fieldTable {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// FieldInfo describes a field path rules may use (lfa rules fields).
type FieldInfo struct {
	Path   string
	Kind   string   // text, number, true/false, IP address, ...
	Types  []string // event types that carry it; empty means every type
	Values []string // the allowed values, when the field has a fixed list
	InSet  bool     // in_set applies
}

// Fields describes every field path, sorted.
func Fields() []FieldInfo {
	var out []FieldInfo
	for _, n := range FieldNames() {
		f := fieldTable[n]
		info := FieldInfo{Path: n, Kind: f.kind.String(), Values: slices.Clone(f.enum), InSet: f.kind == kIP || f.kind == kDomain}
		for _, t := range f.types {
			info.Types = append(info.Types, string(t))
		}
		out = append(out, info)
	}
	return out
}
