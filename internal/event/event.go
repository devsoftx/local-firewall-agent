package event

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// Type names an event type (SPEC section 6).
type Type string

// Event types.
const (
	FlowStart     Type = "flow_start"
	FlowEnd       Type = "flow_end"
	DNSQuery      Type = "dns_query"
	DNSAnswer     Type = "dns_answer"
	TLSHello      Type = "tls_hello"
	DeviceSeen    Type = "device_seen"
	ScanSuspected Type = "scan_suspected"
)

// Direction says which way a flow crosses the home network edge. It comes
// from MAC addresses, never from IP ranges (SPEC section 6).
type Direction string

// Directions.
const (
	Ingress Direction = "ingress"
	Egress  Direction = "egress"
	Lateral Direction = "lateral"
	Unknown Direction = "unknown"
)

// NameSource says where a flow's dst_name came from.
type NameSource string

// Name sources, in increasing order of precision.
const (
	NameNone NameSource = "none"
	NameDNS  NameSource = "dns"
	NameSNI  NameSource = "sni"
)

// EndReason says why a flow_end was emitted.
type EndReason string

// End reasons.
const (
	EndIdle          EndReason = "idle"
	EndFIN           EndReason = "fin"
	EndRST           EndReason = "rst"
	EndActiveTimeout EndReason = "active_timeout"
)

// DeviceSource says what produced a device_seen event.
type DeviceSource string

// Device sources.
const (
	SourceFrame DeviceSource = "frame"
	SourceARP   DeviceSource = "arp"
	SourceDHCP  DeviceSource = "dhcp"
	SourceMDNS  DeviceSource = "mdns"
	SourceSSDP  DeviceSource = "ssdp"
	SourceTCP   DeviceSource = "tcp" // the shape of a TCP SYN
)

// Event is the one type every stage exchanges.
//
// For flow-derived events (flows, DNS, TLS, scans) src is the flow
// initiator and dst the responder. DeviceMAC is the LAN device the event is
// about: the source for egress, the destination for ingress, the initiator
// for lateral (the other side is in the fields' PeerMAC), the device itself
// for device_seen, and empty otherwise when Direction is Unknown.
type Event struct {
	ID        string
	TS        time.Time
	Type      Type
	Direction Direction
	DeviceMAC string
	SrcIP     netip.Addr
	SrcPort   uint16 // in JSON only for tcp and udp, where port 0 is shown
	DstIP     netip.Addr
	DstPort   uint16
	Proto     string // "tcp", "udp", "icmp", ... (IANA keyword or number); empty when not tied to a flow
	Fields    Fields

	// Set by the inventory before Tier 1 (SPEC sections 3 and 7); nil on
	// events straight from the sensor. Rules match them as device.*,
	// baseline.* and remote.*.
	Device   *DeviceSnapshot
	Baseline *BaselineResult
	Remote   *Remote
}

// Remote is the network of the public address on the other side of an
// event: DstIP, or SrcIP for ingress. It says who announces the address,
// not who uses it.
type Remote struct {
	ASN     uint32 `json:"asn,omitempty"`     // autonomous system number
	Owner   string `json:"owner,omitempty"`   // that system's name; remote data (I6)
	Country string `json:"country,omitempty"` // ISO 3166 two-letter code; approximate
}

// RemoteAddr returns the address that Remote is about, if the event can
// have one; whether it is public is for the caller to check.
func (e *Event) RemoteAddr() netip.Addr {
	switch e.Direction {
	case Ingress:
		return e.SrcIP
	case Lateral:
		return netip.Addr{}
	}
	return e.DstIP
}

// DeviceSnapshot is the inventory's view of the event's device (DeviceMAC)
// when the event passed through it.
type DeviceSnapshot struct {
	Class       string `json:"class"`            // iot | computer | phone | network | unknown
	ClassSource string `json:"class_source"`     // auto | user
	Vendor      string `json:"vendor,omitempty"` // from the MAC address
	Label       string `json:"label,omitempty"`
	Model       string `json:"model,omitempty"` // the owner's
	// Detected is what the device says about itself; nil when nothing is
	// known. Any device can claim anything (SPEC section 7).
	Detected *Detected `json:"detected,omitempty"`
	KEV      bool      `json:"kev"` // a possible or confirmed KEV match (M4)
}

// Detected is a device's announced identity, without the friendly name,
// which is personal.
type Detected struct {
	Maker    string `json:"maker,omitempty"`
	Model    string `json:"model,omitempty"`
	OS       string `json:"os,omitempty"`
	Firmware string `json:"firmware,omitempty"`
}

// BaselineResult is the baseline check for flow_start, flow_end and
// dns_query events whose device initiated them (SPEC section 7).
type BaselineResult struct {
	Destination    string `json:"destination"` // registrable domain, or IP
	Learning       bool   `json:"learning"`    // the device is in its learning window
	NewDestination bool   `json:"new_destination"`
}

// Fields holds the type-specific part of an event. Its dynamic type is one of
// the *Fields structs in this package, matching Event.Type.
type Fields interface {
	eventType() Type
}

// FlowStartFields are the fields of flow_start.
type FlowStartFields struct {
	DstName    string     `json:"dst_name,omitempty"`
	NameSource NameSource `json:"name_source"`
	Midstream  bool       `json:"midstream"`
	PeerMAC    string     `json:"peer_mac,omitempty"`
}

// FlowEndFields are the fields of flow_end. BytesOut counts IP bytes sent by
// the initiator (src) to the responder (dst), BytesIn the reverse. Packets
// counts both directions. All three cover the reporting window: the whole
// flow, or the time since the last active_timeout report.
type FlowEndFields struct {
	BytesOut   uint64     `json:"bytes_out"`
	BytesIn    uint64     `json:"bytes_in"`
	Packets    uint64     `json:"packets"`
	DurationMS int64      `json:"duration_ms"`
	EndReason  EndReason  `json:"end_reason"`
	DstName    string     `json:"dst_name,omitempty"`
	NameSource NameSource `json:"name_source"`
	Midstream  bool       `json:"midstream"`
	PeerMAC    string     `json:"peer_mac,omitempty"`

	// What the connection showed in clear at its start (SPEC section 6).
	TLSVersion  TLSVersion   `json:"tls_version,omitempty"` // the server's choice
	Certificate *Certificate `json:"certificate,omitempty"` // up to TLS 1.2, of servers on the Internet only
	UserAgent   string       `json:"user_agent,omitempty"`  // of the first unencrypted HTTP request

	// What the flow carries, and a guess at what it is for (SPEC section 6).
	App         App      `json:"app,omitempty"`          // recognised from the first bytes
	ContentType string   `json:"content_type,omitempty"` // of the first unencrypted HTTP response
	Kind        Kind     `json:"kind,omitempty"`         // a guess, never evidence
	KindFrom    KindFrom `json:"kind_from,omitempty"`

	// For the traffic accountant in this process (SPEC section 12); not
	// part of the event's JSON. WindowEnd is the window's last packet,
	// which ts is not for an idle end, and FirstReport marks the flow's
	// first flow_end.
	WindowEnd   time.Time `json:"-"`
	FirstReport bool      `json:"-"`
}

// App is what a flow carries, recognised from its first bytes.
type App string

// Apps.
const (
	AppTLS       App = "tls"
	AppHTTP      App = "http"
	AppWebSocket App = "websocket"
	AppQUIC      App = "quic"
	AppSTUN      App = "stun"
	AppSSH       App = "ssh"
	AppDNS       App = "dns"
)

// Kind is a guess at what a flow's window was for, from the device's side.
type Kind string

// Kinds.
const (
	KindVideo      Kind = "video"
	KindAudio      Kind = "audio"
	KindCall       Kind = "call"
	KindTextStream Kind = "text_stream"
	KindDownload   Kind = "download"
	KindUpload     Kind = "upload"
)

// KindFrom says what a Kind rests on.
type KindFrom string

// What a kind rests on, in the order they are tried.
const (
	KindFromContentType KindFrom = "content_type"
	KindFromName        KindFrom = "name"
	KindFromShape       KindFrom = "shape"
)

// TLSVersion is a protocol version. The names are plain text in YAML too,
// where 1.2 would be a number.
type TLSVersion string

// TLS versions.
const (
	SSL3  TLSVersion = "ssl3"
	TLS10 TLSVersion = "tls1.0"
	TLS11 TLSVersion = "tls1.1"
	TLS12 TLSVersion = "tls1.2"
	TLS13 TLSVersion = "tls1.3"
)

// Certificate is what a server's certificate says. LFA does not verify it:
// any server can send any certificate.
type Certificate struct {
	Subject    string    `json:"subject,omitempty"` // common name, else organization
	Names      []string  `json:"names,omitempty"`   // DNS names and addresses it is for
	Issuer     string    `json:"issuer,omitempty"`  // organization and common name
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	SelfSigned bool      `json:"self_signed"` // subject and issuer are the same
}

// DNSQueryFields are the fields of dns_query.
type DNSQueryFields struct {
	QName      string     `json:"qname"`
	QType      string     `json:"qtype"`
	ResolverIP netip.Addr `json:"resolver_ip"`
	PeerMAC    string     `json:"peer_mac,omitempty"`
}

// DNSAnswerFields are the fields of dns_answer.
type DNSAnswerFields struct {
	QName   string      `json:"qname"`
	Answers []DNSRecord `json:"answers"`
	RCode   string      `json:"rcode"`
	PeerMAC string      `json:"peer_mac,omitempty"`
}

// DNSRecord is one resource record from the answer section. Data is the
// address for A and AAAA, the target name for CNAME and PTR, and empty for
// types the sensor does not decode.
type DNSRecord struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data,omitempty"`
}

// TLSHelloFields are the fields of tls_hello.
type TLSHelloFields struct {
	SNI     string   `json:"sni,omitempty"`
	ALPN    []string `json:"alpn,omitempty"`
	JA4     string   `json:"ja4,omitempty"`
	PeerMAC string   `json:"peer_mac,omitempty"`
}

// DeviceSeenFields are the fields of device_seen. NewDevice is set by the
// inventory (M2), never by the sensor.
type DeviceSeenFields struct {
	Source    DeviceSource  `json:"source"`
	Details   DeviceDetails `json:"details"`
	NewDevice bool          `json:"new_device,omitempty"`
}

// DeviceDetails carries what a device_seen source reveals. Strings come from
// the network and are untrusted (invariant I6).
type DeviceDetails struct {
	// DHCP (options 12, 55, 60, 53, 50).
	Hostname        string     `json:"hostname,omitempty"` // also the mDNS host name
	DHCPFingerprint string     `json:"dhcp_fingerprint,omitempty"`
	DHCPVendorClass string     `json:"dhcp_vendor_class,omitempty"`
	DHCPMessageType string     `json:"dhcp_message_type,omitempty"`
	RequestedIP     netip.Addr `json:"requested_ip,omitzero"`
	// mDNS. Announced holds the services that say what the device is, with
	// only the text keys that do (SPEC section 6).
	Services  []string       `json:"services,omitempty"`
	Announced []Announcement `json:"announced,omitempty"`
	// SSDP.
	Server   string `json:"server,omitempty"`
	Location string `json:"location,omitempty"`
	NT       string `json:"nt,omitempty"`
	USN      string `json:"usn,omitempty"`
	// TCP: the SYN's initial TTL and option order, "64:mss,sok,ts,nop,ws".
	TCPSignature string `json:"tcp_signature,omitempty"`
}

// Announcement is one mDNS service instance that identifies its device.
type Announcement struct {
	Service      string            `json:"service"`                 // such as "_airplay._tcp"
	FriendlyName string            `json:"friendly_name,omitempty"` // personal: "Anna's iPhone"
	TXT          map[string]string `json:"txt,omitempty"`
}

// ScanFields are the fields of scan_suspected.
type ScanFields struct {
	DistinctPorts int    `json:"distinct_ports"`
	DistinctHosts int    `json:"distinct_hosts"`
	WindowS       int    `json:"window_s"`
	PeerMAC       string `json:"peer_mac,omitempty"`
}

func (*FlowStartFields) eventType() Type  { return FlowStart }
func (*FlowEndFields) eventType() Type    { return FlowEnd }
func (*DNSQueryFields) eventType() Type   { return DNSQuery }
func (*DNSAnswerFields) eventType() Type  { return DNSAnswer }
func (*TLSHelloFields) eventType() Type   { return TLSHello }
func (*DeviceSeenFields) eventType() Type { return DeviceSeen }
func (*ScanFields) eventType() Type       { return ScanSuspected }

// newFields returns an empty Fields value for t, or nil for an unknown type.
func newFields(t Type) Fields {
	switch t {
	case FlowStart:
		return &FlowStartFields{}
	case FlowEnd:
		return &FlowEndFields{}
	case DNSQuery:
		return &DNSQueryFields{}
	case DNSAnswer:
		return &DNSAnswerFields{}
	case TLSHello:
		return &TLSHelloFields{}
	case DeviceSeen:
		return &DeviceSeenFields{}
	case ScanSuspected:
		return &ScanFields{}
	}
	return nil
}

// TimeFormat is the wire format of Event.TS: UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// wire is the JSON form of Event, in the field order of SPEC section 6.
type wire struct {
	ID        string          `json:"id"`
	TS        string          `json:"ts"`
	Type      Type            `json:"type"`
	Direction Direction       `json:"direction"`
	DeviceMAC string          `json:"device_mac"`
	SrcIP     netip.Addr      `json:"src_ip,omitzero"`
	SrcPort   *uint16         `json:"src_port,omitempty"`
	DstIP     netip.Addr      `json:"dst_ip,omitzero"`
	DstPort   *uint16         `json:"dst_port,omitempty"`
	Proto     string          `json:"proto,omitempty"`
	Fields    json.RawMessage `json:"fields"`
	Device    *DeviceSnapshot `json:"device,omitempty"`
	Baseline  *BaselineResult `json:"baseline,omitempty"`
	Remote    *Remote         `json:"remote,omitempty"`
}

// hasPorts reports protocols whose events carry ports, port 0 included.
func hasPorts(proto string) bool { return proto == "tcp" || proto == "udp" }

// MarshalJSON encodes the event in the SPEC section 6 layout.
func (e Event) MarshalJSON() ([]byte, error) {
	fields := []byte("{}")
	if e.Fields != nil {
		if e.Fields.eventType() != e.Type {
			return nil, fmt.Errorf("event %s: fields of type %T do not match type %q", e.ID, e.Fields, e.Type)
		}
		var err error
		if fields, err = json.Marshal(e.Fields); err != nil {
			return nil, err
		}
	}
	w := wire{
		ID: e.ID, TS: e.TS.UTC().Format(TimeFormat), Type: e.Type, Direction: e.Direction,
		DeviceMAC: e.DeviceMAC, SrcIP: e.SrcIP, DstIP: e.DstIP, Proto: e.Proto, Fields: fields,
		Device: e.Device, Baseline: e.Baseline, Remote: e.Remote,
	}
	if hasPorts(e.Proto) {
		w.SrcPort, w.DstPort = &e.SrcPort, &e.DstPort
	}
	return json.Marshal(w)
}

// UnmarshalJSON decodes an event, choosing the Fields type from "type".
func (e *Event) UnmarshalJSON(data []byte) error {
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	ts, err := time.Parse(time.RFC3339Nano, w.TS)
	if err != nil {
		return fmt.Errorf("event ts: %w", err)
	}
	f := newFields(w.Type)
	if f == nil {
		return fmt.Errorf("unknown event type %q", w.Type)
	}
	if len(w.Fields) > 0 && string(w.Fields) != "null" {
		if err := json.Unmarshal(w.Fields, f); err != nil {
			return fmt.Errorf("event fields: %w", err)
		}
	}
	*e = Event{
		ID: w.ID, TS: ts, Type: w.Type, Direction: w.Direction, DeviceMAC: w.DeviceMAC,
		SrcIP: w.SrcIP, DstIP: w.DstIP, Proto: w.Proto, Fields: f,
		Device: w.Device, Baseline: w.Baseline, Remote: w.Remote,
	}
	if w.SrcPort != nil {
		e.SrcPort = *w.SrcPort
	}
	if w.DstPort != nil {
		e.DstPort = *w.DstPort
	}
	return nil
}

// EventSource produces events: the sensor now, a Suricata EVE reader later
// (SPEC section 2, A2 and A3). Run sends on out until ctx is cancelled or the
// source is exhausted. It never closes out. A live source must never block
// on out: when out is full it drops the event and counts it (invariant I8).
type EventSource interface {
	Run(ctx context.Context, out chan<- Event) error
}
