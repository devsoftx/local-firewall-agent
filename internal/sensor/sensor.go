package sensor

import (
	"container/list"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Config is the sensor's part of the daemon configuration.
type Config struct {
	GatewayMACs       []MAC // configured routers; empty means learn them
	OwnMACs           []MAC // the Pi's own interfaces; their frames are dropped
	FlowMaxEntries    int
	IdleTimeoutTCP    time.Duration
	IdleTimeoutUDP    time.Duration
	ActiveTimeout     time.Duration
	NamesMaxEntries   int
	NamesMaxAge       time.Duration
	ScanWindow        time.Duration
	ScanDistinctPorts int
	ScanDistinctHosts int
	// Services maps host names to the kind of their traffic, the owner's
	// table (traffic.services); a name's subdomains are included.
	Services map[string]event.Kind
}

// ConfigFrom builds a sensor Config from a validated daemon config and the
// host's own MAC addresses.
func ConfigFrom(c *config.Config, own []MAC) Config {
	var gws []MAC
	for _, hw := range c.GatewayHardwareAddrs() {
		if m, ok := macFrom(hw); ok {
			gws = append(gws, m)
		}
	}
	services := map[string]event.Kind{}
	for kind, names := range c.Traffic.Services {
		for _, n := range names {
			services[n] = event.Kind(kind)
		}
	}
	return Config{
		Services:          services,
		GatewayMACs:       gws,
		OwnMACs:           own,
		FlowMaxEntries:    c.Flow.MaxEntries,
		IdleTimeoutTCP:    c.Flow.IdleTimeoutTCP,
		IdleTimeoutUDP:    c.Flow.IdleTimeoutUDP,
		ActiveTimeout:     c.Flow.ActiveTimeout,
		NamesMaxEntries:   c.Names.MaxEntries,
		NamesMaxAge:       c.Names.MaxAge,
		ScanWindow:        c.Scan.Window,
		ScanDistinctPorts: c.Scan.DistinctPorts,
		ScanDistinctHosts: c.Scan.DistinctHosts,
	}
}

// Options are the sensor's injected dependencies.
type Options struct {
	Clock    event.Clock       // required; a ManualClock in replay
	IDs      event.IDGenerator // required
	Internal *InternalSet      // shared with later stages; created if nil
	Logger   *slog.Logger      // defaults to slog.Default()
}

// Stats are the sensor's counters.
type Stats struct {
	Frames           uint64 `json:"frames"`
	OwnFrames        uint64 `json:"own_frames_dropped"`
	DecodeErrors     uint64 `json:"decode_errors"`
	NonIP            uint64 `json:"non_ip_frames"`
	Fragments        uint64 `json:"ip_fragments"`
	FlowsOpen        int    `json:"flows_open"`
	FlowsStarted     uint64 `json:"flows_started"`
	FlowsEnded       uint64 `json:"flows_ended"`
	FlowsEvicted     uint64 `json:"flows_evicted"`
	Midstream        uint64 `json:"flows_midstream"`
	ActiveTimeouts   uint64 `json:"active_timeouts"`
	LingerPackets    uint64 `json:"closed_flow_packets"`
	IgnoredResets    uint64 `json:"ignored_resets"`
	IgnoredFINs      uint64 `json:"ignored_fins"`
	Events           uint64 `json:"events"`
	DNSErrors        uint64 `json:"dns_errors"`
	DNSUnsolicited   uint64 `json:"dns_unsolicited_answers"`
	DNSStray         uint64 `json:"dns_stray_messages"`
	TLSHellos        uint64 `json:"tls_hellos"`
	TLSErrors        uint64 `json:"tls_errors"`
	TLSIncomplete    uint64 `json:"tls_incomplete"`
	TLSServerHellos  uint64 `json:"tls_server_hellos"`
	TLSServerErrors  uint64 `json:"tls_server_errors"`
	CertErrors       uint64 `json:"certificate_errors"`
	UserAgents       uint64 `json:"user_agents"`
	HTTPResponses    uint64 `json:"http_responses"`
	KindGuesses      uint64 `json:"kind_guesses"`
	StreamsAbandoned uint64 `json:"streams_abandoned"`
	DHCPErrors       uint64 `json:"dhcp_errors"`
	ARPErrors        uint64 `json:"arp_errors"`
	RAErrors         uint64 `json:"ra_errors"`
	MDNSErrors       uint64 `json:"mdns_errors"`
	SSDPErrors       uint64 `json:"ssdp_errors"`
	ScanEvents       uint64 `json:"scan_events"`
	GatewaysLearned  uint64 `json:"gateways_learned"`
	GatewaysExpired  uint64 `json:"gateways_expired"`
	PrefixesLearned  uint64 `json:"prefixes_learned"`
	PrefixesExpired  uint64 `json:"prefixes_expired"`
	NamesEvicted     uint64 `json:"names_evicted"`
	ClockRegressions uint64 `json:"clock_regressions"`
	Panics           uint64 `json:"recovered_panics"`
}

// Bounds on the remaining per-sensor state.
const (
	maxStations   = 4096 // MACs remembered for device_seen "frame"
	maxNamed      = 4096 // MACs remembered that only ARP and DHCP name
	maxAddrs      = 32   // announced addresses remembered for each of them, as in ips[] (SPEC section 7)
	maxFacts      = 4096 // device_seen details remembered for dedupe
	maxDNSAnswers = 32   // answers carried in one dns_answer event
	maxFragments  = 1024 // fragmented datagrams matched to their flow at once
	maxCerts      = 256  // server certificates remembered, read, and User-Agents, cleaned
)

// repeatAfter is how long after a device_seen a MAC, or an address it uses,
// is reported again if it is still in use (SPEC section 6). The inventory's
// last_seen follows events, so without this it stands still for a device
// that has no flows and says nothing new. Long flows report as often by
// default (flow.active_timeout).
const repeatAfter = 5 * time.Minute

// Sensor turns Ethernet frames into events (SPEC section 6). It is a single
// state machine: call HandleFrame and Advance from one goroutine. Time comes
// only from the injected clock. emit is called synchronously for each event.
type Sensor struct {
	cfg      Config
	clock    event.Clock
	ids      event.IDGenerator
	log      *slog.Logger
	emitFn   func(event.Event)
	now      time.Time
	dec      *decoder
	fr       frame
	own      map[MAC]bool
	gw       *gateways
	internal *InternalSet
	flows    *flowTable
	names    *nameMap
	scans    *scanDetector
	stations *lru[MAC, *station] // MACs that send frames
	named    *lru[MAC, *station] // MACs that others' frames name (an extender's clients)
	facts    *lru[factKey, struct{}]
	frags    *lru[fragKey, flowKey]
	streamQ  list.List // flows with client reassembly buffers, oldest first
	serverQ  list.List // flows with a TLS server's buffer, oldest first
	certs    *lru[certKey, *event.Certificate]
	uas      *lru[certKey, string] // User-Agents, cleaned
	seed     maphash.Seed
	stats    Stats

	firstSeen  time.Time // first frame; mid-stream flows join scan counting a while after
	prefixNext time.Time // earliest expiry of a learned prefix

	panicsPropagate bool // fuzz tests turn off recovery to see panics
}

// New returns a sensor that calls emit for every event.
func New(cfg Config, opts Options, emit func(event.Event)) *Sensor {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Internal == nil {
		opts.Internal = NewInternalSet(nil)
	}
	s := &Sensor{
		cfg: cfg, clock: opts.Clock, ids: opts.IDs, log: opts.Logger, emitFn: emit,
		dec:      newDecoder(),
		own:      map[MAC]bool{},
		gw:       newGateways(cfg.GatewayMACs),
		internal: opts.Internal,
		flows:    newFlowTable(cfg.FlowMaxEntries),
		names:    newNameMap(cfg.NamesMaxEntries, cfg.NamesMaxAge),
		scans:    newScanDetector(cfg.ScanWindow, cfg.ScanDistinctPorts, cfg.ScanDistinctHosts),
		stations: newLRU[MAC, *station](maxStations),
		named:    newLRU[MAC, *station](maxNamed),
		facts:    newLRU[factKey, struct{}](maxFacts),
		frags:    newLRU[fragKey, flowKey](maxFragments),
		certs:    newLRU[certKey, *event.Certificate](maxCerts),
		uas:      newLRU[certKey, string](maxCerts),
		seed:     maphash.MakeSeed(),
	}
	for _, m := range cfg.OwnMACs {
		s.own[m] = true
	}
	s.now = s.clock.Now()
	return s
}

// Internal returns the internal-address set the sensor maintains.
func (s *Sensor) Internal() *InternalSet { return s.internal }

// Stats returns a snapshot of the counters. Call it from the sensor's goroutine.
func (s *Sensor) Stats() Stats {
	st := s.stats
	st.FlowsOpen = s.flows.len()
	st.NamesEvicted = s.names.m.evictions
	return st
}

// Advance runs flow timeouts up to the clock's current time.
func (s *Sensor) Advance() {
	now := s.clock.Now()
	if now.Before(s.now) {
		s.stats.ClockRegressions++
		now = s.now
	}
	s.now = now
	s.expire(now)
	s.pruneLearned(now)
}

// pruneLearned drops learned gateways and prefixes whose lifetime ran out.
func (s *Sensor) pruneLearned(now time.Time) {
	for _, m := range s.gw.prune(now) {
		s.stats.GatewaysExpired++
		s.log.Info("learned gateway MAC expired", "mac", m.String())
	}
	if !s.prefixNext.IsZero() && !now.Before(s.prefixNext) {
		var gone []netip.Prefix
		gone, s.prefixNext = s.internal.prunePrefixes(now)
		for _, p := range gone {
			s.stats.PrefixesExpired++
			s.log.Info("learned IPv6 prefix expired", "prefix", p.String())
		}
	}
}

// openStreams is the number of flows holding reassembly buffers.
func (s *Sensor) openStreams() int { return s.streamQ.Len() + s.serverQ.Len() }

// Drain ends every flow as if time ran on until all idle timeouts fired,
// each flow_end stamped at its own deadline. Replay calls it at end of file.
func (s *Sensor) Drain() {
	for f := s.flows.next(); f != nil; f = s.flows.next() {
		s.expire(f.deadline)
	}
}

// HandleFrame processes one Ethernet frame at the clock's current time.
// It never panics: a panic in a parser is recovered and counted.
func (s *Sensor) HandleFrame(data []byte) {
	s.Advance()
	if !s.panicsPropagate {
		defer s.recoverPanic()
	}
	s.handleFrame(data)
}

// recoverPanic is the last line of defence: parsers are fuzzed so they do
// not panic, but a bug must cost one frame, not the daemon.
func (s *Sensor) recoverPanic() {
	if r := recover(); r != nil {
		s.stats.Panics++
		if s.stats.Panics <= 10 {
			s.log.Error("sensor recovered from a panic; frame skipped", "panic", fmt.Sprint(r))
		}
	}
}

func (s *Sensor) handleFrame(data []byte) {
	s.stats.Frames++
	if s.firstSeen.IsZero() {
		s.firstSeen = s.now
	}
	fr := &s.fr
	if !s.dec.decode(data, fr) {
		s.stats.DecodeErrors++
		return
	}
	if s.own[fr.srcMAC] || s.own[fr.dstMAC] {
		s.stats.OwnFrames++
		return
	}
	if fr.arp != nil {
		s.handleARP(fr)
		return
	}
	if !fr.ip {
		s.noteStation(fr.srcMAC, netip.Addr{})
		s.stats.NonIP++
		return
	}
	s.noteStation(fr.srcMAC, fr.srcIP)
	if s.gw.known() && s.gw.isLAN(fr.srcMAC) {
		s.internal.addAddr(fr.srcIP)
	}
	if fr.proto == protoICMPv6 && fr.icmp6Type == 134 {
		s.handleRA(fr)
	}
	if fr.fragment {
		s.stats.Fragments++
		s.handleLaterFragment(fr)
		return
	}
	if fr.firstFrag {
		s.stats.Fragments++
	}
	if fr.l4 && fr.proto == protoUDP {
		s.handleDiscovery(fr)
	}
	if !trackable(fr) {
		return
	}
	var f *flow
	switch {
	case fr.l4 && fr.proto == protoTCP:
		f = s.handleTCP(fr)
	case fr.l4 && fr.proto == protoUDP:
		f = s.handleUDP(fr)
	case fr.proto == protoTCP || fr.proto == protoUDP:
		s.stats.DecodeErrors++ // L4 header truncated or malformed
		return
	case fr.proto == protoICMPv6 && isNDP(fr.icmp6Type):
		return // neighbour discovery and MLD: link control, not traffic
	default:
		f = s.handleOther(fr)
	}
	if f != nil && fr.firstFrag {
		s.frags.put(fragKey{src: fr.srcIP, dst: fr.dstIP, proto: fr.proto, id: fr.fragID}, f.key)
	}
}

// fragKey identifies the fragments of one IP datagram (RFC 791, RFC 8200).
type fragKey struct {
	src, dst netip.Addr
	proto    uint8
	id       uint32
}

// handleLaterFragment counts a fragment that carries no L4 header toward
// the flow of its first fragment. Fragments that arrive before their first
// fragment are only counted in the stats.
func (s *Sensor) handleLaterFragment(fr *frame) {
	k, ok := s.frags.get(fragKey{src: fr.srcIP, dst: fr.dstIP, proto: fr.proto, id: fr.fragID})
	if !ok {
		return
	}
	f := s.flows.get(k)
	if f == nil || f.closed {
		return
	}
	s.count(f, fr.ipLen, f.client.Addr() == fr.srcIP)
	s.flows.touch(f)
}

// isNDP reports ICMPv6 types for MLD (130-132, 143) and neighbour discovery
// (133-137).
func isNDP(t uint8) bool { return t >= 130 && t <= 137 || t == 143 }

var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// trackable reports whether a packet belongs in the flow table: unicast
// between two specified addresses. Broadcast and multicast are covered by
// the device_seen parsers instead.
func trackable(fr *frame) bool {
	return fr.dstMAC.isStation() && !fr.dstIP.IsMulticast() && fr.dstIP != broadcast4 &&
		!fr.srcIP.IsUnspecified() && !fr.dstIP.IsUnspecified() && !fr.srcIP.IsMulticast()
}

func (s *Sensor) emit(e event.Event) {
	e.ID = s.ids.NewID(e.TS)
	s.stats.Events++
	s.emitFn(e)
}

// --- Devices and gateways ---

type factKey struct {
	mac MAC
	src event.DeviceSource
	sum uint64
}

// station is a MAC in use: when device_seen last reported it, and each
// address it announced.
type station struct {
	reported time.Time
	addrs    []stationAddr // the latest used first, at most maxAddrs
}

type stationAddr struct {
	ip       netip.Addr
	reported time.Time
}

// address returns the entry of an address the station uses, or nil if it
// did not announce it. A frame alone does not make its source the sender's
// own address: the sender may be a router that is not known as one.
func (st *station) address(ip netip.Addr) *stationAddr {
	i := slices.IndexFunc(st.addrs, func(a stationAddr) bool { return a.ip == ip })
	if i < 0 {
		return nil
	}
	if i > 0 {
		a := st.addrs[i]
		copy(st.addrs[1:i+1], st.addrs[:i])
		st.addrs[0] = a
	}
	return &st.addrs[0]
}

// announce returns the entry of an address the station announced, which it
// adds if need be. The time of a new one starts now. When the list is full,
// it takes the place and the time of the one used longest ago: of more
// addresses than fit, some are then reported every repeatAfter, and not
// none because each is pushed out before its time.
func (st *station) announce(ip netip.Addr, now time.Time) *stationAddr {
	if a := st.address(ip); a != nil {
		return a
	}
	if len(st.addrs) < maxAddrs {
		st.addrs = append(st.addrs, stationAddr{ip: ip, reported: now})
	} else {
		st.addrs[maxAddrs-1].ip = ip
	}
	return st.address(ip)
}

// noteStation reports the first frame from a MAC, and reports the MAC again
// while it keeps sending. ip is the frame's source, which counts only if
// the MAC announced it before.
func (s *Sensor) noteStation(m MAC, ip netip.Addr) {
	if !m.isStation() {
		return
	}
	if st, ok := s.stations.get(m); ok {
		s.inUse(m, st, st.address(ip))
		return
	}
	s.stations.put(m, &station{reported: s.now})
	s.emitSeen(m, netip.Addr{}, event.SourceFrame, event.DeviceDetails{})
}

// inUse reports a known station again once repeatAfter has passed since it,
// or the address it uses now (nil if not known), was last reported.
//
// The event never repeats what the device announced. The inventory has
// that, and the latest claim wins, so an old one would undo a newer one.
func (s *Sensor) inUse(m MAC, st *station, a *stationAddr) {
	if s.now.Sub(st.reported) < repeatAfter && (a == nil || s.now.Sub(a.reported) < repeatAfter) {
		return
	}
	var ip netip.Addr
	if a != nil {
		ip, a.reported = a.ip, s.now
	}
	st.reported = s.now
	s.emitSeen(m, ip, event.SourceFrame, event.DeviceDetails{})
}

// emitDevice emits device_seen for what a device announces, unless the same
// MAC, source and details were already reported ("new fingerprint data for
// a known MAC", SPEC section 6). Then it only notes that the device is
// still there.
func (s *Sensor) emitDevice(m MAC, ip netip.Addr, src event.DeviceSource, d event.DeviceDetails) {
	if ip.IsUnspecified() {
		ip = netip.Addr{}
	}
	table := s.stations
	if m != s.fr.srcMAC {
		table = s.named
	}
	st, ok := table.get(m)
	if !ok {
		st = &station{reported: s.now}
		table.put(m, st)
	}
	var a *stationAddr
	if ip.IsValid() {
		a = st.announce(ip, s.now)
	}
	k := factKey{mac: m, src: src, sum: factSum(ip, src, d)}
	if _, ok := s.facts.get(k); ok {
		s.inUse(m, st, a)
		return
	}
	s.facts.put(k, struct{}{})
	st.reported = s.now
	if a != nil {
		a.reported = s.now
	}
	s.emitSeen(m, ip, src, d)
}

func (s *Sensor) emitSeen(m MAC, ip netip.Addr, src event.DeviceSource, d event.DeviceDetails) {
	s.emit(event.Event{
		TS: s.now, Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: m.String(), SrcIP: ip,
		Fields: &event.DeviceSeenFields{Source: src, Details: d},
	})
}

// factSum hashes what makes device_seen data new. For DHCP that is the
// fingerprint (host name, option 55, vendor class), not the message type or
// addresses, which change on every exchange.
func factSum(ip netip.Addr, src event.DeviceSource, d event.DeviceDetails) uint64 {
	if src == event.SourceDHCP {
		ip, d.DHCPMessageType, d.RequestedIP = netip.Addr{}, "", netip.Addr{}
	}
	h := fnv.New64a()
	b, _ := json.Marshal(d)
	h.Write(b)
	h.Write([]byte(ip.String()))
	return h.Sum64()
}

func (s *Sensor) learnedGateway(m MAC, via string) {
	s.stats.GatewaysLearned++
	s.log.Info("gateway MAC learned", "mac", m.String(), "via", via)
}

func (s *Sensor) handleARP(fr *frame) {
	a, err := parseARP(fr.arp)
	s.noteStation(fr.srcMAC, a.senderIP)
	if err != nil {
		s.stats.ARPErrors++
		return
	}
	if !a.senderMAC.isStation() || a.senderIP.IsUnspecified() || s.own[a.senderMAC] {
		return
	}
	if s.gw.fromARP(a.senderIP, a.senderMAC, s.now) {
		s.learnedGateway(a.senderMAC, "dhcp router option and arp")
	}
	if s.gw.known() && s.gw.isLAN(a.senderMAC) {
		s.internal.addAddr(a.senderIP)
	}
	s.emitDevice(a.senderMAC, a.senderIP, event.SourceARP, event.DeviceDetails{})
}

// handleRA learns gateways and internal prefixes from a router
// advertisement that passes RFC 4861 validity checks. With configured
// gateways, only their advertisements add prefixes.
func (s *Sensor) handleRA(fr *frame) {
	if fr.hopLimit != 255 || fr.icmp6Code != 0 || !fr.srcIP.IsLinkLocalUnicast() {
		s.stats.RAErrors++
		return
	}
	ra, err := parseRA(fr.icmp6Body)
	if err != nil {
		s.stats.RAErrors++
		return
	}
	if ra.lifetime > 0 {
		if s.gw.learn(fr.srcMAC, s.now.Add(time.Duration(ra.lifetime)*time.Second), true, s.now) {
			s.learnedGateway(fr.srcMAC, "router advertisement")
		}
	} else if s.gw.withdraw(fr.srcMAC) {
		s.stats.GatewaysExpired++
		s.log.Info("gateway MAC withdrawn by a router advertisement with lifetime 0", "mac", fr.srcMAC.String())
	}
	if s.gw.static && !s.gw.isGateway(fr.srcMAC) {
		return
	}
	for _, rp := range ra.prefixes {
		valid := time.Duration(rp.valid) * time.Second
		if rp.valid == 0xffffffff {
			valid = -1 // infinity (RFC 4861 4.6.2)
		}
		var added bool
		added, s.prefixNext = s.internal.learnPrefix(rp.p, valid, s.now)
		if added {
			s.stats.PrefixesLearned++
			s.log.Info("internal IPv6 prefix learned", "prefix", rp.p.Masked().String(), "router_mac", fr.srcMAC.String())
		}
	}
}

// handleDiscovery parses the UDP protocols that describe devices: DHCP,
// mDNS and SSDP. They are mostly broadcast or multicast.
func (s *Sensor) handleDiscovery(fr *frame) {
	sp, dp := fr.srcPort, fr.dstPort
	switch {
	case sp == 68 && dp == 67 || sp == 67 && dp == 68:
		s.handleDHCP(fr)
	case sp == 5353:
		s.handleMDNS(fr)
	case sp == 1900 || dp == 1900:
		s.handleSSDP(fr)
	}
}

func (s *Sensor) handleDHCP(fr *frame) {
	d, err := parseDHCP(fr.payload)
	if err != nil {
		s.stats.DHCPErrors++
		return
	}
	switch d.op {
	case dhcpOpRequest:
		if !d.hasChaddr || !d.chaddr.isStation() || s.own[d.chaddr] {
			return
		}
		if d.hostname == "" && len(d.prl) == 0 && d.vendorClass == "" {
			return
		}
		s.emitDevice(d.chaddr, d.ciaddr, event.SourceDHCP, event.DeviceDetails{
			Hostname: d.hostname, DHCPFingerprint: d.fingerprint(), DHCPVendorClass: d.vendorClass,
			DHCPMessageType: d.messageType(), RequestedIP: d.requestedIP,
		})
	case dhcpOpReply:
		if d.msgType == dhcpOffer || d.msgType == dhcpACK {
			for _, m := range s.gw.routersFromDHCP(d.routers, s.now) {
				s.learnedGateway(m, "dhcp router option and arp")
			}
		}
	}
}

func (s *Sensor) handleMDNS(fr *frame) {
	info, err := parseMDNS(fr.payload, fr.srcIP)
	if err == errNoMDNS {
		return
	}
	if err != nil {
		s.stats.MDNSErrors++
		return
	}
	if s.gw.isGateway(fr.srcMAC) {
		// A router that repeats mDNS between networks sends other devices'
		// announcements from its own address, so they say nothing about
		// it. Only a base station announces _airport itself.
		info = mdnsInfo{services: slices.DeleteFunc(info.services, func(s string) bool { return s != "_airport._tcp" })}
	}
	if !s.gw.known() {
		// The sender may be such a router, not learned yet. Devices repeat
		// themselves, and what they are is never taken back.
		info.hostname, info.announced = "", nil
	}
	if info.hostname == "" && len(info.services) == 0 && len(info.announced) == 0 {
		return
	}
	if fr.srcMAC.isStation() {
		s.emitDevice(fr.srcMAC, fr.srcIP, event.SourceMDNS, event.DeviceDetails{
			Hostname: info.hostname, Services: info.services, Announced: info.announced,
		})
	}
}

func (s *Sensor) handleSSDP(fr *frame) {
	info, err := parseSSDP(fr.payload)
	if err == errNoSSDP {
		return
	}
	if err != nil {
		s.stats.SSDPErrors++
		return
	}
	if !info.alive || info.server == "" && info.location == "" && info.nt == "" && info.usn == "" {
		return
	}
	if fr.dstMAC.isStation() && (s.gw.isGateway(fr.srcMAC) || !s.gw.known()) && !s.internal.Contains(fr.srcIP) {
		return // an answer from the Internet says nothing about the router that passed it on
	}
	if fr.srcMAC.isStation() {
		s.emitDevice(fr.srcMAC, fr.srcIP, event.SourceSSDP, event.DeviceDetails{
			Server: info.server, Location: info.location, NT: info.nt, USN: info.usn,
		})
	}
}

// --- Flows ---

func (s *Sensor) handleUDP(fr *frame) *flow {
	src := netip.AddrPortFrom(fr.srcIP, fr.srcPort)
	dst := netip.AddrPortFrom(fr.dstIP, fr.dstPort)
	key := makeKey(protoUDP, src, dst)
	f := s.flows.get(key)
	if f == nil {
		f = s.newFlow(key, src, dst, fr.srcMAC, fr.dstMAC, false)
	}
	fromClient := f.fromClient(src)
	s.count(f, fr.ipLen, fromClient)
	if fr.srcPort == 53 || fr.dstPort == 53 {
		s.handleDNS(f, fr.payload, src, dst)
	} else {
		s.udpApp(f, fr.payload, fromClient)
	}
	s.flows.touch(f)
	return f
}

// handleOther tracks IP protocols without ports (ICMP, GRE, ESP, IP-in-IP
// and the rest) as flows keyed by addresses and protocol, so traffic to a
// known-bad address is seen whatever protocol it uses.
func (s *Sensor) handleOther(fr *frame) *flow {
	src, dst := netip.AddrPortFrom(fr.srcIP, 0), netip.AddrPortFrom(fr.dstIP, 0)
	key := makeKey(fr.proto, src, dst)
	f := s.flows.get(key)
	if f == nil {
		f = s.newFlow(key, src, dst, fr.srcMAC, fr.dstMAC, false)
	}
	s.count(f, fr.ipLen, f.fromClient(src))
	s.flows.touch(f)
	return f
}

func (s *Sensor) handleTCP(fr *frame) *flow {
	src := netip.AddrPortFrom(fr.srcIP, fr.srcPort)
	dst := netip.AddrPortFrom(fr.dstIP, fr.dstPort)
	key := makeKey(protoTCP, src, dst)
	t := fr.tcp
	syn, synack := t.SYN && !t.ACK, t.SYN && t.ACK
	f := s.flows.get(key)
	if f != nil && f.closed {
		if !syn {
			s.stats.LingerPackets++
			return nil
		}
		s.removeFlow(f)
		f = nil
	}
	if syn {
		s.handleSYN(fr)
	}
	if f == nil {
		switch {
		case syn:
			f = s.newFlow(key, src, dst, fr.srcMAC, fr.dstMAC, false)
		case synack: // the SYN was missed, but the SYN-ACK says who initiated
			f = s.newFlow(key, dst, src, fr.dstMAC, fr.srcMAC, false)
		case s.srcIsClient(fr):
			f = s.newFlow(key, src, dst, fr.srcMAC, fr.dstMAC, true)
		default:
			f = s.newFlow(key, dst, src, fr.dstMAC, fr.srcMAC, true)
		}
	}
	fromClient := f.fromClient(src)
	s.count(f, fr.ipLen, fromClient)
	// A SYN's own sequence number comes before its data (TCP Fast Open).
	dataSeq := t.Seq
	if t.SYN {
		dataSeq++
	}
	if len(fr.payload) > 0 {
		s.tcpPayload(f, fromClient, dataSeq, fr.payload)
	}
	// Track how far each side has sent. Resets consume no sequence space;
	// an ignored FIN must not move the mark, or the real RST or FIN after
	// it would look forged.
	end, track := dataSeq+uint32(len(fr.payload)), !t.RST
	switch {
	case t.RST:
		if plausibleRST(f, fromClient, t) {
			s.closeFlow(f, event.EndRST)
			return f
		}
		s.stats.IgnoredResets++
	case t.FIN:
		next, known := f.seqNext(fromClient)
		if !known || int32(dataSeq-next) <= 0 && int32(end-next) >= 0 {
			if fromClient {
				f.finClient = true
			} else {
				f.finServer = true
			}
			end++
		} else {
			s.stats.IgnoredFINs++
			track = false
		}
	}
	if track {
		f.advance(fromClient, end)
	}
	if f.finClient && f.finServer {
		s.closeFlow(f, event.EndFIN)
		return f
	}
	s.flows.touch(f)
	return f
}

// plausibleRST reports whether a reset would be accepted by the peer's
// stack: its sequence number is exactly the sender's next one (RFC 5961
// section 3.2), or, from a side not seen before (a closed port answering a
// SYN), it acknowledges what the other side sent. A reset the sensor cannot
// check is accepted. Without this, either endpoint could inject a reset the
// peer ignores and carry on unseen while the flow sits closed.
func plausibleRST(f *flow, fromClient bool, t *layers.TCP) bool {
	if next, known := f.seqNext(fromClient); known {
		return t.Seq == next
	}
	if t.ACK {
		if other, known := f.seqNext(!fromClient); known {
			return t.Ack == other
		}
	}
	return true
}

// srcIsClient orients a TCP flow first seen without a SYN: the lower port is
// the server; on a tie, the LAN side is the client, and failing that the
// sender (SPEC section 6).
func (s *Sensor) srcIsClient(fr *frame) bool {
	switch {
	case fr.srcPort != fr.dstPort:
		return fr.srcPort > fr.dstPort
	case s.gw.isLAN(fr.srcMAC) && s.gw.isGateway(fr.dstMAC):
		return true
	case s.gw.isGateway(fr.srcMAC) && s.gw.isLAN(fr.dstMAC):
		return false
	}
	return true
}

func (s *Sensor) newFlow(key flowKey, client, server netip.AddrPort, clientMAC, serverMAC MAC, midstream bool) *flow {
	f := &flow{
		key: key, client: client, server: server, clientMAC: clientMAC, serverMAC: serverMAC,
		midstream: midstream, idle: s.cfg.IdleTimeoutUDP, lastSeen: s.now, nameSrc: event.NameNone,
	}
	if key.proto == protoTCP {
		f.idle = s.cfg.IdleTimeoutTCP
	}
	if name, ok := s.names.lookup(client.Addr(), server.Addr(), s.now); ok {
		f.name, f.nameSrc = name, event.NameDNS
	}
	if ev := s.flows.insert(f); ev != nil {
		s.stats.FlowsEvicted++
		s.releaseApp(ev)
		if !ev.closed {
			// The least recently used flow is the one idle the longest.
			s.emitFlowEnd(ev, event.EndIdle, s.now)
			s.stats.FlowsEnded++
		}
	}
	s.stats.FlowsStarted++
	if midstream {
		s.stats.Midstream++
	}
	dir, dev, peer := s.gw.direction(f.clientMAC, f.serverMAC)
	e := s.flowEvent(event.FlowStart, f, s.now, dir, dev)
	e.Fields = &event.FlowStartFields{DstName: f.name, NameSource: f.nameSrc, Midstream: f.midstream, PeerMAC: peer}
	s.emit(e)
	// Mid-stream flows join scan counting once flows that predate the
	// sensor have had time to show themselves: after that, a burst of them
	// is a FIN, NULL, ACK or XMAS scan.
	if !midstream || s.now.Sub(s.firstSeen) >= s.cfg.IdleTimeoutTCP {
		s.observeScan(f, dir, dev, peer)
	}
	return f
}

// closeFlow ends a TCP flow on FIN or RST. It lingers in the table so its
// stray packets do not start a mid-stream flow.
func (s *Sensor) closeFlow(f *flow, reason event.EndReason) {
	s.emitFlowEnd(f, reason, s.now)
	s.stats.FlowsEnded++
	f.closed, f.closedAt, f.winOpen = true, s.now, false
	s.releaseApp(f)
	s.flows.touch(f)
}

func (s *Sensor) removeFlow(f *flow) {
	s.releaseApp(f)
	s.flows.remove(f)
}

// expire handles every deadline up to now, in deadline order: idle flows
// end, and closed flows leave the table. Each flow_end is stamped with its
// deadline, so replay output does not depend on when the next packet
// happens to arrive.
func (s *Sensor) expire(now time.Time) {
	for {
		f := s.flows.next()
		if f == nil || f.deadline.After(now) {
			return
		}
		if !f.closed {
			s.emitFlowEnd(f, event.EndIdle, f.deadline)
			s.stats.FlowsEnded++
		}
		s.removeFlow(f)
	}
}

// count adds a packet to f. A flow still sending after ActiveTimeout from
// the start of its reporting window first reports that window with
// end_reason active_timeout, then carries on in a new one (SPEC section 6).
// The check runs on packets, not on a timer, so a flow that went quiet
// ends as idle instead of reporting an active window it no longer has.
func (s *Sensor) count(f *flow, ipLen int, fromClient bool) {
	if f.winOpen && !s.now.Before(f.winStart.Add(s.cfg.ActiveTimeout)) {
		s.emitFlowEnd(f, event.EndActiveTimeout, s.now)
		s.stats.ActiveTimeouts++
		f.winOpen = false
	}
	f.count(s.now, ipLen, fromClient)
}

func (s *Sensor) flowEvent(t event.Type, f *flow, ts time.Time, dir event.Direction, device string) event.Event {
	return event.Event{
		TS: ts, Type: t, Direction: dir, DeviceMAC: device,
		SrcIP: f.client.Addr(), SrcPort: f.client.Port(), DstIP: f.server.Addr(), DstPort: f.server.Port(),
		Proto: f.proto(),
	}
}

func (s *Sensor) emitFlowEnd(f *flow, reason event.EndReason, ts time.Time) {
	if f.nameSrc == event.NameNone {
		if name, ok := s.names.lookup(f.client.Addr(), f.server.Addr(), ts); ok {
			f.name, f.nameSrc = name, event.NameDNS
		}
	}
	fields := &event.FlowEndFields{EndReason: reason, DstName: f.name, NameSource: f.nameSrc, Midstream: f.midstream,
		TLSVersion: f.tlsVersion, Certificate: f.cert, UserAgent: f.userAgent, App: f.appProto, ContentType: f.contentType,
		WindowEnd: ts, FirstReport: !f.reported}
	f.reported = true
	if f.winOpen {
		fields.BytesOut, fields.BytesIn, fields.Packets = f.bytesOut, f.bytesIn, f.packets
		fields.DurationMS = f.winLast.Sub(f.winStart).Milliseconds()
		fields.WindowEnd = f.winLast
	}
	dir, dev, peer := s.gw.direction(f.clientMAC, f.serverMAC)
	fields.PeerMAC = peer
	if fields.Kind, fields.KindFrom = s.guessKind(f, dir); fields.Kind != "" {
		s.stats.KindGuesses++
	}
	e := s.flowEvent(event.FlowEnd, f, ts, dir, dev)
	e.Fields = fields
	s.emit(e)
}

func (s *Sensor) observeScan(f *flow, dir event.Direction, dev, peer string) {
	ports, hosts, fire := s.scans.observe(f.client.Addr(), f.server, s.now)
	if !fire {
		return
	}
	s.stats.ScanEvents++
	// No proto: the counts mix the initiator's TCP, UDP and other flows.
	s.emit(event.Event{
		TS: s.now, Type: event.ScanSuspected, Direction: dir, DeviceMAC: dev,
		SrcIP:  f.client.Addr(),
		Fields: &event.ScanFields{DistinctPorts: ports, DistinctHosts: hosts, WindowS: int(s.cfg.ScanWindow / time.Second), PeerMAC: peer},
	})
}

// --- DNS and TLS ---

// handleDNS emits dns_query or dns_answer for a DNS message from pktSrc to
// pktDst on flow f. Queries must go to port 53 and answers come from it.
// Only an answer to a query seen on the same flow (same ID) teaches the
// name map, so a host cannot plant names by sending forged answers.
func (s *Sensor) handleDNS(f *flow, payload []byte, pktSrc, pktDst netip.AddrPort) {
	m, err := parseDNS(payload, true, false)
	if err != nil {
		s.stats.DNSErrors++
		return
	}
	f.appProto = event.AppDNS
	dir, dev, peer := s.gw.direction(f.clientMAC, f.serverMAC)
	if !m.response {
		if pktDst.Port() != 53 || m.opcode != 0 {
			s.stats.DNSStray++
			return
		}
		f.addQueryID(m.id)
		for _, q := range m.questions {
			e := s.flowEvent(event.DNSQuery, f, s.now, dir, dev)
			e.Fields = &event.DNSQueryFields{QName: q.name, QType: dnsTypeName(q.qtype), ResolverIP: pktDst.Addr(), PeerMAC: peer}
			s.emit(e)
		}
		return
	}
	if pktSrc.Port() != 53 {
		s.stats.DNSStray++
		return
	}
	solicited := f.hasQueryID(m.id)
	if !solicited {
		s.stats.DNSUnsolicited++
	}
	qname := ""
	if len(m.questions) > 0 {
		qname = m.questions[0].name
	}
	answers := make([]event.DNSRecord, 0, min(len(m.answers), maxDNSAnswers))
	for _, rr := range m.answers {
		rec := event.DNSRecord{Name: rr.name, Type: dnsTypeName(rr.rtype), TTL: rr.ttl, Data: rr.target}
		if rr.addr.IsValid() {
			rec.Data = rr.addr.String()
			if solicited && qname != "" && qname != "." {
				s.names.add(pktDst.Addr(), rr.addr, qname, s.now)
			}
		}
		if len(answers) < maxDNSAnswers {
			answers = append(answers, rec)
		}
	}
	e := s.flowEvent(event.DNSAnswer, f, s.now, dir, dev)
	e.Fields = &event.DNSAnswerFields{QName: qname, Answers: answers, RCode: dnsRCodeName(m.rcode), PeerMAC: peer}
	s.emit(e)
}

func (s *Sensor) handleHello(f *flow, msg []byte) {
	h, err := parseClientHello(msg)
	if err != nil {
		s.stats.TLSErrors++
		return
	}
	s.stats.TLSHellos++
	if h.sni != "" {
		f.name, f.nameSrc = h.sni, event.NameSNI
	}
	dir, dev, peer := s.gw.direction(f.clientMAC, f.serverMAC)
	e := s.flowEvent(event.TLSHello, f, s.now, dir, dev)
	e.Fields = &event.TLSHelloFields{SNI: h.sni, ALPN: h.alpn, JA4: ja4(h), PeerMAC: peer}
	s.emit(e)
	// The server's answer says which version it chose (SPEC section 6).
	if !f.midstream && !f.closed {
		f.appDone, f.waitServer = true, true
	}
}
