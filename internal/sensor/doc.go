// Package sensor turns Ethernet frames, captured live or replayed from a
// pcap, into events (SPEC section 6).
//
// The Sensor type is a single-goroutine state machine: frame decoding up to
// L4 with gopacket, the Pi's own traffic dropped, gateway MACs learned from
// DHCP, ARP and router advertisements, direction from those MACs, a bounded
// flow table with idle and active timeouts, and this package's own parsers
// for DNS, TLS ClientHello (SNI, ALPN, JA4), DHCP, ARP, mDNS and SSDP.
// Replay and Live wrap it as event.EventSource implementations. Every
// structure that grows with traffic is bounded.
package sensor
