package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/devsoftx/local-firewall-agent/internal/config"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/intel"
	"github.com/devsoftx/local-firewall-agent/internal/sensor"
)

type fixedResolver []netip.Addr

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

// forgedPcap holds what one LAN device needs to send to make a provider's
// addresses internal: a router advertisement for the prefix v6 is in, and
// a packet with v4 as its source.
func forgedPcap(t *testing.T, v4, v6 netip.Addr) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	add := func(ls ...gopacket.SerializableLayer) {
		sb := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(sb, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
			t.Fatal(err)
		}
		ts = ts.Add(time.Second)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(sb.Bytes()), Length: len(sb.Bytes())}, sb.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	rogue := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	device := net.HardwareAddr{2, 0, 0, 0, 0, 0x67}

	ip6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: net.ParseIP("fe80::66"), DstIP: net.ParseIP("ff02::1")}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeRouterAdvertisement, 0)}
	if err := icmp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	prefix, _ := v6.Prefix(64)
	opt := append([]byte{64, 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0}, prefix.Addr().AsSlice()...)
	add(&layers.Ethernet{SrcMAC: rogue, DstMAC: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, EthernetType: layers.EthernetTypeIPv6}, ip6, icmp,
		&layers.ICMPv6RouterAdvertisement{HopLimit: 64, RouterLifetime: 1800,
			Options: layers.ICMPv6Options{{Type: layers.ICMPv6OptPrefixInfo, Data: opt}}})

	ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: v4.AsSlice(), DstIP: net.IP{192, 168, 1, 1}}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 9}
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatal(err)
	}
	add(&layers.Ethernet{SrcMAC: device, DstMAC: rogue, EthernetType: layers.EthernetTypeIPv4}, ip4, udp)
	return &buf
}

// TestForgedPacketsDoNotStopConnections: a LAN device can make a
// provider's addresses internal with a forged packet or router
// advertisement (D-018). The dialer of the daemon still connects to them
// (SPEC section 9, D-130), and still refuses the home's own networks.
func TestForgedPacketsDoNotStopConnections(t *testing.T) {
	v4, v6 := netip.MustParseAddr("203.0.113.80"), netip.MustParseAddr("2001:db8:feed::80")
	cfg, err := config.Parse([]byte("internal_networks: [192.168.0.0/16, \"2001:db8:1234::/48\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	internal := sensor.NewInternalSet(cfg.InternalPrefixes())
	src := &sensor.Replay{Reader: forgedPcap(t, v4, v6), Config: sensor.ConfigFrom(cfg, nil), IDs: event.NewDeterministicIDs(1),
		Internal: internal, Logger: logger, Clock: event.NewManualClock(time.Time{})}
	out := make(chan event.Event, 64)
	if err := src.Run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{v4, v6} {
		if !internal.Contains(a) {
			t.Fatalf("the forged packets did not make %s internal: this test shows nothing", a)
		}
	}

	dial := func(addrs ...netip.Addr) (dialed string, err error) {
		dc := dialerConfig(cfg, logger)
		dc.Hosts = []intel.Host{{Name: "feed.example"}}
		dc.Resolver = fixedResolver(addrs)
		dc.Synced = func() (bool, error) { return true, nil }
		dc.Connect = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			c, s := net.Pipe()
			s.Close()
			return c, nil
		}
		d, err := intel.NewDialer(dc)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(context.Background(), "tcp", "feed.example:443")
		if err == nil {
			conn.Close()
		}
		return dialed, err
	}
	if got, err := dial(v4, v6); err != nil || got != "203.0.113.80:443" {
		t.Errorf("a provider whose addresses were forged: connected to %q, err %v", got, err)
	}
	for _, a := range []string{"192.168.1.10", "10.255.0.5", "2001:db8:1234::5"} {
		if got, err := dial(netip.MustParseAddr(a)); !errors.Is(err, intel.ErrAddressForbidden) || got != "" {
			t.Errorf("%s: connected to %q, err %v; want ErrAddressForbidden", a, got, err)
		}
	}
}
