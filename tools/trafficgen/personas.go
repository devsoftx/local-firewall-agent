package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// persona is a kind of product, and how it announces itself on a home
// network. The formats are those real devices use (DECISIONS.md D-106), so
// that LFA's device identification has something to read; the names and
// numbers are made up.
type persona struct {
	kind   int    // 0 phone, 1 computer, 2 iot
	host   string // DHCP option 12
	vclass string // DHCP option 60
	prl    []byte // DHCP option 55
	mdns   []announcement
	server string // SSDP SERVER
	syn    stack
	uses   uses // what it streams (media.go)
}

// uses is what a device streams: video, audio, calls.
type uses uint8

const (
	usesVideo uses = 1 << iota
	usesAudio
	usesCalls
	usesAll = usesVideo | usesAudio | usesCalls
)

type announcement struct {
	instance, service string
	txt               []string
}

// stack is how an operating system opens TCP connections.
type stack int

const (
	linux stack = iota
	apple
	windows
)

var (
	optMSS = layers.TCPOption{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{5, 0xb4}}
	optNOP = layers.TCPOption{OptionType: layers.TCPOptionKindNop, OptionLength: 1}
	optWS  = layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}}
	optSOK = layers.TCPOption{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2}
	optTS  = layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: make([]byte, 8)}
	optEOL = layers.TCPOption{OptionType: layers.TCPOptionKindEndList, OptionLength: 1}

	synOptions = map[stack][]layers.TCPOption{
		linux:   {optMSS, optSOK, optTS, optNOP, optWS},
		apple:   {optMSS, optNOP, optWS, optNOP, optNOP, optTS, optSOK, optEOL},
		windows: {optMSS, optNOP, optWS, optNOP, optNOP, optSOK},
	}
	synTTL = map[stack]uint8{linux: 64, apple: 64, windows: 128}
)

// personas are given to the devices in turn. Phones, computers and IoT
// devices alternate, so that any few devices hold all three. Phones and
// computers (but not the Raspberry Pi) watch, listen and call; TVs and
// streaming boxes watch and listen; the speaker listens.
var personas = []persona{
	{kind: 0, host: "Galaxy-S23", vclass: "android-dhcp-14", prl: []byte{1, 3, 6, 15, 26, 28, 51, 58, 59, 43}, syn: linux, uses: usesAll},
	{kind: 1, host: "DESKTOP-AB12CD3", vclass: "MSFT 5.0", prl: []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}, syn: windows, uses: usesAll},
	{kind: 2, host: "Living-Room-TV", syn: linux, uses: usesVideo | usesAudio, server: "SHP, UPnP/1.0, Samsung UPnP SDK/1.0", mdns: []announcement{
		{"Living Room TV", "_airplay._tcp", []string{"manufacturer=Samsung", "model=UNU7090", "fv=p20.0.1", "serialNumber=0000000000"}}}},

	{kind: 0, host: "iPhone", prl: []byte{1, 121, 3, 6, 15, 108, 114, 119, 252}, syn: apple, uses: usesAll},
	{kind: 1, host: "Annas-MacBook-Pro", prl: []byte{1, 121, 3, 6, 15, 108, 114, 119, 252}, syn: apple, uses: usesAll, mdns: []announcement{
		{"Anna's MacBook Pro", "_airplay._tcp", []string{"model=MacBookPro18,3", "osvers=15.2"}}}},
	{kind: 2, host: "Chromecast", vclass: "android-dhcp-12", syn: linux, uses: usesVideo | usesAudio, mdns: []announcement{
		{"Chromecast-Ultra-00112233445566778899aabbccddeeff", "_googlecast._tcp", []string{"id=00112233445566778899aabbccddeeff", "md=Chromecast Ultra", "fn=Bedroom", "ca=4101"}}}},

	{kind: 0, host: "Pixel-8a", vclass: "android-dhcp-15", prl: []byte{1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114, 108}, syn: linux, uses: usesAll},
	{kind: 1, host: "raspberrypi", vclass: "dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:BCM2835", syn: linux},
	{kind: 2, host: "", syn: apple, uses: usesVideo | usesAudio, mdns: []announcement{
		{"Den", "_airplay._tcp", []string{"model=AppleTV6,2", "osvers=17.1", "fv=p20.1"}}}},

	{kind: 0, host: "iPad", prl: []byte{1, 121, 3, 6, 15, 108, 114, 119, 252}, syn: apple, uses: usesAll},
	{kind: 1, host: "LAPTOP-EF45GH6", vclass: "MSFT 5.0", prl: []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}, syn: windows, uses: usesAll},
	{kind: 2, host: "NPI00AA11", vclass: "Mfg=HP;Typ=Printer;Mod=HP LaserJet 400 M401dn;Ser=0000000000;", syn: linux, mdns: []announcement{
		{"HP LaserJet 400 M401dn", "_ipp._tcp", []string{"rp=ipp/print", "ty=HP LaserJet 400 M401dn", "usb_MFG=HP", "note=Office"}}}},

	{kind: 2, host: "SonosZP", syn: linux, uses: usesAudio, server: "Linux UPnP/1.0 Sonos/26.1-76230 (ZPS3)", mdns: []announcement{
		{"Sonos-000000000000@Kitchen", "_sonos._tcp", []string{"hhid=Sonos_0"}}}},
	{kind: 2, host: "shellypro1pm-000000000000", vclass: "udhcp 1.36.1", syn: linux, mdns: []announcement{
		{"shellypro1pm-000000000000", "_shelly._tcp", []string{"gen=2", "app=Pro1PM", "ver=1.7.5"}}}},
	{kind: 2, host: "Philips-hue", syn: linux, server: "Linux/3.14.0 UPnP/1.0 IpBridge/1.17.0", mdns: []announcement{
		{"Philips Hue - 000000", "_hue._tcp", []string{"bridgeid=0000000000000000", "modelid=BSB002"}}}},
	{kind: 2, host: "cam", vclass: "udhcp 1.36.1", prl: []byte{1, 3, 6, 15}, syn: linux}, // says almost nothing
}

// announce sends what the device says about itself: a DHCP request, then
// its mDNS and SSDP announcements. LFA may start after the generator, so
// the devices repeat all of it.
func (g *gen) announce(d *device) error {
	p := d.persona
	if err := g.dhcp(d); err != nil {
		return err
	}
	for _, a := range p.mdns {
		if err := g.mdns(d, a); err != nil {
			return err
		}
	}
	if p.server == "" {
		return nil
	}
	msg := "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nSERVER: " +
		p.server + fmt.Sprintf("\r\nUSN: uuid:00000000-0000-0000-0000-%012x::upnp:rootdevice\r\n\r\n", []byte(d.mac[4:]))
	return g.udp(d.mac, net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}, d.ip, netip.MustParseAddr("239.255.255.250"), 1900, 1900, gopacket.Payload(msg))
}

// dhcp sends the device's DHCP request, broadcast.
func (g *gen) dhcp(d *device) error {
	p := d.persona
	opts := layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)})}
	if p.host != "" {
		opts = append(opts, layers.NewDHCPOption(layers.DHCPOptHostname, []byte(p.host)))
	}
	if p.vclass != "" {
		opts = append(opts, layers.NewDHCPOption(layers.DHCPOptClassID, []byte(p.vclass)))
	}
	if p.prl != nil {
		opts = append(opts, layers.NewDHCPOption(layers.DHCPOptParamsRequest, p.prl))
	}
	msg := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		Xid: g.rng.Uint32(), ClientHWAddr: d.mac, Options: append(opts, layers.NewDHCPOption(layers.DHCPOptEnd, nil))}
	return g.udp(d.mac, layers.EthernetBroadcast, netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255}), 68, 67, msg)
}

// mdns sends one service's announcement: PTR, SRV, TXT and the address.
func (g *gen) mdns(d *device, a announcement) error {
	service, instance := a.service+".local", a.instance+"."+a.service+".local"
	host := strings.ReplaceAll(d.persona.host, " ", "-")
	if host == "" {
		host = "device"
	}
	host += ".local"
	txt := make([][]byte, len(a.txt))
	for i, s := range a.txt {
		txt[i] = []byte(s)
	}
	rr := func(name string, t layers.DNSType) layers.DNSResourceRecord {
		return layers.DNSResourceRecord{Name: []byte(name), Type: t, Class: layers.DNSClassIN, TTL: 120}
	}
	ptr, srv, txts, addr := rr(service, layers.DNSTypePTR), rr(instance, layers.DNSTypeSRV), rr(instance, layers.DNSTypeTXT), rr(host, layers.DNSTypeA)
	ptr.PTR = []byte(instance)
	srv.SRV = layers.DNSSRV{Port: 7000, Name: []byte(host)}
	txts.TXTs = txt
	addr.IP = d.ip.AsSlice()
	return g.udp(d.mac, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}, d.ip, netip.MustParseAddr("224.0.0.251"), 5353, 5353,
		&layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{ptr, srv, txts, addr}})
}

// syn opens a connection the way the device's operating system does. peer
// is the MAC the frame goes to: the router's, or a LAN device's.
func (g *gen) syn(d *device, peer net.HardwareAddr, dst netip.Addr, sport, dport uint16, seq uint32) error {
	s := d.persona.syn
	return g.tcpTTL(d.mac, peer, d.ip, dst, sport, dport, synTTL[s], layers.TCP{SYN: true, Seq: seq, Options: synOptions[s]}, nil)
}
