package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/devsoftx/local-firewall-agent/internal/alert"
	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

// The traffic history's pages and API (SPEC sections 12 and 13): what each
// device sent and received, and to whom. Every route here reads only, so
// none writes an audit entry. Network-derived strings (remote hosts, media
// types, owners of networks) reach the templates as plain strings, which
// html/template escapes.

// trafficPeriod is one of the spans the pages offer.
type trafficPeriod struct {
	Name  string // as in ?period=
	Label string
	Span  time.Duration
	Step  time.Duration // one point of a chart
}

var trafficPeriods = []trafficPeriod{
	{"1h", "1 hour", time.Hour, 5 * time.Minute},
	{"24h", "24 hours", 24 * time.Hour, 15 * time.Minute},
	{"7d", "7 days", 7 * 24 * time.Hour, time.Hour},
	{"30d", "30 days", 30 * 24 * time.Hour, 6 * time.Hour},
}

const defaultPeriod = "24h"

// maxTrafficHosts bounds a device's remote hosts on a page or in the API.
const maxTrafficHosts = 200

// errBadQuery is a query value the traffic routes refuse (400). Messages
// are fixed: nothing from the request is echoed.
var errBadQuery = errors.New("bad request")

var (
	errBadPeriod = fmt.Errorf("%w: unknown period; use 1h, 24h, 7d or 30d", errBadQuery)
	errBadSort   = fmt.Errorf("%w: unknown sort; use bytes, in, out, connections or last", errBadQuery)
	errBadMAC    = fmt.Errorf("%w: not a MAC address", errBadQuery)
	errBadRemote = fmt.Errorf("%w: a remote host is 1 to 255 bytes of printable text", errBadQuery)
)

// parsePeriod reads a period: "" is the default, anything unknown is an
// error.
func parsePeriod(v string) (trafficPeriod, error) {
	if v == "" {
		v = defaultPeriod
	}
	for _, p := range trafficPeriods {
		if p.Name == v {
			return p, nil
		}
	}
	return trafficPeriod{}, errBadPeriod
}

// trafficSorts are the orders of a device's hosts, as ?sort= names them.
var trafficSorts = []store.TrafficSort{store.SortBytes, store.SortBytesIn, store.SortBytesOut, store.SortConnections, store.SortLastSeen}

// parseSort reads a sort: "" is bytes, anything unknown is an error.
func parseSort(v string) (store.TrafficSort, error) {
	if v == "" {
		return store.SortBytes, nil
	}
	for _, s := range trafficSorts {
		if string(s) == v {
			return s, nil
		}
	}
	return "", errBadSort
}

// validRemote accepts a remote host as the path names it: a host name or
// an address, so 1 to 255 bytes of printable UTF-8.
func validRemote(v string) bool {
	if v == "" || len(v) > 255 || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// trafficWindow is the time a period covers, ending now. From is aligned
// down to the chart's step from the Unix epoch, as the store sums the
// points, so each point covers a whole step. HostsFrom is From down to the
// hour: remote hosts are counted per hour, so their table starts there.
type trafficWindow struct {
	P         trafficPeriod
	From, To  time.Time
	HostsFrom time.Time
}

func (s *Server) trafficWindow(p trafficPeriod) trafficWindow {
	to := s.now().UTC()
	from := alignDown(to.Add(-p.Span), p.Step)
	return trafficWindow{P: p, From: from, To: to, HostsFrom: alignDown(from, time.Hour)}
}

func alignDown(t time.Time, step time.Duration) time.Time {
	ms, st := t.UnixMilli(), step.Milliseconds()
	return time.UnixMilli(ms - ms%st).UTC()
}

func (s *Server) trafficOn() bool { return s.o.Config.Traffic.On() }

// periodLink is one of a page's period choices.
type periodLink struct {
	Label, Href string
	On          bool
}

func periodLinks(cur trafficPeriod, href func(name string) string) []periodLink {
	out := make([]periodLink, len(trafficPeriods))
	for i, p := range trafficPeriods {
		out[i] = periodLink{Label: p.Label, Href: href(p.Name), On: p.Name == cur.Name}
	}
	return out
}

// deviceInfo is what the traffic pages call a device: the owner's label,
// else the name it gives itself (announced, or its host name), which any
// device can claim and the pages show grey; and its class.
type deviceInfo struct {
	Label, Claimed, Class string
	// Known: the inventory keeps the device, so it has a page. The
	// history of others (past max_devices, or gone) is in the API only.
	Known bool
}

func infoOf(d store.Device) deviceInfo {
	i := deviceInfo{Label: d.Label, Class: d.Class, Known: true}
	if i.Label == "" {
		i.Claimed = d.Detected.Name.Value
		if i.Claimed == "" {
			i.Claimed = d.Hostname
		}
	}
	return i
}

// deviceInfos names the known devices by MAC address.
func (s *Server) deviceInfos(ctx context.Context) (map[string]deviceInfo, error) {
	devs, err := s.o.Store.Devices(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]deviceInfo, len(devs))
	for _, d := range devs {
		out[d.MAC] = infoOf(d)
	}
	return out, nil
}

// network looks up the network of an address written as text: nil for one
// that is not public, not an address, or not in the local IP databases.
func (s *Server) network(addr string) *event.Remote {
	a, err := netip.ParseAddr(addr)
	if err != nil || s.o.Inventory == nil {
		return nil
	}
	return s.o.Inventory.Network(a)
}

// networkParts splits a network into the owner with its number, and the
// country, cleaned as on the other pages.
func networkParts(r *event.Remote) (owner, country string) {
	if r == nil {
		return "", ""
	}
	return alert.NetworkLine(&event.Remote{ASN: r.ASN, Owner: r.Owner}), alert.NetworkLine(&event.Remote{Country: r.Country})
}

// kindText says what a kind rests on: only a media type is a statement;
// a name or a flow's shape is a guess.
func kindText(kind, from string) string {
	if kind == "" {
		return ""
	}
	k := strings.ReplaceAll(kind, "_", " ")
	switch event.KindFrom(from) {
	case event.KindFromContentType:
		return k + " (from Content-Type)"
	case event.KindFromName:
		return k + " (guess from name)"
	case event.KindFromShape:
		return k + " (guess from flow shape)"
	}
	return k + " (guess)"
}

// humanBytes writes a count of bytes in decimal units: "1.2 GB".
func humanBytes(n int64) string {
	if n < 1000 && n > -1000 {
		return strconv.FormatInt(n, 10) + " B"
	}
	units := []string{"kB", "MB", "GB", "TB", "PB", "EB"}
	f := float64(n) / 1000
	i := 0
	for (f >= 999.95 || f <= -999.95) && i < len(units)-1 {
		f /= 1000
		i++
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + units[i]
}

func hostHref(remote, period string) string {
	return "/traffic/hosts/" + url.PathEscape(remote) + "?period=" + period
}

// ---- Traffic page ---------------------------------------------------------

type trafficDeviceView struct {
	deviceInfo
	MAC      string
	BytesIn  int64
	BytesOut int64
	Bytes    int64
}

// maxRanked is how many devices the ranking shows.
const maxRanked = 200

// rankedDevices are the devices by bytes over the window, most first.
func (s *Server) rankedDevices(ctx context.Context, w trafficWindow) ([]trafficDeviceView, error) {
	rows, err := s.o.Store.TrafficDevices(ctx, w.From, w.To, maxRanked)
	if err != nil {
		return nil, err
	}
	infos, err := s.deviceInfos(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]trafficDeviceView, len(rows))
	for i, t := range rows {
		out[i] = trafficDeviceView{deviceInfo: infos[t.DeviceMAC], MAC: t.DeviceMAC, BytesIn: t.BytesIn, BytesOut: t.BytesOut,
			Bytes: t.BytesIn + t.BytesOut}
	}
	return out, nil
}

func (s *Server) trafficPage(w http.ResponseWriter, r *http.Request) {
	p, err := parsePeriod(r.URL.Query().Get("period"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	win := s.trafficWindow(p)
	data := map[string]any{"On": s.trafficOn(), "W": win,
		"Periods":  periodLinks(p, func(n string) string { return "/traffic?period=" + n }),
		"ChartURL": "/api/v1/traffic/series?period=" + p.Name}
	if s.trafficOn() {
		devs, err := s.rankedDevices(r.Context(), win)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		data["Devices"] = devs
	}
	s.render(w, r, http.StatusOK, "traffic", page{Title: "Traffic", Nav: "traffic", Data: data})
}

// ---- A device's traffic ---------------------------------------------------

type trafficHostView struct {
	store.TrafficHost
	Other    bool   // the row of the hosts past the bounds
	Href     string // the host's page
	Peer     deviceInfo
	Network  string // owner and number, from the local IP databases
	Country  string
	Service  string // "tcp/443"
	KindText string
	TLS      string
	Bytes    int64
}

func (s *Server) hostViews(hosts []store.TrafficHost, infos map[string]deviceInfo, period string) []trafficHostView {
	out := make([]trafficHostView, len(hosts))
	for i, h := range hosts {
		v := trafficHostView{TrafficHost: h, Other: h.Remote == "", Bytes: h.BytesIn + h.BytesOut,
			KindText: kindText(h.Kind, h.KindFrom), TLS: alert.TLSName(event.TLSVersion(h.TLSVersion))}
		if !v.Other {
			v.Href = hostHref(h.Remote, period)
			v.Service = h.Proto
			if h.Port != 0 {
				v.Service += "/" + strconv.Itoa(int(h.Port))
			}
		}
		if h.PeerMAC != "" {
			v.Peer = infos[h.PeerMAC]
		}
		v.Network, v.Country = networkParts(s.network(h.RemoteIP))
		out[i] = v
	}
	return out
}

// deviceTraffic is the Traffic section of a device's page.
type deviceTraffic struct {
	On        bool
	W         trafficWindow
	Periods   []periodLink
	Sort      string
	SortLinks map[string]string
	Hosts     []trafficHostView
	Truncated bool
	ChartURL  string
}

func (s *Server) deviceTraffic(ctx context.Context, mac string, p trafficPeriod, sort store.TrafficSort) (deviceTraffic, error) {
	base := "/devices/" + url.PathEscape(mac)
	href := func(period string, sort store.TrafficSort) string {
		h := base + "?traffic=" + period
		if sort != store.SortBytes {
			h += "&sort=" + string(sort)
		}
		return h + "#traffic"
	}
	t := deviceTraffic{On: s.trafficOn(), W: s.trafficWindow(p), Sort: string(sort), SortLinks: map[string]string{},
		Periods:  periodLinks(p, func(n string) string { return href(n, sort) }),
		ChartURL: "/api/v1/traffic/devices/" + url.PathEscape(mac) + "/series?period=" + p.Name}
	for _, so := range trafficSorts {
		t.SortLinks[string(so)] = href(p.Name, so)
	}
	if !t.On {
		return t, nil
	}
	hosts, err := s.o.Store.TrafficHosts(ctx, mac, t.W.HostsFrom, t.W.To, sort, maxTrafficHosts)
	if err != nil {
		return t, err
	}
	infos, err := s.deviceInfos(ctx)
	if err != nil {
		return t, err
	}
	t.Hosts, t.Truncated = s.hostViews(hosts, infos, p.Name), len(hosts) == maxTrafficHosts
	return t, nil
}

// ---- A remote host's devices ----------------------------------------------

type hostDeviceView struct {
	store.TrafficHost
	deviceInfo
	Bytes int64
}

func (s *Server) hostDevices(ctx context.Context, remote string, w trafficWindow) ([]hostDeviceView, error) {
	rows, err := s.o.Store.TrafficHostDevices(ctx, remote, w.HostsFrom, w.To)
	if err != nil {
		return nil, err
	}
	infos, err := s.deviceInfos(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]hostDeviceView, len(rows))
	for i, h := range rows {
		out[i] = hostDeviceView{TrafficHost: h, deviceInfo: infos[h.DeviceMAC], Bytes: h.BytesIn + h.BytesOut}
	}
	return out, nil
}

// hostQuery reads a host route's remote host and period.
func hostQuery(r *http.Request) (string, trafficPeriod, error) {
	remote := r.PathValue("remote")
	if !validRemote(remote) {
		return "", trafficPeriod{}, errBadRemote
	}
	p, err := parsePeriod(r.URL.Query().Get("period"))
	return remote, p, err
}

func (s *Server) trafficHostPage(w http.ResponseWriter, r *http.Request) {
	remote, p, err := hostQuery(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	win := s.trafficWindow(p)
	network, country := networkParts(s.network(remote))
	data := map[string]any{"On": s.trafficOn(), "W": win, "Remote": remote, "Network": network, "Country": country,
		"Periods": periodLinks(p, func(n string) string { return hostHref(remote, n) })}
	if s.trafficOn() {
		devs, err := s.hostDevices(r.Context(), remote, win)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		data["Devices"] = devs
	}
	s.render(w, r, http.StatusOK, "traffic_host", page{Title: "Host " + remote, Nav: "traffic", Data: data})
}

// ---- API ------------------------------------------------------------------

// apiTrafficDevice is a device's bytes over a period. Label is the
// owner's; Name is what the device calls itself, when it has no label.
type apiTrafficDevice struct {
	MAC      string `json:"mac"`
	Label    string `json:"label,omitempty"`
	Name     string `json:"name,omitempty"`
	Class    string `json:"class,omitempty"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

func (s *Server) apiTraffic(w http.ResponseWriter, r *http.Request) {
	p, err := parsePeriod(r.URL.Query().Get("period"))
	if err != nil {
		apiError(w, err)
		return
	}
	win := s.trafficWindow(p)
	devs, err := s.rankedDevices(r.Context(), win)
	if err != nil {
		apiError(w, err)
		return
	}
	out := make([]apiTrafficDevice, len(devs))
	for i, d := range devs {
		out[i] = apiTrafficDevice{MAC: d.MAC, Label: d.Label, Name: d.Claimed, Class: d.Class, BytesIn: d.BytesIn, BytesOut: d.BytesOut}
	}
	writeJSON(w, http.StatusOK, map[string]any{"period": p.Name, "from": win.From, "to": win.To, "enabled": s.trafficOn(),
		"devices": out})
}

// apiTrafficHost is one of a device's remote hosts over a period. The
// other row (Other) sums the hosts past the bounds of SPEC section 12.
type apiTrafficHost struct {
	Remote      string        `json:"remote"`
	Other       bool          `json:"other,omitempty"`
	Direction   string        `json:"direction,omitempty"`
	Proto       string        `json:"proto,omitempty"`
	Port        uint16        `json:"port,omitempty"`
	PeerMAC     string        `json:"peer_mac,omitempty"`
	RemoteIP    string        `json:"remote_ip,omitempty"`
	Network     *event.Remote `json:"network,omitempty"`
	App         string        `json:"app,omitempty"`
	ContentType string        `json:"content_type,omitempty"`
	Kind        string        `json:"kind,omitempty"` // a guess, unless kind_from is content_type
	KindFrom    string        `json:"kind_from,omitempty"`
	TLSVersion  string        `json:"tls_version,omitempty"`
	BytesIn     int64         `json:"bytes_in"`
	BytesOut    int64         `json:"bytes_out"`
	Connections int64         `json:"connections"`
	FirstSeen   time.Time     `json:"first_seen"`
	LastSeen    time.Time     `json:"last_seen"`
}

// apiMAC reads the {mac} of an API path.
func apiMAC(r *http.Request) (string, error) {
	mac := strings.ToLower(r.PathValue("mac"))
	if !macRE.MatchString(mac) {
		return "", errBadMAC
	}
	return mac, nil
}

func (s *Server) apiTrafficDeviceHosts(w http.ResponseWriter, r *http.Request) {
	mac, err := apiMAC(r)
	p, err2 := parsePeriod(r.URL.Query().Get("period"))
	sort, err3 := parseSort(r.URL.Query().Get("sort"))
	if err := errors.Join(err, err2, err3); err != nil {
		apiError(w, err)
		return
	}
	win := s.trafficWindow(p)
	hosts, err := s.o.Store.TrafficHosts(r.Context(), mac, win.HostsFrom, win.To, sort, maxTrafficHosts)
	if err != nil {
		apiError(w, err)
		return
	}
	out := make([]apiTrafficHost, len(hosts))
	for i, h := range hosts {
		out[i] = apiTrafficHost{Remote: h.Remote, Other: h.Remote == "", Direction: h.Direction, Proto: h.Proto, Port: h.Port,
			PeerMAC: h.PeerMAC, RemoteIP: h.RemoteIP, Network: s.network(h.RemoteIP), App: h.App, ContentType: h.ContentType,
			Kind: h.Kind, KindFrom: h.KindFrom, TLSVersion: h.TLSVersion, BytesIn: h.BytesIn, BytesOut: h.BytesOut,
			Connections: h.Connections, FirstSeen: h.FirstSeen, LastSeen: h.LastSeen}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_mac": mac, "period": p.Name, "sort": sort, "from": win.HostsFrom,
		"to": win.To, "enabled": s.trafficOn(), "limit": maxTrafficHosts, "hosts": out})
}

// apiSeries is a chart: each step's start, and the average bit rates in
// and out over it. Steps without traffic are zero.
type apiSeries struct {
	Period  string    `json:"period"`
	Device  string    `json:"device_mac,omitempty"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Step    int64     `json:"step_seconds"`
	Enabled bool      `json:"enabled"`
	Buckets []int64   `json:"buckets"` // Unix seconds
	In      []float64 `json:"in_bps"`  // bits per second received
	Out     []float64 `json:"out_bps"` // bits per second sent
}

func (s *Server) series(ctx context.Context, mac string, win trafficWindow) (apiSeries, error) {
	rows, err := s.o.Store.TrafficSeries(ctx, mac, win.From, win.To, win.P.Step)
	if err != nil {
		return apiSeries{}, err
	}
	n := int((win.To.Sub(win.From) + win.P.Step - 1) / win.P.Step)
	out := apiSeries{Period: win.P.Name, Device: mac, From: win.From, To: win.To, Step: int64(win.P.Step / time.Second),
		Enabled: s.trafficOn(), Buckets: make([]int64, n), In: make([]float64, n), Out: make([]float64, n)}
	for i := range n {
		out.Buckets[i] = win.From.Add(time.Duration(i) * win.P.Step).Unix()
	}
	sec := win.P.Step.Seconds()
	for _, t := range rows {
		i := int(t.Bucket.Sub(win.From) / win.P.Step)
		if t.Bucket.Before(win.From) || i >= n {
			continue
		}
		out.In[i] += float64(t.BytesIn) * 8 / sec
		out.Out[i] += float64(t.BytesOut) * 8 / sec
	}
	return out, nil
}

func (s *Server) apiTrafficSeries(w http.ResponseWriter, r *http.Request) {
	mac := ""
	var err error
	if r.PathValue("mac") != "" {
		if mac, err = apiMAC(r); err != nil {
			apiError(w, err)
			return
		}
	}
	p, err := parsePeriod(r.URL.Query().Get("period"))
	if err != nil {
		apiError(w, err)
		return
	}
	out, err := s.series(r.Context(), mac, s.trafficWindow(p))
	if err != nil {
		apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// apiHostDevice is a device that talked to a remote host over a period.
type apiHostDevice struct {
	MAC         string    `json:"mac"`
	Label       string    `json:"label,omitempty"`
	Name        string    `json:"name,omitempty"`
	Class       string    `json:"class,omitempty"`
	Direction   string    `json:"direction"`
	BytesIn     int64     `json:"bytes_in"`
	BytesOut    int64     `json:"bytes_out"`
	Connections int64     `json:"connections"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

func (s *Server) apiTrafficHost(w http.ResponseWriter, r *http.Request) {
	remote, p, err := hostQuery(r)
	if err != nil {
		apiError(w, err)
		return
	}
	win := s.trafficWindow(p)
	devs, err := s.hostDevices(r.Context(), remote, win)
	if err != nil {
		apiError(w, err)
		return
	}
	out := make([]apiHostDevice, len(devs))
	for i, d := range devs {
		out[i] = apiHostDevice{MAC: d.DeviceMAC, Label: d.Label, Name: d.Claimed, Class: d.Class, Direction: d.Direction, BytesIn: d.BytesIn,
			BytesOut: d.BytesOut, Connections: d.Connections, FirstSeen: d.FirstSeen, LastSeen: d.LastSeen}
	}
	writeJSON(w, http.StatusOK, map[string]any{"remote": remote, "network": s.network(remote), "period": p.Name,
		"from": win.HostsFrom, "to": win.To, "enabled": s.trafficOn(), "devices": out})
}
