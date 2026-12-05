package web

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/event"
	"github.com/devsoftx/local-firewall-agent/internal/inventory"
	"github.com/devsoftx/local-firewall-agent/internal/store"
)

const tv = "02:00:00:00:00:02"

// stranger has traffic but is not in the inventory (past max_devices, or
// gone): it has no page to link to.
const stranger = "02:00:00:00:00:77"

// evilHost is a remote host as hostile as the network can make one.
const evilHost = `<script>alert(1)</script>`

// camName is the name the camera gives itself.
const camName = "Kitchen <cam>"

// camLink is how the pages link the camera: by the name it claims, grey.
const camLink = `<a href="/devices/` + cam + `"><span class="muted">Kitchen &lt;cam&gt;</span></a>`

// trafficHarness is a harness with two devices, the TV labelled by its
// owner, and an hour of traffic history: now is 12:30, the rows are of the
// hour from 12:00, and one older row is of 09:00.
func trafficHarness(t *testing.T) (*harness, *client) {
	t.Helper()
	h := newHarness(t)
	h.addUser()
	h.addDevice(cam)
	h.addDevice(tv)
	ctx := context.Background()
	label := "Living room TV"
	if _, err := h.inv.Edit(ctx, inventory.DeviceEdit{MAC: tv, Label: &label}); err != nil {
		t.Fatal(err)
	}
	// The camera names itself. An edit writes the device with what it
	// announced, once the inventory has taken the announcement.
	h.invIn <- event.Event{TS: h.clock.Now(), Type: event.DeviceSeen, Direction: event.Unknown, DeviceMAC: cam,
		Fields: &event.DeviceSeenFields{Source: event.SourceMDNS, Details: event.DeviceDetails{Announced: []event.Announcement{{
			Service: "_airplay._tcp", FriendlyName: camName}}}}}
	for i := 0; ; i++ {
		model := strconv.Itoa(i)
		if _, err := h.inv.Edit(ctx, inventory.DeviceEdit{MAC: cam, Model: &model}); err != nil {
			t.Fatal(err)
		}
		d, _, _ := h.st.Device(ctx, tv)
		dc, _, _ := h.st.Device(ctx, cam)
		if d.Label == label && dc.Detected.Name.Value == camName {
			break
		}
		if i == 500 {
			t.Fatalf("the devices never reached the store: %+v %+v", d, dc)
		}
		time.Sleep(2 * time.Millisecond)
	}
	h.clock.Advance(30 * time.Minute)
	hour := t0
	at := func(m int) time.Time { return hour.Add(time.Duration(m) * time.Minute) }
	hosts := []store.TrafficHost{
		{Hour: hour, DeviceMAC: tv, Direction: "egress", Remote: "video.example.com", Proto: "tcp", Port: 443, RemoteIP: "198.51.100.7",
			App: "tls", Kind: "video", KindFrom: "shape", TLSVersion: "tls1.3", BytesIn: 1_234_000_000, BytesOut: 5_000_000, Connections: 3,
			FirstSeen: at(1), LastSeen: at(20)},
		{Hour: hour, DeviceMAC: tv, Direction: "egress", Remote: "media.example.org", Proto: "tcp", Port: 80, RemoteIP: "203.0.113.9",
			App: "http", ContentType: "video/mp4", Kind: "video", KindFrom: "content_type", BytesIn: 2_000_000, BytesOut: 10_000, Connections: 9,
			FirstSeen: at(2), LastSeen: at(25)},
		{Hour: hour, DeviceMAC: tv, Direction: "egress", Remote: "cdn.example.net", Proto: "udp", Port: 443, RemoteIP: "2001:db8::5",
			App: "quic", Kind: "audio", KindFrom: "name", BytesIn: 50_000, BytesOut: 400, Connections: 1, FirstSeen: at(3), LastSeen: at(4)},
		{Hour: hour, DeviceMAC: tv, Direction: "lateral", Remote: "192.0.2.10", Proto: "tcp", Port: 8009, PeerMAC: cam, RemoteIP: "192.0.2.10",
			App: "tls", BytesIn: 3_000, BytesOut: 4_000, Connections: 2, FirstSeen: at(5), LastSeen: at(6)},
		{Hour: hour, DeviceMAC: tv, BytesIn: 7_000, FirstSeen: at(7), LastSeen: at(8)},
		{Hour: hour.Add(-3 * time.Hour), DeviceMAC: tv, Direction: "egress", Remote: "old.example.com", Proto: "tcp", Port: 443,
			BytesIn: 60, BytesOut: 40, Connections: 1, FirstSeen: at(-180), LastSeen: at(-179)},
		{Hour: hour, DeviceMAC: cam, Direction: "egress", Remote: evilHost, Proto: "tcp", Port: 443, RemoteIP: "203.0.113.200",
			App: "tls", BytesIn: 2_000, BytesOut: 1_000, Connections: 1, FirstSeen: at(9), LastSeen: at(10)},
		{Hour: hour, DeviceMAC: cam, Direction: "lateral", Remote: "192.0.2.20", Proto: "tcp", Port: 8009, PeerMAC: tv, RemoteIP: "192.0.2.20",
			BytesIn: 4_000, BytesOut: 3_000, Connections: 2, FirstSeen: at(5), LastSeen: at(6)},
	}
	totals := []store.TrafficTotal{
		{Bucket: at(5), DeviceMAC: tv, BytesIn: 1_200_000_000, BytesOut: 5_000_000},
		{Bucket: at(5), DeviceMAC: stranger, BytesIn: 10, BytesOut: 10},
		{Bucket: at(-180), DeviceMAC: tv, BytesIn: 60, BytesOut: 40},
		{Bucket: at(10), DeviceMAC: cam, BytesIn: 6_000, BytesOut: 4_000},
	}
	if !h.st.AddTraffic(hosts, totals) {
		t.Fatal("the traffic write was dropped")
	}
	if err := h.st.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	c := h.client("192.0.2.85")
	c.login(owner, password)
	return h, c
}

// has checks a page's status and that its body holds each string.
func has(t *testing.T, c *client, path string, code int, want ...string) string {
	t.Helper()
	rec := c.get(path)
	body := rec.Body.String()
	if rec.Code != code {
		t.Errorf("%s: %d, want %d: %.300s", path, rec.Code, code, body)
	}
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("%s lacks %q", path, w)
		}
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, camName) {
		t.Errorf("%s: network text unescaped", path)
	}
	return body
}

// before reports whether a comes before b in body, both present.
func before(body, a, b string) bool {
	i, j := strings.Index(body, a), strings.Index(body, b)
	return i >= 0 && j >= 0 && i < j
}

// TestTrafficPage: devices ranked by bytes over a period, named as the
// owner named them, in readable units, with the chart's API URL (SPEC
// section 13, M11).
func TestTrafficPage(t *testing.T) {
	h, c := trafficHarness(t)
	audits := len(h.audit())
	body := has(t, c, "/traffic", http.StatusOK, `<a href="/traffic"`, "Living room TV", "1.2 GB", "5.0 MB", "1.2 GB",
		`data-traffic="/api/v1/traffic/series?period=24h"`, `aria-current="page">24 hours`, "6.0 kB", "4.0 kB", "10.0 kB")
	if !before(body, `href="/devices/`+tv+`"`, camLink+` <code class="muted">`+cam+`</code>`) {
		t.Error("the TV, which sent and received the most, is not first")
	}
	if !strings.Contains(body, "<td><code>"+stranger+"</code>") || strings.Contains(body, `href="/devices/`+stranger) {
		t.Error("a device the inventory does not keep is linked to a page it does not have")
	}
	if !strings.Contains(body, `title="1200000060 bytes"`) {
		t.Error("the exact count is not given")
	}
	has(t, c, "/traffic?period=1h", http.StatusOK, `aria-current="page">1 hour`, `data-traffic="/api/v1/traffic/series?period=1h"`, "Living room TV")
	has(t, c, "/traffic?period=", http.StatusOK, `aria-current="page">24 hours`)
	for _, p := range []string{"7d", "30d"} {
		has(t, c, "/traffic?period="+p, http.StatusOK, "Living room TV")
	}
	for _, bad := range []string{"2d", "24H", "1h;", "<b>"} {
		if rec := c.get("/traffic?period=" + url.QueryEscape(bad)); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "<b>") {
			t.Errorf("period %q: %d %s", bad, rec.Code, rec.Body)
		}
	}
	if n := len(h.audit()); n != audits {
		t.Errorf("reading the traffic pages wrote %d audit entries", n-audits)
	}
}

// TestDeviceTraffic: a device's page has its traffic: period links, the
// chart, and its remote hosts with their networks, what they carried and
// what a kind rests on; the hosts sort by the column headers.
func TestDeviceTraffic(t *testing.T) {
	h, c := trafficHarness(t)
	audits := len(h.audit())
	page := "/devices/" + tv
	body := has(t, c, page, http.StatusOK,
		`<h2 id="traffic">Traffic</h2>`, `data-traffic="/api/v1/traffic/devices/`+tv+`/series?period=24h"`,
		`href="/devices/`+tv+`?traffic=1h#traffic"`, `href="/devices/`+tv+`?traffic=24h&amp;sort=connections#traffic"`,
		`<a href="/traffic/hosts/video.example.com?period=24h">video.example.com</a>`,
		"Example Cloud, Inc. (AS64497)", "<td>US</td>", "Example Hosting (AS64498)", "<td>DE</td>", "Example Networks (AS64496)", "<td>NL</td>",
		"tcp/443", "udp/443", "tcp/8009", "<td>tls</td>", "<td>quic</td>", "video/mp4", "TLS 1.3",
		"video (guess from flow shape)", "video (from Content-Type)", "audio (guess from name)",
		camLink, "Other hosts", "old.example.com",
		"1.2 GB", "5.0 MB", "2.0 MB", "HTTPS hides paths", "Kinds are guesses",
		`<th class="num" aria-sort="descending"><a href="/devices/`+tv+`?traffic=24h#traffic">Total</a>`)
	if !before(body, "video.example.com", "media.example.org") || !before(body, "media.example.org", "cdn.example.net") {
		t.Error("the hosts are not by bytes")
	}
	// The lateral peer has no network: its address is the home's.
	if i := strings.Index(body, "192.0.2.10"); i < 0 || strings.Contains(body[i:i+400], "AS6") {
		t.Error("a home address shows a network")
	}
	// The other row has no link, direction or protocol.
	if i := strings.Index(body, "Other hosts"); i < 0 || !strings.HasPrefix(body[i:], "Other hosts</td><td></td><td></td>\n<td></td><td></td><td></td>") {
		t.Errorf("the other row: %.200s", body[i:])
	}

	body = has(t, c, page+"?sort=connections", http.StatusOK, `aria-sort="descending"><a href="/devices/`+tv+`?traffic=24h&amp;sort=connections#traffic">Connections`)
	if !before(body, "media.example.org", "video.example.com") {
		t.Error("the hosts are not by connections")
	}
	body = has(t, c, page+"?sort=last&traffic=1h", http.StatusOK, `aria-current="page">1 hour`, `href="/devices/`+tv+`?traffic=7d&amp;sort=last#traffic"`)
	if !before(body, "media.example.org", "video.example.com") || strings.Contains(body, "old.example.com") {
		t.Error("the last hour, by last seen")
	}
	if !before(has(t, c, page+"?sort=out", http.StatusOK), "video.example.com", "media.example.org") {
		t.Error("by bytes out")
	}
	has(t, c, page+"?sort=in&traffic=", http.StatusOK, `aria-current="page">24 hours`)
	// The other device sees the TV as its lateral peer, by its label, and
	// the hostile host escaped, linked by its escaped name.
	has(t, c, "/devices/"+cam, http.StatusOK, `<a href="/devices/`+tv+`">Living room TV</a>`,
		"&lt;script&gt;alert(1)&lt;/script&gt;", `href="/traffic/hosts/%3Cscript%3Ealert%281%29%3C%2Fscript%3E?period=24h"`,
		"Example Telecom (AS64499)")
	for _, q := range []string{"?traffic=2d", "?sort=size", "?sort=bytes%3Bdrop", "?traffic=1h&sort=Bytes"} {
		if rec := c.get(page + q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, rec.Code)
		}
	}
	if n := len(h.audit()); n != audits {
		t.Errorf("reading a device's traffic wrote %d audit entries", n-audits)
	}
}

// TestTrafficHostPage: the devices that talked to a remote host; the path
// value is checked, and shown escaped.
func TestTrafficHostPage(t *testing.T) {
	_, c := trafficHarness(t)
	has(t, c, "/traffic/hosts/video.example.com", http.StatusOK, "<code>video.example.com</code>",
		`<a href="/devices/`+tv+`">Living room TV</a>`, "<td>egress</td>", "1.2 GB", "5.0 MB", "<td class=\"num\">3</td>",
		`href="/traffic/hosts/video.example.com?period=7d"`)
	has(t, c, "/traffic/hosts/198.51.100.7?period=1h", http.StatusOK, "Example Cloud, Inc. (AS64497), US", "No device talked to this host")
	has(t, c, "/traffic/hosts/"+url.PathEscape(evilHost), http.StatusOK, "<code>&lt;script&gt;alert(1)&lt;/script&gt;</code>",
		camLink, "2.0 kB")
	// A lateral host: the camera's address, from the TV's side.
	has(t, c, "/traffic/hosts/192.0.2.10", http.StatusOK, "Living room TV", "<td>lateral</td>")
	for _, bad := range []string{"%01x", "a%0Ab", "%ff", strings.Repeat("a", 256), "video.example.com?period=2d"} {
		if rec := c.get("/traffic/hosts/" + bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, rec.Code)
		}
	}
	has(t, c, "/traffic/hosts/"+strings.Repeat("a", 255), http.StatusOK)
}

// TestTrafficOff: with traffic.enabled false, the pages say so plainly
// instead of showing empty tables, and the API says so too.
func TestTrafficOff(t *testing.T) {
	h, c := trafficHarness(t)
	off := false
	h.s.o.Config.Traffic.Enabled = &off
	const msg = "<code>traffic.enabled</code> is false"
	for _, path := range []string{"/traffic", "/devices/" + tv, "/traffic/hosts/video.example.com"} {
		body := has(t, c, path, http.StatusOK, msg)
		if strings.Contains(body, "data-traffic") || strings.Contains(body, "No traffic counted") || strings.Contains(body, "1.2 GB") {
			t.Errorf("%s shows a traffic table or chart", path)
		}
	}
	var v struct {
		Enabled *bool `json:"enabled"`
	}
	for _, api := range []string{"traffic", "traffic/series", "traffic/devices/" + tv, "traffic/devices/" + tv + "/series", "traffic/hosts/x.example"} {
		if err := json.Unmarshal(c.get("/api/v1/"+api).Body.Bytes(), &v); err != nil || v.Enabled == nil || *v.Enabled {
			t.Errorf("api %s: enabled %v %v", api, v.Enabled, err)
		}
	}
}

func getJSON(t *testing.T, c *client, path string, v any) {
	t.Helper()
	rec := c.get(path)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// TestTrafficAPI: the read-only JSON API of the traffic history: devices
// ranked, a device's hosts, the charts' points as average bit rates over
// each step, and a host's devices.
func TestTrafficAPI(t *testing.T) {
	h, c := trafficHarness(t)
	audits := len(h.audit())
	now := t0.Add(30 * time.Minute)

	var ranked struct {
		Period  string    `json:"period"`
		From    time.Time `json:"from"`
		To      time.Time `json:"to"`
		Enabled bool      `json:"enabled"`
		Devices []struct {
			MAC      string `json:"mac"`
			Label    string `json:"label"`
			Name     string `json:"name"`
			BytesIn  int64  `json:"bytes_in"`
			BytesOut int64  `json:"bytes_out"`
		} `json:"devices"`
	}
	getJSON(t, c, "/api/v1/traffic", &ranked)
	if ranked.Period != "24h" || !ranked.To.Equal(now) || !ranked.From.Equal(now.Add(-24*time.Hour)) || !ranked.Enabled || len(ranked.Devices) != 3 || ranked.Devices[2].MAC != stranger ||
		ranked.Devices[0].MAC != tv || ranked.Devices[0].Label != "Living room TV" || ranked.Devices[0].Name != "" || ranked.Devices[0].BytesIn != 1_200_000_060 ||
		ranked.Devices[1].MAC != cam || ranked.Devices[1].Label != "" || ranked.Devices[1].Name != camName || ranked.Devices[1].BytesOut != 4_000 {
		t.Errorf("ranked: %+v", ranked)
	}

	type host struct {
		Remote    string `json:"remote"`
		Other     bool   `json:"other"`
		Direction string `json:"direction"`
		Port      uint16 `json:"port"`
		PeerMAC   string `json:"peer_mac"`
		Network   *struct {
			ASN     uint32 `json:"asn"`
			Owner   string `json:"owner"`
			Country string `json:"country"`
		} `json:"network"`
		Kind        string `json:"kind"`
		KindFrom    string `json:"kind_from"`
		BytesIn     int64  `json:"bytes_in"`
		Connections int64  `json:"connections"`
	}
	var hosts struct {
		Device string    `json:"device_mac"`
		Sort   string    `json:"sort"`
		From   time.Time `json:"from"`
		Hosts  []host    `json:"hosts"`
	}
	getJSON(t, c, "/api/v1/traffic/devices/"+strings.ToUpper(tv)+"?sort=connections&period=1h", &hosts)
	if hosts.Device != tv || hosts.Sort != "connections" || !hosts.From.Equal(t0.Add(-time.Hour)) || len(hosts.Hosts) != 5 {
		t.Fatalf("hosts: %+v", hosts)
	}
	if m := hosts.Hosts[0]; m.Remote != "media.example.org" || m.Connections != 9 || m.Network == nil || m.Network.ASN != 64498 ||
		m.Network.Country != "DE" || m.Kind != "video" || m.KindFrom != "content_type" {
		t.Errorf("first host by connections: %+v", m)
	}
	for _, x := range hosts.Hosts {
		switch x.Remote {
		case "":
			if !x.Other || x.BytesIn != 7_000 || x.Direction != "" {
				t.Errorf("other row: %+v", x)
			}
		case "192.0.2.10":
			if x.PeerMAC != cam || x.Network != nil || x.Direction != "lateral" {
				t.Errorf("lateral row: %+v", x)
			}
		}
	}

	type series struct {
		Period string    `json:"period"`
		Device string    `json:"device_mac"`
		Step   int64     `json:"step_seconds"`
		From   time.Time `json:"from"`
		Times  []int64   `json:"buckets"`
		In     []float64 `json:"in_bps"`
		Out    []float64 `json:"out_bps"`
	}
	var s series
	getJSON(t, c, "/api/v1/traffic/devices/"+tv+"/series?period=1h", &s)
	if s.Device != tv || s.Step != 300 || len(s.Times) != 12 || len(s.In) != 12 || len(s.Out) != 12 || s.Times[0] != now.Add(-time.Hour).Unix() ||
		s.Times[7] != t0.Add(5*time.Minute).Unix() || s.In[7] != 1_200_000_000*8/300.0 || s.Out[7] != 5_000_000*8/300.0 || s.In[6] != 0 {
		t.Errorf("a device's series: %+v", s)
	}
	for _, tc := range []struct {
		period string
		step   int64
		points int
	}{{"24h", 900, 96}, {"7d", 3600, 169}, {"30d", 21600, 121}} { // from now back, aligned down to the step
		var all series
		getJSON(t, c, "/api/v1/traffic/series?period="+tc.period, &all)
		var in, out float64
		for i := range all.In {
			in += all.In[i] * float64(all.Step) / 8
			out += all.Out[i] * float64(all.Step) / 8
		}
		if all.Device != "" || all.Step != tc.step || len(all.Times) != tc.points || math.Abs(in-1_200_006_070) > 1e-3 || math.Abs(out-5_004_050) > 1e-3 {
			t.Errorf("%s: step %d, %d points, %.0f in, %.0f out", tc.period, all.Step, len(all.Times), in, out)
		}
		for i := 1; i < len(all.Times); i++ {
			if all.Times[i]-all.Times[i-1] != tc.step || all.Times[0]%tc.step != 0 {
				t.Fatalf("%s: buckets %v", tc.period, all.Times)
			}
		}
	}

	var byHost struct {
		Remote  string `json:"remote"`
		Network *struct {
			ASN uint32 `json:"asn"`
		} `json:"network"`
		Devices []struct {
			MAC         string `json:"mac"`
			Name        string `json:"name"`
			Direction   string `json:"direction"`
			BytesIn     int64  `json:"bytes_in"`
			Connections int64  `json:"connections"`
		} `json:"devices"`
	}
	getJSON(t, c, "/api/v1/traffic/hosts/"+url.PathEscape(evilHost)+"?period=7d", &byHost)
	if byHost.Remote != evilHost || byHost.Network != nil || len(byHost.Devices) != 1 || byHost.Devices[0].MAC != cam ||
		byHost.Devices[0].Name != camName || byHost.Devices[0].BytesIn != 2_000 {
		t.Errorf("a host's devices: %+v", byHost)
	}
	getJSON(t, c, "/api/v1/traffic/hosts/198.51.100.7", &byHost)
	if byHost.Network == nil || byHost.Network.ASN != 64497 || len(byHost.Devices) != 0 {
		t.Errorf("an address: %+v", byHost)
	}

	for _, bad := range []string{"traffic?period=2d", "traffic/series?period=1d", "traffic/devices/nope", "traffic/devices/" + tv + "?sort=size",
		"traffic/devices/" + tv + "?period=x", "traffic/devices/" + tv + "/series?period=60m", "traffic/devices/02:00:00:00:00/series",
		"traffic/hosts/%01", "traffic/hosts/x.example?period=1"} {
		rec := c.get("/api/v1/" + bad)
		var e map[string]string
		if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &e) != nil || e["error"] == "" {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	if n := len(h.audit()); n != audits {
		t.Errorf("the API wrote %d audit entries", n-audits)
	}
}

// TestEveryRouteNeedsSignIn: each route but the sign-in page and the
// static files refuses a request without a session: pages send it to the
// sign-in page, the API and changes answer 401.
func TestEveryRouteNeedsSignIn(t *testing.T) {
	h := newHarness(t)
	h.addUser()
	c := h.client("192.0.2.86")
	path := strings.NewReplacer("{$}", "", "{id}", "A1", "{mac}", cam, "{remote}", "example.com")
	seen := 0
	for _, rt := range h.s.routes() {
		if rt.public {
			if rt.pattern != "/static/" && rt.pattern != "/login" {
				t.Errorf("%s %s is public", rt.method, rt.pattern)
			}
			continue
		}
		seen++
		p := path.Replace(rt.pattern)
		rec := c.do(rt.method, p, url.Values{}, nil)
		switch {
		case rt.method != http.MethodGet || strings.HasPrefix(p, "/api/"):
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without a session: %d", rt.method, p, rec.Code)
			}
		case rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login":
			t.Errorf("GET %s without a session: %d %s", p, rec.Code, rec.Header().Get("Location"))
		}
		if strings.Contains(rec.Body.String(), "Living room") {
			t.Errorf("%s leaks data", p)
		}
	}
	if seen < 30 {
		t.Errorf("only %d routes checked", seen)
	}
}

func TestKindText(t *testing.T) {
	for _, tc := range [][3]string{{"", "shape", ""}, {"text_stream", "content_type", "text stream (from Content-Type)"},
		{"call", "shape", "call (guess from flow shape)"}, {"video", "name", "video (guess from name)"}, {"upload", "", "upload (guess)"}} {
		if got := kindText(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%q from %q: %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}

func TestHumanBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1000: "1.0 kB", 1_234: "1.2 kB", 999_949: "999.9 kB", 999_950: "1.0 MB",
		5_000_000: "5.0 MB", 1_234_000_000: "1.2 GB", 12_300_000_000_000: "12.3 TB", math.MaxInt64: "9.2 EB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
