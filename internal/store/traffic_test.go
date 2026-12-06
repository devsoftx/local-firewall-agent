package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

var trafficHour = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func TestTrafficAddsUp(t *testing.T) {
	s := openTest(t, "")
	ctx := context.Background()
	at := func(m int) time.Time { return trafficHour.Add(time.Duration(m) * time.Minute) }
	video := TrafficHost{Hour: trafficHour, DeviceMAC: "02:00:00:00:00:0e", Direction: "egress", Remote: "stream.example.com", Proto: "tcp", Port: 443,
		RemoteIP: "203.0.113.9", App: "tls", Kind: "video", KindFrom: "shape", TLSVersion: "tls1.3",
		BytesIn: 1000, BytesOut: 10, Connections: 1, FirstSeen: at(5), LastSeen: at(10)}
	later := video
	later.RemoteIP, later.Kind, later.KindFrom, later.App, later.TLSVersion = "203.0.113.10", "", "", "", ""
	later.BytesIn, later.BytesOut, later.Connections, later.FirstSeen, later.LastSeen = 500, 5, 0, at(10), at(15)
	nextHour := video
	nextHour.Hour, nextHour.Kind, nextHour.KindFrom = trafficHour.Add(time.Hour), "download", "shape"
	nextHour.BytesIn, nextHour.Connections, nextHour.FirstSeen, nextHour.LastSeen = 3000, 0, at(60), at(61)
	nextHour.RemoteIP = "203.0.113.10"
	dns := TrafficHost{Hour: trafficHour, DeviceMAC: "02:00:00:00:00:0e", Direction: "egress", Remote: "192.0.2.1", Proto: "udp", Port: 53,
		App: "dns", BytesIn: 100, BytesOut: 100, Connections: 4, FirstSeen: at(1), LastSeen: at(50)}
	other := TrafficHost{Hour: trafficHour, DeviceMAC: "02:00:00:00:00:0a", BytesIn: 7, BytesOut: 7, FirstSeen: at(1), LastSeen: at(2)}
	for _, batch := range [][]TrafficHost{{video, dns}, {later, other}, {nextHour}} {
		if !s.AddTraffic(batch, []TrafficTotal{{Bucket: at(5), DeviceMAC: "02:00:00:00:00:0e", BytesIn: 10, BytesOut: 1}}) {
			t.Fatal("bulk write dropped")
		}
	}
	if err := s.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	hosts, err := s.TrafficHosts(ctx, "02:00:00:00:00:0e", trafficHour, trafficHour.Add(2*time.Hour), SortBytesIn, 10)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("%v, %+v", err, hosts)
	}
	h := hosts[0]
	if h.Remote != "stream.example.com" || h.BytesIn != 4500 || h.BytesOut != 25 || h.Connections != 1 ||
		!h.FirstSeen.Equal(at(5)) || !h.LastSeen.Equal(at(61)) {
		t.Errorf("sum: %+v", h)
	}
	// The latest hour's text, and within an hour the latest that was not
	// empty.
	if h.Kind != "download" || h.App != "tls" || h.RemoteIP != "203.0.113.10" || h.TLSVersion != "tls1.3" {
		t.Errorf("text: %+v", h)
	}
	if hosts, _ := s.TrafficHosts(ctx, "02:00:00:00:00:0e", trafficHour, trafficHour.Add(time.Hour), SortConnections, 10); len(hosts) != 2 ||
		hosts[0].Remote != "192.0.2.1" || hosts[1].Kind != "video" || hosts[1].BytesIn != 1500 {
		t.Errorf("first hour by connections: %+v", hosts)
	}
	if hosts, _ := s.TrafficHosts(ctx, "02:00:00:00:00:0e", trafficHour, trafficHour.Add(2*time.Hour), SortBytes, 1); len(hosts) != 1 {
		t.Errorf("limit: %+v", hosts)
	}
	if _, err := s.TrafficHosts(ctx, "x", trafficHour, trafficHour, "bytes; DROP TABLE traffic_hosts", 1); err == nil {
		t.Error("unknown order taken")
	}

	devs, err := s.TrafficHostDevices(ctx, "stream.example.com", trafficHour, trafficHour.Add(2*time.Hour))
	if err != nil || len(devs) != 1 || devs[0].DeviceMAC != "02:00:00:00:00:0e" || devs[0].BytesIn != 4500 {
		t.Errorf("host's devices: %v, %+v", err, devs)
	}
	ranked, err := s.TrafficDevices(ctx, trafficHour, trafficHour.Add(time.Hour), 10)
	if err != nil || len(ranked) != 1 || ranked[0].BytesIn != 30 || ranked[0].BytesOut != 3 {
		t.Errorf("ranked: %v, %+v", err, ranked)
	}
	series, err := s.TrafficSeries(ctx, "", trafficHour, trafficHour.Add(time.Hour), time.Hour)
	if err != nil || len(series) != 1 || !series[0].Bucket.Equal(trafficHour) || series[0].BytesIn != 30 {
		t.Errorf("series: %v, %+v", err, series)
	}
	keys, err := s.TrafficKeys(ctx, trafficHour.Add(time.Hour))
	if err != nil || len(keys) != 1 || keys[0].Remote != "stream.example.com" || keys[0].Port != 443 {
		t.Errorf("keys: %v, %+v", err, keys)
	}

	// Retention goes by hour and by bucket.
	if n, err := s.PruneTrafficHosts(ctx, trafficHour.Add(time.Hour)); err != nil || n != 3 {
		t.Errorf("pruned %d hosts, %v", n, err)
	}
	if n, err := s.PruneTraffic(ctx, at(6)); err != nil || n != 1 {
		t.Errorf("pruned %d totals, %v", n, err)
	}
	if hosts, _ := s.TrafficHosts(ctx, "02:00:00:00:00:0e", trafficHour, trafficHour.Add(2*time.Hour), SortBytes, 10); len(hosts) != 1 || hosts[0].BytesIn != 3000 {
		t.Errorf("after pruning: %+v", hosts)
	}
}

// TestTrafficDropsWhenBehind: a full bulk channel drops the write and
// counts it; the caller never waits (invariant I8).
func TestTrafficDropsWhenBehind(t *testing.T) {
	s := openTest(t, "")
	block := make(chan struct{})
	// Hold the writer inside a commit so the bulk channel fills.
	s.submitBulk(op{apply: func(context.Context, *sql.Tx) error { <-block; return nil }})
	dropped := false
	for range 64 {
		if !s.AddTraffic([]TrafficHost{{Hour: trafficHour, DeviceMAC: "m", FirstSeen: trafficHour, LastSeen: trafficHour}}, nil) {
			dropped = true
			break
		}
	}
	close(block)
	if !dropped || s.Stats().BulkDropped == 0 {
		t.Errorf("never dropped: %+v", s.Stats())
	}
}
