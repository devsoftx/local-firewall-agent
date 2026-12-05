package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// TrafficHost is a traffic_hosts row, or the sum of a remote host's rows
// over a period (SPEC section 12). Bytes are from the device's side:
// BytesIn is what it received. The other row of a device has Direction,
// Remote and Proto "" and Port 0.
type TrafficHost struct {
	Hour        time.Time // start of the hour; zero in sums
	DeviceMAC   string
	Direction   string
	Remote      string
	Proto       string
	Port        uint16
	PeerMAC     string
	RemoteIP    string
	App         string
	ContentType string
	Kind        string
	KindFrom    string
	TLSVersion  string
	BytesIn     int64
	BytesOut    int64
	Connections int64
	FirstSeen   time.Time
	LastSeen    time.Time
}

// TrafficTotal is a traffic_devices row, or a sum of rows: a device's
// bytes in a span of time. Device is "" in sums over every device.
type TrafficTotal struct {
	Bucket    time.Time
	DeviceMAC string
	BytesIn   int64
	BytesOut  int64
}

// TrafficKey names a traffic_hosts row.
type TrafficKey struct {
	Hour      time.Time
	DeviceMAC string
	Direction string
	Remote    string
	Proto     string
	Port      uint16
}

// AddTraffic adds counts to the traffic history through the bulk channel:
// it never waits, and drops the write (counted) when the channel is full
// (SPEC section 12). Bytes and connections add up; first and last seen
// widen; each text column takes the new value unless it is empty.
func (s *Store) AddTraffic(hosts []TrafficHost, totals []TrafficTotal) bool {
	return s.submitBulk(op{rows: len(hosts) + len(totals), apply: func(ctx context.Context, tx *sql.Tx) error {
		if len(hosts) > 0 {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_hosts (hour, device_mac, direction, remote, proto, port,
				peer_mac, remote_ip, app, content_type, kind, kind_from, tls_version, bytes_in, bytes_out, connections, first_seen, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (hour, device_mac, direction, remote, proto, port) DO UPDATE SET
				peer_mac = iif(excluded.peer_mac = '', peer_mac, excluded.peer_mac),
				remote_ip = iif(excluded.remote_ip = '', remote_ip, excluded.remote_ip),
				app = iif(excluded.app = '', app, excluded.app),
				content_type = iif(excluded.content_type = '', content_type, excluded.content_type),
				kind = iif(excluded.kind = '', kind, excluded.kind),
				kind_from = iif(excluded.kind = '', kind_from, excluded.kind_from),
				tls_version = iif(excluded.tls_version = '', tls_version, excluded.tls_version),
				bytes_in = bytes_in + excluded.bytes_in,
				bytes_out = bytes_out + excluded.bytes_out,
				connections = connections + excluded.connections,
				first_seen = min(first_seen, excluded.first_seen),
				last_seen = max(last_seen, excluded.last_seen)`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, h := range hosts {
				if _, err := stmt.ExecContext(ctx, ms(h.Hour), h.DeviceMAC, h.Direction, h.Remote, h.Proto, int(h.Port),
					h.PeerMAC, h.RemoteIP, h.App, h.ContentType, h.Kind, h.KindFrom, h.TLSVersion,
					h.BytesIn, h.BytesOut, h.Connections, ms(h.FirstSeen), ms(h.LastSeen)); err != nil {
					return err
				}
			}
		}
		if len(totals) > 0 {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_devices (bucket, device_mac, bytes_in, bytes_out) VALUES (?, ?, ?, ?)
				ON CONFLICT (bucket, device_mac) DO UPDATE SET
				bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, t := range totals {
				if _, err := stmt.ExecContext(ctx, ms(t.Bucket), t.DeviceMAC, t.BytesIn, t.BytesOut); err != nil {
					return err
				}
			}
		}
		return nil
	}})
}

// TrafficKeys returns the keys of the traffic_hosts rows of hours from
// since on: the accountant counts them toward its bounds after a restart.
func (s *Store) TrafficKeys(ctx context.Context, since time.Time) ([]TrafficKey, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT hour, device_mac, direction, remote, proto, port FROM traffic_hosts WHERE hour >= ?`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficKey
	for rows.Next() {
		var k TrafficKey
		var h int64
		var port int
		if err := rows.Scan(&h, &k.DeviceMAC, &k.Direction, &k.Remote, &k.Proto, &port); err != nil {
			return nil, err
		}
		k.Hour, k.Port = fromMS(h), uint16(port)
		out = append(out, k)
	}
	return out, rows.Err()
}

// TrafficDevices ranks the devices by the bytes they sent and received in
// [from, to), most first, at most limit of them.
func (s *Store) TrafficDevices(ctx context.Context, from, to time.Time, limit int) ([]TrafficTotal, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT device_mac, sum(bytes_in), sum(bytes_out) FROM traffic_devices
		WHERE bucket >= ? AND bucket < ? GROUP BY device_mac ORDER BY sum(bytes_in) + sum(bytes_out) DESC, device_mac LIMIT ?`, ms(from), ms(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficTotal
	for rows.Next() {
		var t TrafficTotal
		if err := rows.Scan(&t.DeviceMAC, &t.BytesIn, &t.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TrafficSeries sums the bytes of one device, or of every device when mac
// is "", in [from, to), in spans of step from the Unix epoch: the points
// of a chart. Spans without traffic are absent.
func (s *Store) TrafficSeries(ctx context.Context, mac string, from, to time.Time, step time.Duration) ([]TrafficTotal, error) {
	if step < time.Minute {
		return nil, fmt.Errorf("store: traffic series step %s", step)
	}
	stepMS := step.Milliseconds()
	rows, err := s.read.QueryContext(ctx, `SELECT bucket / ?1 * ?1, sum(bytes_in), sum(bytes_out) FROM traffic_devices
		WHERE bucket >= ?2 AND bucket < ?3 AND (?4 = '' OR device_mac = ?4) GROUP BY 1 ORDER BY 1`, stepMS, ms(from), ms(to), mac)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficTotal
	for rows.Next() {
		var t TrafficTotal
		var b int64
		if err := rows.Scan(&b, &t.BytesIn, &t.BytesOut); err != nil {
			return nil, err
		}
		t.Bucket, t.DeviceMAC = fromMS(b), mac
		out = append(out, t)
	}
	return out, rows.Err()
}

// TrafficSort orders a device's remote hosts.
type TrafficSort string

// Orders of TrafficHosts, each largest or latest first.
const (
	SortBytes       TrafficSort = "bytes" // in and out
	SortBytesIn     TrafficSort = "in"
	SortBytesOut    TrafficSort = "out"
	SortConnections TrafficSort = "connections"
	SortLastSeen    TrafficSort = "last"
)

var trafficOrder = map[TrafficSort]string{
	SortBytes: "tin + tout", SortBytesIn: "tin", SortBytesOut: "tout", SortConnections: "tc", SortLastSeen: "l",
}

// TrafficHosts sums a device's rows over the hours that start in [from,
// to), per direction, remote host, protocol and port, in the given order,
// at most limit of them. The text columns are those of the latest row.
func (s *Store) TrafficHosts(ctx context.Context, mac string, from, to time.Time, sort TrafficSort, limit int) ([]TrafficHost, error) {
	order, ok := trafficOrder[sort]
	if !ok {
		return nil, fmt.Errorf("store: unknown traffic order %q", sort)
	}
	// order comes from the fixed map above, never from the request.
	rows, err := s.read.QueryContext(ctx, `WITH r AS (
		SELECT direction, remote, proto, port, peer_mac, remote_ip, app, content_type, kind, kind_from, tls_version,
			row_number() OVER (PARTITION BY direction, remote, proto, port ORDER BY hour DESC) AS n,
			sum(bytes_in) OVER w AS tin, sum(bytes_out) OVER w AS tout, sum(connections) OVER w AS tc,
			min(first_seen) OVER w AS f, max(last_seen) OVER w AS l
		FROM traffic_hosts WHERE device_mac = ? AND hour >= ? AND hour < ?
		WINDOW w AS (PARTITION BY direction, remote, proto, port))
		SELECT direction, remote, proto, port, peer_mac, remote_ip, app, content_type, kind, kind_from, tls_version, tin, tout, tc, f, l
		FROM r WHERE n = 1 ORDER BY `+order+` DESC, remote, direction, proto, port LIMIT ?`, mac, ms(from), ms(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficHost
	for rows.Next() {
		h := TrafficHost{DeviceMAC: mac}
		var port int
		var f, l int64
		if err := rows.Scan(&h.Direction, &h.Remote, &h.Proto, &port, &h.PeerMAC, &h.RemoteIP, &h.App, &h.ContentType,
			&h.Kind, &h.KindFrom, &h.TLSVersion, &h.BytesIn, &h.BytesOut, &h.Connections, &f, &l); err != nil {
			return nil, err
		}
		h.Port, h.FirstSeen, h.LastSeen = uint16(port), fromMS(f), fromMS(l)
		out = append(out, h)
	}
	return out, rows.Err()
}

// TrafficHostDevices sums, per device and direction, the rows of one
// remote host over the hours that start in [from, to), most bytes first:
// the devices that talked to it.
func (s *Store) TrafficHostDevices(ctx context.Context, remote string, from, to time.Time) ([]TrafficHost, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT device_mac, direction, sum(bytes_in), sum(bytes_out), sum(connections),
		min(first_seen), max(last_seen) FROM traffic_hosts WHERE remote = ? AND hour >= ? AND hour < ?
		GROUP BY device_mac, direction ORDER BY sum(bytes_in) + sum(bytes_out) DESC, device_mac, direction`, remote, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficHost
	for rows.Next() {
		h := TrafficHost{Remote: remote}
		var f, l int64
		if err := rows.Scan(&h.DeviceMAC, &h.Direction, &h.BytesIn, &h.BytesOut, &h.Connections, &f, &l); err != nil {
			return nil, err
		}
		h.FirstSeen, h.LastSeen = fromMS(f), fromMS(l)
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneTrafficHosts deletes traffic_hosts rows of hours before before, in
// batches (SPEC section 12).
func (s *Store) PruneTrafficHosts(ctx context.Context, before time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM traffic_hosts WHERE (hour, device_mac, direction, remote, proto, port) IN (
		SELECT hour, device_mac, direction, remote, proto, port FROM traffic_hosts WHERE hour < ? LIMIT ?)`, before)
}

// PruneTraffic deletes traffic_devices rows before before, in batches.
func (s *Store) PruneTraffic(ctx context.Context, before time.Time) (int64, error) {
	return s.pruneBatches(ctx, `DELETE FROM traffic_devices WHERE (bucket, device_mac) IN (
		SELECT bucket, device_mac FROM traffic_devices WHERE bucket < ? LIMIT ?)`, before)
}
