package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/identity"
)

// Device is a devices row (SPEC section 7).
type Device struct {
	MAC             string
	Vendor          string
	Hostname        string
	DHCPFingerprint string
	DHCPVendorClass string
	Services        []string
	Class           string
	ClassSource     string
	Label           string
	Model           string
	FirstSeen       time.Time
	LastSeen        time.Time
	LearningUntil   time.Time
	IPs             []IPSeen
	// Detected is what the device announces about itself, beside Vendor
	// (from its MAC address) and Model (the owner's).
	Detected identity.Identity
	// PreSync marks a device first seen before the clock was synchronized:
	// its dates are set again once it is (D-100).
	PreSync bool
}

// IPSeen is one of a device's addresses and when it was last seen.
type IPSeen struct {
	IP       netip.Addr
	LastSeen time.Time
}

type ipJSON struct {
	IP       netip.Addr `json:"ip"`
	LastSeen int64      `json:"last_seen"`
}

// BaselineEntry is a device_baseline row.
type BaselineEntry struct {
	MAC         string
	Destination string
	Port        uint16
	Proto       string
	FirstSeen   time.Time
	Source      string // learned | owner
}

const upsertDevice = `INSERT INTO devices (mac, vendor, hostname, dhcp_fingerprint, dhcp_vendor_class, services,
	class, class_source, label, model, first_seen, last_seen, learning_until, ips, pre_sync, detected)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (mac) DO UPDATE SET vendor = excluded.vendor, hostname = excluded.hostname,
	dhcp_fingerprint = excluded.dhcp_fingerprint, dhcp_vendor_class = excluded.dhcp_vendor_class,
	services = excluded.services, class = excluded.class, class_source = excluded.class_source,
	label = excluded.label, model = excluded.model, first_seen = excluded.first_seen,
	last_seen = excluded.last_seen, learning_until = excluded.learning_until, ips = excluded.ips,
	pre_sync = excluded.pre_sync, detected = excluded.detected`

// chunks splits n rows into ops of at most maxBatchRows, so no transaction
// holds more than that (SPEC section 12).
func chunks(n int) [][2]int {
	var out [][2]int
	for i := 0; i < n; i += maxBatchRows {
		out = append(out, [2]int{i, min(i+maxBatchRows, n)})
	}
	return out
}

// SaveDevices upserts devices through the priority channel and waits for
// the commit. now commits at once, for a new device (SPEC section 7:
// "writes the device immediately").
func (s *Store) SaveDevices(ctx context.Context, devs []Device, now bool) error {
	for _, c := range chunks(len(devs)) {
		if err := s.saveDevices(ctx, append([]Device(nil), devs[c[0]:c[1]]...), now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveDevices(ctx context.Context, devs []Device, now bool) error {
	return s.submit(ctx, op{rows: len(devs), now: now, apply: func(ctx context.Context, tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, upsertDevice)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, d := range devs {
			services, _ := json.Marshal(nonNil(d.Services))
			ips := make([]ipJSON, len(d.IPs))
			for i, ip := range d.IPs {
				ips[i] = ipJSON{IP: ip.IP, LastSeen: ms(ip.LastSeen)}
			}
			ipsJSON, _ := json.Marshal(ips)
			detected, _ := json.Marshal(d.Detected)
			if _, err := stmt.ExecContext(ctx, d.MAC, d.Vendor, d.Hostname, d.DHCPFingerprint, d.DHCPVendorClass,
				string(services), d.Class, d.ClassSource, d.Label, d.Model,
				ms(d.FirstSeen), ms(d.LastSeen), ms(d.LearningUntil), string(ipsJSON), boolInt(d.PreSync), string(detected)); err != nil {
				return fmt.Errorf("device %s: %w", d.MAC, err)
			}
		}
		return nil
	}}, true)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// AddBaseline inserts baseline entries; existing ones are kept as they are.
// now commits at once instead of within the batch window.
func (s *Store) AddBaseline(ctx context.Context, entries []BaselineEntry, now bool) error {
	for _, c := range chunks(len(entries)) {
		if err := s.addBaseline(ctx, append([]BaselineEntry(nil), entries[c[0]:c[1]]...), now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) addBaseline(ctx context.Context, entries []BaselineEntry, now bool) error {
	return s.submit(ctx, op{rows: len(entries), now: now, apply: func(ctx context.Context, tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO device_baseline (mac, destination, port, proto, first_seen, source)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range entries {
			if _, err := stmt.ExecContext(ctx, e.MAC, e.Destination, int(e.Port), e.Proto, ms(e.FirstSeen), e.Source); err != nil {
				return fmt.Errorf("baseline %s %s: %w", e.MAC, e.Destination, err)
			}
		}
		return nil
	}}, true)
}

// Devices loads every device, ordered by MAC.
func (s *Store) Devices(ctx context.Context) ([]Device, error) {
	return s.queryDevices(ctx, `ORDER BY mac`)
}

// Device loads the device with mac, as last flushed (at most a minute
// behind the inventory, SPEC section 12).
func (s *Store) Device(ctx context.Context, mac string) (Device, bool, error) {
	out, err := s.queryDevices(ctx, `WHERE mac = ?`, mac)
	if err != nil || len(out) == 0 {
		return Device{}, false, err
	}
	return out[0], true, nil
}

func (s *Store) queryDevices(ctx context.Context, tail string, args ...any) ([]Device, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT mac, vendor, hostname, dhcp_fingerprint, dhcp_vendor_class, services,
		class, class_source, label, model, first_seen, last_seen, learning_until, ips, pre_sync, detected FROM devices `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var services, ips, detected string
		var first, last, learning, preSync int64
		if err := rows.Scan(&d.MAC, &d.Vendor, &d.Hostname, &d.DHCPFingerprint, &d.DHCPVendorClass, &services,
			&d.Class, &d.ClassSource, &d.Label, &d.Model, &first, &last, &learning, &ips, &preSync, &detected); err != nil {
			return nil, err
		}
		d.FirstSeen, d.LastSeen, d.LearningUntil, d.PreSync = fromMS(first), fromMS(last), fromMS(learning), preSync == 1
		if err := json.Unmarshal([]byte(services), &d.Services); err != nil {
			return nil, fmt.Errorf("device %s services: %w", d.MAC, err)
		}
		if err := json.Unmarshal([]byte(detected), &d.Detected); err != nil {
			return nil, fmt.Errorf("device %s detected: %w", d.MAC, err)
		}
		var list []ipJSON
		if err := json.Unmarshal([]byte(ips), &list); err != nil {
			return nil, fmt.Errorf("device %s ips: %w", d.MAC, err)
		}
		for _, ip := range list {
			d.IPs = append(d.IPs, IPSeen{IP: ip.IP, LastSeen: fromMS(ip.LastSeen)})
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Baseline loads every baseline entry, ordered by MAC and destination.
func (s *Store) Baseline(ctx context.Context) ([]BaselineEntry, error) {
	return s.baseline(ctx, `SELECT mac, destination, port, proto, first_seen, source
		FROM device_baseline ORDER BY mac, destination, port, proto`)
}

// DeviceBaseline returns up to limit of one device's baseline entries,
// the owner's first, then by destination.
func (s *Store) DeviceBaseline(ctx context.Context, mac string, limit int) ([]BaselineEntry, error) {
	return s.baseline(ctx, `SELECT mac, destination, port, proto, first_seen, source
		FROM device_baseline WHERE mac = ? ORDER BY source = 'owner' DESC, destination, port, proto LIMIT ?`, mac, limit)
}

func (s *Store) baseline(ctx context.Context, query string, args ...any) ([]BaselineEntry, error) {
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BaselineEntry
	for rows.Next() {
		var e BaselineEntry
		var port int
		var first int64
		if err := rows.Scan(&e.MAC, &e.Destination, &port, &e.Proto, &first, &e.Source); err != nil {
			return nil, err
		}
		e.Port, e.FirstSeen = uint16(port), fromMS(first)
		out = append(out, e)
	}
	return out, rows.Err()
}
