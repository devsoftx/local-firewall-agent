-- M11: the traffic history (SPEC section 12). Allowed events are not
-- stored, so the traffic accountant counts each flow_end's window here,
-- from the device's side: bytes_in is what the device received. Times are
-- Unix milliseconds.

-- One row per device, hour, direction, remote host, protocol and port.
-- The other row of a device and hour (past 500 rows) has direction,
-- remote and proto '' and port 0. The text columns hold the last value
-- seen that was not empty.
CREATE TABLE traffic_hosts (
    hour         INTEGER NOT NULL,              -- start of the hour
    device_mac   TEXT    NOT NULL,
    direction    TEXT    NOT NULL,              -- egress, ingress, lateral
    remote       TEXT    NOT NULL,              -- host name, else address
    proto        TEXT    NOT NULL,
    port         INTEGER NOT NULL,              -- the server's
    peer_mac     TEXT    NOT NULL DEFAULT '',   -- the other device, for lateral
    remote_ip    TEXT    NOT NULL DEFAULT '',
    app          TEXT    NOT NULL DEFAULT '',
    content_type TEXT    NOT NULL DEFAULT '',
    kind         TEXT    NOT NULL DEFAULT '',
    kind_from    TEXT    NOT NULL DEFAULT '',
    tls_version  TEXT    NOT NULL DEFAULT '',
    bytes_in     INTEGER NOT NULL DEFAULT 0,
    bytes_out    INTEGER NOT NULL DEFAULT 0,
    connections  INTEGER NOT NULL DEFAULT 0,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    PRIMARY KEY (hour, device_mac, direction, remote, proto, port)
) STRICT, WITHOUT ROWID;
CREATE INDEX traffic_hosts_device ON traffic_hosts (device_mac, hour);
CREATE INDEX traffic_hosts_remote ON traffic_hosts (remote, hour);

-- Bytes per device and 5 minutes, for charts.
CREATE TABLE traffic_devices (
    bucket     INTEGER NOT NULL,                -- start of the 5 minutes
    device_mac TEXT    NOT NULL,
    bytes_in   INTEGER NOT NULL DEFAULT 0,
    bytes_out  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, device_mac)
) STRICT, WITHOUT ROWID;
