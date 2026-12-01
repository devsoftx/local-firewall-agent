-- M8: devices first seen while the system clock was not synchronized (the
-- Pi has no real-time clock). Their first_seen and learning window are
-- set again once it is, even across a restart before that (D-100).
ALTER TABLE devices ADD COLUMN pre_sync INTEGER NOT NULL DEFAULT 0 CHECK (pre_sync IN (0, 1));
