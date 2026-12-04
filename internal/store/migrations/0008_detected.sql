-- M9: what a device's own announcements say about it (SPEC section 7):
-- maker, model, OS, firmware and friendly name, each with its source, as
-- JSON. Kept apart from vendor (the MAC address) and model (the owner's).
ALTER TABLE devices ADD COLUMN detected TEXT NOT NULL DEFAULT '{}';
