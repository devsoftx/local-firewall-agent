// Package deploy holds the files LFA ships beside its binary (the systemd
// unit, the example config) and embeds the seed rules in deploy/rules.d,
// so the single binary carries the rules it fills the store with (SPEC
// sections 4 and 8).
package deploy

import "embed"

// SeedRules holds rules.d/*.yaml.
//
//go:embed rules.d/*.yaml
var SeedRules embed.FS

// SeedDir is the directory of SeedRules that holds the files.
const SeedDir = "rules.d"
