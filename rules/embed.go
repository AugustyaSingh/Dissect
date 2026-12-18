// Package rulesdata embeds the single canonical default YAML ruleset.
package rulesdata

import _ "embed"

//go:embed default.yml
var DefaultYAML []byte
