// Package migrations embeds the SQL migrations, so Babbel can apply them when
// it starts.
package migrations

import "embed"

// Files holds the schema snapshot, the numbered migrations and the baseline
// for databases that were migrated by hand.
//
//go:embed *.sql
var Files embed.FS
