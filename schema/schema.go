// Package schema embeds the JSON schema of the report
package schema

import _ "embed"

// ReportV0 is report.v0.schema.json
//
//go:embed report.v0.schema.json
var ReportV0 []byte
