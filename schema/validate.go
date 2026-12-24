package schema

import (
	"bytes"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// ValidateReport checks a JSON report against ReportV0
func ValidateReport(raw []byte) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(ReportV0))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("report", doc); err != nil {
		return err
	}
	s, err := c.Compile("report")
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return s.Validate(value)
}
