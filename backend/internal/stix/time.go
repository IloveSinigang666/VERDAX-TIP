package stix

import (
	"fmt"
	"time"
)

// FormatTime renders a time as a STIX 2.1 timestamp (RFC 3339, milliseconds).
func FormatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// ParseTime parses a STIX timestamp in the formats found across sources:
// full millisecond precision, second precision, zone-less ISO 8601 (NVD
// publishes without a timezone; treated as UTC), and bare dates.
func ParseTime(s string) (time.Time, error) {
	layouts := []string{
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05.000000Z07:00",
		time.RFC3339Nano,
		time.RFC3339,
		// Zone-less ISO 8601 (NVD CVE API 2.0), interpreted as UTC.
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("stix: cannot parse timestamp %q", s)
}
