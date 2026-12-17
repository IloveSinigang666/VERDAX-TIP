package geoip

import "strings"

// displayNames overrides the reverse-derived names for a cleaner presentation.
var displayNames = map[string]string{
	"US": "United States", "GB": "United Kingdom", "RU": "Russia", "KR": "South Korea",
	"KP": "North Korea", "IR": "Iran", "SY": "Syria", "VN": "Vietnam", "TW": "Taiwan",
	"CZ": "Czechia", "AE": "United Arab Emirates", "HK": "Hong Kong", "MO": "Macao",
	"TR": "Türkiye", "MM": "Myanmar", "CD": "DR Congo", "CI": "Côte d'Ivoire",
	"IN": "India", "CN": "China", "DE": "Germany", "FR": "France", "NL": "Netherlands",
}

// codeToName is derived once from the name table.
var codeToName = buildCodeToName()

func buildCodeToName() map[string]string {
	m := map[string]string{}
	for name, code := range nameToISO2 {
		if _, exists := m[code]; exists {
			continue // curated names above override the first occurrence
		}
		m[code] = titleName(name)
	}
	for code, name := range displayNames {
		m[code] = name
	}
	return m
}

func titleName(s string) string {
	parts := strings.Fields(s)
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

// CountryDisplayName returns a human-readable name for an ISO-3166 alpha-2 code.
func CountryDisplayName(code string) string {
	if name, ok := displayNames[code]; ok {
		return name
	}
	if name, ok := codeToName[code]; ok {
		return name
	}
	return code
}
