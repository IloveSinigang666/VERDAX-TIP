package geoip

import "strings"

// nameToISO2 maps the country-name spellings used by AlienVault OTX (and
// common variants) to ISO-3166 alpha-2 codes.
var nameToISO2 = map[string]string{
	"afghanistan": "AF", "albania": "AL", "algeria": "DZ", "andorra": "AD", "angola": "AO",
	"argentina": "AR", "armenia": "AM", "australia": "AU", "austria": "AT", "azerbaijan": "AZ",
	"bahamas": "BS", "bahrain": "BH", "bangladesh": "BD", "barbados": "BB", "belarus": "BY",
	"belgium": "BE", "belize": "BZ", "benin": "BJ", "bhutan": "BT", "bolivia": "BO",
	"bosnia and herzegovina": "BA", "botswana": "BW", "brazil": "BR", "brunei": "BN",
	"bulgaria": "BG", "burkina faso": "BF", "burma": "MM", "myanmar": "MM", "burundi": "BI",
	"cambodia": "KH", "cameroon": "CM", "canada": "CA", "chad": "TD", "chile": "CL",
	"china": "CN", "people's republic of china": "CN", "colombia": "CO", "costa rica": "CR",
	"cote d'ivoire": "CI", "ivory coast": "CI", "croatia": "HR", "cuba": "CU", "cyprus": "CY",
	"czech republic": "CZ", "czechia": "CZ", "denmark": "DK", "dominican republic": "DO",
	"ecuador": "EC", "egypt": "EG", "el salvador": "SV", "estonia": "EE", "ethiopia": "ET",
	"fiji": "FJ", "finland": "FI", "france": "FR", "georgia": "GE", "germany": "DE",
	"ghana": "GH", "greece": "GR", "guatemala": "GT", "honduras": "HN", "hong kong": "HK",
	"hungary": "HU", "iceland": "IS", "india": "IN", "indonesia": "ID", "iran": "IR",
	"iran, islamic republic of": "IR", "iraq": "IQ", "ireland": "IE", "israel": "IL",
	"italy": "IT", "jamaica": "JM", "japan": "JP", "jordan": "JO", "kazakhstan": "KZ",
	"kenya": "KE", "kuwait": "KW", "kyrgyzstan": "KG", "laos": "LA", "latvia": "LV",
	"lebanon": "LB", "libya": "LY", "lithuania": "LT", "luxembourg": "LU", "macau": "MO",
	"macao": "MO", "madagascar": "MG", "malaysia": "MY", "maldives": "MV", "mali": "ML",
	"malta": "MT", "mauritania": "MR", "mauritius": "MU", "mexico": "MX", "moldova": "MD",
	"monaco": "MC", "mongolia": "MN", "montenegro": "ME", "morocco": "MA", "mozambique": "MZ",
	"nepal": "NP", "netherlands": "NL", "new zealand": "NZ", "nicaragua": "NI", "niger": "NE",
	"nigeria": "NG", "north korea": "KP", "north macedonia": "MK", "macedonia": "MK",
	"norway": "NO", "oman": "OM", "pakistan": "PK", "panama": "PA", "paraguay": "PY",
	"peru": "PE", "philippines": "PH", "poland": "PL", "portugal": "PT", "puerto rico": "PR",
	"qatar": "QA", "romania": "RO", "russia": "RU", "russian federation": "RU",
	"rwanda": "RW", "saudi arabia": "SA", "senegal": "SN", "serbia": "RS", "singapore": "SG",
	"slovakia": "SK", "slovenia": "SI", "somalia": "SO", "south africa": "ZA",
	"south korea": "KR", "korea, republic of": "KR", "republic of korea": "KR",
	"spain": "ES", "sri lanka": "LK", "sudan": "SD", "sweden": "SE", "switzerland": "CH",
	"syria": "SY", "syrian arab republic": "SY", "taiwan": "TW", "tajikistan": "TJ",
	"tanzania": "TZ", "thailand": "TH", "trinidad and tobago": "TT", "tunisia": "TN",
	"turkey": "TR", "turkiye": "TR", "turkmenistan": "TM", "uganda": "UG", "ukraine": "UA",
	"united arab emirates": "AE", "united kingdom": "GB", "uk": "GB", "great britain": "GB",
	"united states": "US", "usa": "US", "united states of america": "US",
	"uruguay": "UY", "uzbekistan": "UZ", "venezuela": "VE", "vietnam": "VN",
	"viet nam": "VN", "yemen": "YE", "zambia": "ZM", "zimbabwe": "ZW",
}

// NormalizeName canonicalizes a country name for lookup.
func NormalizeName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	n = strings.Join(strings.Fields(n), " ") // collapse whitespace
	return strings.Trim(n, `,",`)
}

// NameToISO2 resolves a country name to an ISO-3166 alpha-2 code, or "".
func NameToISO2(name string) string {
	n := NormalizeName(name)
	if n == "" {
		return ""
	}
	if code, ok := nameToISO2[n]; ok {
		return code
	}
	// tolerate trailing qualifiers like "russian federation (the)"
	if idx := strings.Index(n, " ("); idx > 0 {
		if code, ok := nameToISO2[n[:idx]]; ok {
			return code
		}
	}
	if strings.HasSuffix(n, " (the)") {
		if code, ok := nameToISO2[strings.TrimSuffix(n, " (the)")]; ok {
			return code
		}
	}
	return ""
}
