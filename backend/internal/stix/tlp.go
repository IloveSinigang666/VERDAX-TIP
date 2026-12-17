package stix

import "strings"

// TLP 2.0 levels stored on typed rows.
const (
	TLPClear = "clear"
	TLPGreen = "green"
	TLPAmber = "amber"
	TLPRed   = "red"
)

// Standard TLP 2.0 marking-definition object IDs, as defined by FIRST
// (https://www.first.org/tlp/). STIX 2.1 objects reference these via
// object_marking_refs.
const (
	MarkingTLPClear = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
	MarkingTLPGreen = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
	MarkingTLPAmber = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
	MarkingTLPRed   = "marking-definition--5e57c739-391a-4eb3-bbea-a7ad5317c30c"
)

// MarkingRefToTLP maps standard marking-definition IDs to TLP levels.
var MarkingRefToTLP = map[string]string{
	MarkingTLPClear: TLPClear,
	MarkingTLPGreen: TLPGreen,
	MarkingTLPAmber: TLPAmber,
	MarkingTLPRed:   TLPRed,
}

// TLPMarkingRef returns the standard marking-definition ID for a TLP level.
func TLPMarkingRef(tlp string) string {
	switch NormalizeTLP(tlp) {
	case TLPClear:
		return MarkingTLPClear
	case TLPGreen:
		return MarkingTLPGreen
	case TLPRed:
		return MarkingTLPRed
	default:
		return MarkingTLPAmber
	}
}

// NormalizeTLP maps legacy TLP 1.0 names ("white") and loose casing to the
// canonical TLP 2.0 levels. Unknown values map to amber (conservative).
func NormalizeTLP(tlp string) string {
	switch strings.ToLower(strings.TrimSpace(tlp)) {
	case "clear", "white", "tlp:clear", "tlp:white", "tlp0:white":
		return TLPClear
	case "green", "tlp:green", "tlp0:green":
		return TLPGreen
	case "amber", "tlp:amber", "tlp0:amber":
		return TLPAmber
	case "red", "tlp:red", "tlp0:red":
		return TLPRed
	default:
		return TLPAmber
	}
}
