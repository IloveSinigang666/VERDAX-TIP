package stix

import (
	"fmt"
	"regexp"
	"strings"
)

// IoC type values used in the indicators table.
const (
	IOCIPv4      = "ipv4"
	IOCIPv6      = "ipv6"
	IOCDomain    = "domain"
	IOCHostname  = "hostname"
	IOCURL       = "url"
	IOCSha256    = "sha256"
	IOCSha1      = "sha1"
	IOCMd5       = "md5"
	IOCEmail     = "email"
	IOCFilename  = "filename"
	IOCFilepath  = "filepath"
	IOCRegistry  = "registry"
	IOCCIDR      = "cidr"
	IOCMutex     = "mutex"
	IOCCVE       = "cve"
	IOCIMPHASH   = "imphash"
	IOCPEHASH    = "pehash"
	IOCSSDEEP    = "ssdeep"
	IOCUserAgent = "user-agent"
	IOCOther     = "other"
)

// Greedy up to the LAST ']': OTX patterns embed ']' inside URL values
// (e.g. q=kt[REDACTED_BASE64_STRING]==).
var patternRe = regexp.MustCompile(`\[([a-z0-9_-]+):(.+)\]`)
var quotedRe = regexp.MustCompile(`'([^']*)'`)

// ParsePattern extracts the IoC type and value from a STIX pattern such as
// [ipv4-addr:value = '1.2.3.4'] or [file:hashes.'SHA-256' = 'abc...'].
func ParsePattern(pattern string) (iocType, value string, ok bool) {
	m := patternRe.FindStringSubmatch(strings.TrimSpace(pattern))
	if m == nil {
		return "", "", false
	}
	objType, prop := m[1], m[2]

	if q := quotedRe.FindStringSubmatch(prop); q != nil {
		value = q[1]
	}

	switch objType {
	case "ipv4-addr":
		return IOCIPv4, value, value != ""
	case "ipv6-addr":
		return IOCIPv6, value, value != ""
	case "domain-name":
		return IOCDomain, value, value != ""
	case "url":
		return IOCURL, value, value != ""
	case "email-addr":
		return IOCEmail, value, value != ""
	case "email-message":
		return "email-subject", value, value != ""
	case "windows-registry-key":
		return IOCRegistry, value, value != ""
	case "file":
		switch {
		case strings.Contains(prop, "SHA-256"), strings.Contains(prop, "SHA256"):
			return IOCSha256, value, value != ""
		case strings.Contains(prop, "SHA-1"), strings.Contains(prop, "SHA1"):
			return IOCSha1, value, value != ""
		case strings.Contains(prop, "MD5"):
			return IOCMd5, value, value != ""
		case strings.Contains(prop, "IMPHASH"):
			return IOCIMPHASH, value, value != ""
		case strings.Contains(prop, "SSDEEP"):
			return IOCSSDEEP, value, value != ""
		case strings.Contains(prop, "'name'"):
			return IOCFilename, value, value != ""
		case strings.Contains(prop, "'path'"):
			return IOCFilepath, value, value != ""
		default:
			return IOCFilename, value, value != ""
		}
	case "hostname":
		return IOCHostname, value, value != ""
	case "user-agent":
		return IOCUserAgent, value, value != ""
	default:
		return IOCOther, value, value != ""
	}
}

// BuildPattern constructs a STIX pattern for a normalized IoC type/value pair.
// Hostnames are represented as domain-name objects (STIX 2.1 has no hostname SCO).
func BuildPattern(iocType, value string) string {
	switch iocType {
	case IOCIPv4:
		return fmt.Sprintf("[ipv4-addr:value = '%s']", value)
	case IOCIPv6:
		return fmt.Sprintf("[ipv6-addr:value = '%s']", value)
	case IOCDomain:
		return fmt.Sprintf("[domain-name:value = '%s']", value)
	case IOCHostname:
		return fmt.Sprintf("[domain-name:value = '%s']", value)
	case IOCURL:
		return fmt.Sprintf("[url:value = '%s']", value)
	case IOCEmail:
		return fmt.Sprintf("[email-addr:value = '%s']", value)
	case IOCSha256:
		return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", value)
	case IOCSha1:
		return fmt.Sprintf("[file:hashes.'SHA-1' = '%s']", value)
	case IOCMd5:
		return fmt.Sprintf("[file:hashes.'MD5' = '%s']", value)
	case IOCIMPHASH:
		return fmt.Sprintf("[file:hashes.IMPHASH = '%s']", value)
	case IOCSSDEEP:
		return fmt.Sprintf("[file:hashes.'SSDEEP' = '%s']", value)
	case IOCFilename:
		return fmt.Sprintf("[file:name = '%s']", value)
	case IOCFilepath:
		return fmt.Sprintf("[file:path = '%s']", value)
	case IOCRegistry:
		return fmt.Sprintf("[windows-registry-key:key = '%s']", value)
	case IOCUserAgent:
		return fmt.Sprintf("[user-agent:string = '%s']", value)
	default:
		return ""
	}
}

// NormalizeOTXType maps an AlienVault OTX indicator type to our IoC types.
// Returns ok=false for types we do not ingest (CVE, CIDR, Mutex, ...).
func NormalizeOTXType(otxType string) (iocType string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(otxType)) {
	case "ipv4", "ip", "ipaddr", "ipv4-addr":
		return IOCIPv4, true
	case "ipv6":
		return IOCIPv6, true
	case "domain":
		return IOCDomain, true
	case "hostname":
		return IOCHostname, true
	case "url", "uri":
		return IOCURL, true
	case "filehash-sha256":
		return IOCSha256, true
	case "filehash-sha1":
		return IOCSha1, true
	case "filehash-md5":
		return IOCMd5, true
	case "filehash-imphash":
		return IOCIMPHASH, true
	case "filehash-pehash":
		return IOCPEHASH, true
	case "email":
		return IOCEmail, true
	case "filepath":
		return IOCFilepath, true
	case "filename":
		return IOCFilename, true
	case "mutex":
		return IOCMutex, true
	default:
		return "", false
	}
}
