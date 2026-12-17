package stix

import (
	"encoding/json"
	"fmt"
	"io"
)

// streamBundle reads a STIX bundle JSON incrementally and calls fn for each
// object in the "objects" array. Memory usage stays constant regardless of
// bundle size, which matters for the ~80MB MITRE ATT&CK bundles.
func streamBundle(r io.Reader, fn func(Object) error) error {
	dec := json.NewDecoder(r)

	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("stix: reading bundle start: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("stix: expected bundle object, got %v", tok)
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("stix: reading bundle key: %w", err)
		}
		key, _ := keyTok.(string)

		if key != "objects" {
			var skip any
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("stix: skipping bundle property %q: %w", key, err)
			}
			continue
		}

		arrTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("stix: reading objects array: %w", err)
		}
		if d, ok := arrTok.(json.Delim); !ok || d != '[' {
			return fmt.Errorf("stix: objects is not an array")
		}

		for dec.More() {
			var obj Object
			if err := dec.Decode(&obj); err != nil {
				return fmt.Errorf("stix: decoding object: %w", err)
			}
			if err := fn(obj); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // consume ']'
			return fmt.Errorf("stix: closing objects array: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil { // consume '}'
		return fmt.Errorf("stix: closing bundle: %w", err)
	}
	return nil
}

// StreamBundle reads a STIX bundle JSON incrementally, calling fn per object.
func StreamBundle(r io.Reader, fn func(Object) error) error { return streamBundle(r, fn) }

// Bundle is a parsed STIX bundle (for small payloads).
type Bundle struct {
	Type    string   `json:"type"`
	ID      string   `json:"id"`
	Objects []Object `json:"objects"`
}
