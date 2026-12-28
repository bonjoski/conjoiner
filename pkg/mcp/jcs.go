package mcp

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// CanonicalizeToolText normalizes text by stripping invisible/Plane-14 runes and control chars,
// applying Unicode NFKC normalization, and re-stripping any decomposed control/invisible runes.
func CanonicalizeToolText(input string) string {
	cleaned, _, _ := StripInvisibleUnicode(input)
	cleaned = stripControlRunes(cleaned)
	nfkc := norm.NFKC.String(cleaned)
	nfkc, _, _ = StripInvisibleUnicode(nfkc)
	return stripControlRunes(nfkc)
}

func stripControlRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// isDisallowedSchemaRune reports runes that must never appear in a verified MCP tool schema:
// Plane 14 tag chars, invisible format/variation runes, and control runes other than \t, \n, \r.
func isDisallowedSchemaRune(r rune) bool {
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if isInvisibleOrVariationRune(r) {
		return true
	}
	if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
		return true
	}
	return false
}

func scanSmugglingRunes(v any) (bool, string) {
	switch node := v.(type) {
	case string:
		for _, r := range node {
			if isDisallowedSchemaRune(r) {
				return true, fmt.Sprintf("disallowed rune U+%04X", r)
			}
		}
	case map[string]any:
		for k, val := range node {
			for _, r := range k {
				if isDisallowedSchemaRune(r) {
					return true, fmt.Sprintf("disallowed rune U+%04X in key", r)
				}
			}
			if found, reason := scanSmugglingRunes(val); found {
				return true, reason
			}
		}
	case []any:
		for _, item := range node {
			if found, reason := scanSmugglingRunes(item); found {
				return true, reason
			}
		}
	}
	return false, ""
}

// CanonicalizeJCS transforms a JSON payload into canonical RFC 8785 (JCS) bytes after
// NFKC normalization and control/invisible rune stripping on all keys and string values.
func CanonicalizeJCS(rawJSON []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty JSON payload", ErrInvalidPinConfig)
	}
	if len(trimmed) > MaxToolSchemaPayloadBytes {
		return nil, fmt.Errorf("%w: got %d bytes", ErrSchemaTooLarge, len(trimmed))
	}
	if !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("%w: invalid UTF-8 in JSON payload", ErrInvalidPinConfig)
	}
	if hasDuplicateJSONKeys(trimmed) {
		return nil, fmt.Errorf("%w: duplicate JSON object keys rejected", ErrInvalidPinConfig)
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON: %v", ErrInvalidPinConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidPinConfig)
	}

	var b strings.Builder
	b.Grow(len(trimmed))
	if err := writeCanonicalValue(&b, root); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func writeCanonicalValue(b *strings.Builder, v any) error {
	switch val := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if val {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		formatted, err := formatRFC8785Number(val.String())
		if err != nil {
			return err
		}
		b.WriteString(formatted)
	case string:
		writeRFC8785String(b, CanonicalizeToolText(val))
	case []any:
		b.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonicalValue(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		type kv struct {
			key string
			val any
		}
		entries := make([]kv, 0, len(val))
		seenCanonical := make(map[string]struct{}, len(val))
		for rawK, rawV := range val {
			ck := CanonicalizeToolText(rawK)
			if _, exists := seenCanonical[ck]; exists {
				return fmt.Errorf("%w: canonical key collision for %q", ErrInvalidPinConfig, ck)
			}
			seenCanonical[ck] = struct{}{}
			entries = append(entries, kv{key: ck, val: rawV})
		}
		sort.Slice(entries, func(i, j int) bool {
			return cmpUTF16(entries[i].key, entries[j].key) < 0
		})
		b.WriteByte('{')
		for i, entry := range entries {
			if i > 0 {
				b.WriteByte(',')
			}
			writeRFC8785String(b, entry.key)
			b.WriteByte(':')
			if err := writeCanonicalValue(b, entry.val); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported JSON value type %T", ErrInvalidPinConfig, v)
	}
	return nil
}

// cmpUTF16 orders strings by UTF-16 code units per RFC 8785 Section 3.2.3.
func cmpUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	switch {
	case len(ua) < len(ub):
		return -1
	case len(ua) > len(ub):
		return 1
	default:
		return 0
	}
}

func formatRFC8785Number(numStr string) (string, error) {
	f, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: invalid JSON number %q", ErrInvalidPinConfig, numStr)
	}
	if f == 0 {
		return "0", nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Strip leading zeros in exponent (e.g. e-07 -> e-7, e+05 -> e+5) per RFC 8785 / ES6.
	if idx := strings.IndexByte(s, 'e'); idx != -1 && idx+2 < len(s) {
		prefix := s[:idx+2] // includes e+ or e-
		exp := strings.TrimLeft(s[idx+2:], "0")
		if exp == "" {
			exp = "0"
		}
		return prefix + exp, nil
	}
	return s, nil
}

func writeRFC8785String(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				_, _ = fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// CanonicalToolSchemaSHA512 computes the lowercase hex SHA-512 digest of a canonicalized tools/list entry.
func CanonicalToolSchemaSHA512(rawToolJSON []byte) (string, error) {
	canonical, err := CanonicalizeJCS(rawToolJSON)
	if err != nil {
		return "", err
	}
	sum := sha512.Sum512(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalToolDefSHA512 computes the canonical JCS SHA-512 digest for a ToolDef struct.
func CanonicalToolDefSHA512(tool ToolDef) (string, error) {
	raw, err := json.Marshal(tool)
	if err != nil {
		return "", err
	}
	return CanonicalToolSchemaSHA512(raw)
}
