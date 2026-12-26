// Package schemacheck is a small stdlib-only JSON Schema validator covering
// the subset of draft 2020-12 used by the published schemas/ documents:
// type (string or array), required, properties, items, enum, const, pattern,
// minimum, maximum, additionalProperties (bool or schema), anyOf, oneOf,
// minLength/maxLength and local $refs into $defs. Unknown keywords are ignored.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Validate reads the JSON Schema at schemaPath and the JSON document at
// docPath, and validates the document against the schema.
func Validate(schemaPath, docPath string) error {
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}
	return ValidateBytes(schemaBytes, docBytes)
}

// ValidateBytes validates raw JSON document bytes against raw JSON schema bytes.
func ValidateBytes(schemaBytes, docBytes []byte) error {
	var schema, doc any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(docBytes))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	return ValidateValues(schema, doc)
}

// ValidateValues validates an already-decoded JSON value (maps, slices,
// strings, float64, bool, nil) against a decoded schema.
func ValidateValues(schema, doc any) error {
	v := &validator{root: schema, patterns: map[string]*regexp.Regexp{}}
	var errs []string
	v.check(schema, doc, "$", &errs)
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	if len(errs) > 25 {
		extra := len(errs) - 25
		errs = append(errs[:25], fmt.Sprintf("... and %d more", extra))
	}
	return errors.New("schema validation failed:\n  " + strings.Join(errs, "\n  "))
}

type validator struct {
	root     any
	patterns map[string]*regexp.Regexp
}

func (v *validator) check(schema, value any, path string, errs *[]string) {
	var m map[string]any
	switch s := schema.(type) {
	case bool:
		if !s {
			*errs = append(*errs, path+": schema rejects all values")
		}
		return
	case map[string]any:
		m = s
	default:
		return
	}

	if ref, ok := m["$ref"].(string); ok {
		target, err := v.resolve(ref)
		if err != nil {
			*errs = append(*errs, path+": "+err.Error())
		} else {
			v.check(target, value, path, errs)
		}
	}

	if rawType, ok := m["type"]; ok {
		var types []string
		switch t := rawType.(type) {
		case string:
			types = []string{t}
		case []any:
			for _, item := range t {
				if name, ok := item.(string); ok {
					types = append(types, name)
				}
			}
		}
		if len(types) > 0 {
			matched := false
			for _, name := range types {
				if typeMatches(value, name) {
					matched = true
					break
				}
			}
			if !matched {
				*errs = append(*errs, fmt.Sprintf("%s: expected type %s, got %s", path, strings.Join(types, " or "), jsonType(value)))
				return
			}
		}
	}

	if want, ok := m["const"]; ok && !reflect.DeepEqual(want, value) {
		*errs = append(*errs, fmt.Sprintf("%s: expected const %s, got %s", path, compact(want), compact(value)))
	}
	if rawEnum, ok := m["enum"].([]any); ok {
		found := false
		for _, candidate := range rawEnum {
			if reflect.DeepEqual(candidate, value) {
				found = true
				break
			}
		}
		if !found {
			*errs = append(*errs, fmt.Sprintf("%s: value %s is not one of %s", path, compact(value), compact(rawEnum)))
		}
	}

	switch val := value.(type) {
	case string:
		if pattern, ok := m["pattern"].(string); ok {
			re, err := v.compile(pattern)
			if err != nil {
				*errs = append(*errs, fmt.Sprintf("%s: invalid schema pattern %q: %v", path, pattern, err))
			} else if !re.MatchString(val) {
				*errs = append(*errs, fmt.Sprintf("%s: %q does not match pattern %q", path, val, pattern))
			}
		}
		if n, ok := number(m["minLength"]); ok && float64(len([]rune(val))) < n {
			*errs = append(*errs, fmt.Sprintf("%s: string length %d is less than minLength %g", path, len([]rune(val)), n))
		}
		if n, ok := number(m["maxLength"]); ok && float64(len([]rune(val))) > n {
			*errs = append(*errs, fmt.Sprintf("%s: string length %d is greater than maxLength %g", path, len([]rune(val)), n))
		}
	case float64:
		if n, ok := number(m["minimum"]); ok && val < n {
			*errs = append(*errs, fmt.Sprintf("%s: %g is less than minimum %g", path, val, n))
		}
		if n, ok := number(m["maximum"]); ok && val > n {
			*errs = append(*errs, fmt.Sprintf("%s: %g is greater than maximum %g", path, val, n))
		}
	case map[string]any:
		if rawRequired, ok := m["required"].([]any); ok {
			for _, item := range rawRequired {
				name, _ := item.(string)
				if _, present := val[name]; !present {
					*errs = append(*errs, fmt.Sprintf("%s: missing required property %q", path, name))
				}
			}
		}
		props, _ := m["properties"].(map[string]any)
		for _, key := range sortedKeys(props) {
			if child, present := val[key]; present {
				v.check(props[key], child, path+"."+key, errs)
			}
		}
		switch ap := m["additionalProperties"].(type) {
		case bool:
			if !ap {
				for _, key := range sortedKeys(val) {
					if _, defined := props[key]; !defined {
						*errs = append(*errs, fmt.Sprintf("%s: unknown property %q", path, key))
					}
				}
			}
		case map[string]any:
			for _, key := range sortedKeys(val) {
				if _, defined := props[key]; !defined {
					v.check(ap, val[key], path+"."+key, errs)
				}
			}
		}
	case []any:
		if items, ok := m["items"]; ok {
			for i, item := range val {
				v.check(items, item, fmt.Sprintf("%s[%d]", path, i), errs)
			}
		}
	}

	if list, ok := m["anyOf"].([]any); ok {
		matches := 0
		for _, sub := range list {
			var subErrs []string
			v.check(sub, value, path, &subErrs)
			if len(subErrs) == 0 {
				matches++
			}
		}
		if matches == 0 {
			*errs = append(*errs, path+": does not match any schema in anyOf")
		}
	}
	if list, ok := m["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range list {
			var subErrs []string
			v.check(sub, value, path, &subErrs)
			if len(subErrs) == 0 {
				matches++
			}
		}
		if matches != 1 {
			*errs = append(*errs, fmt.Sprintf("%s: matches %d schemas in oneOf (want exactly 1)", path, matches))
		}
	}
}

func (v *validator) compile(pattern string) (*regexp.Regexp, error) {
	if re, ok := v.patterns[pattern]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	v.patterns[pattern] = re
	return re, nil
}

// resolve dereferences a local JSON pointer such as "#/$defs/agent".
func (v *validator) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#") {
		return nil, fmt.Errorf("unsupported non-local $ref %q", ref)
	}
	frag := strings.TrimPrefix(ref, "#")
	if frag == "" || frag == "/" {
		return v.root, nil
	}
	if !strings.HasPrefix(frag, "/") {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	cur := v.root
	for _, raw := range strings.Split(strings.TrimPrefix(frag, "/"), "/") {
		tok := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[tok]
			if !ok {
				return nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
	}
	return cur, nil
}

func typeMatches(value any, typ string) bool {
	switch typ {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "number":
		_, ok := value.(float64)
		return ok
	case "integer":
		f, ok := value.(float64)
		return ok && math.Trunc(f) == f
	}
	return true // unknown type name: do not reject
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func number(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func compact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	if len(b) > 80 {
		return string(b[:77]) + "..."
	}
	return string(b)
}
