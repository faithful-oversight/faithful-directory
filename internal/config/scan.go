// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

const maxJSONDepth = 16

// secretLikeTokens mark a key as holding a secret when matched against the
// lower-cased key with separators removed.
var secretLikeTokens = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey",
	"privatekey", "passphrase", "credential",
}

func secretLike(key string) bool {
	k := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(key))
	for _, t := range secretLikeTokens {
		if strings.Contains(k, t) {
			return true
		}
	}
	return false
}

// scanJSON walks data once to find duplicate keys, trailing data and inline
// secrets. Secret values are never included in the output, only key paths.
// It returns policy problems and, separately, a parse error.
func scanJSON(data []byte) (problems []string, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("top-level value must be an object")
	}
	if err := scanObject(dec, "", 1, reflect.TypeFor[Config](), &problems); err != nil {
		return problems, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return problems, errors.New("unexpected data after top-level object")
	}
	return problems, nil
}

// schemaFields returns the exact JSON key names of a struct type and the
// type of each, or nil when t is not a struct.
func schemaFields(t reflect.Type) map[string]reflect.Type {
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			out[name] = t.Field(i).Type
		}
	}
	return out
}

// anyType stands for "no schema known"; schemaFields returns nil for it.
var anyType = reflect.TypeFor[any]()

// schemaChild returns the schema type for key, or an error when key matches a
// schema field only by case. Keys the schema does not know are left to the
// strict decoder, which rejects them.
func schemaChild(fields map[string]reflect.Type, key, full string) (reflect.Type, error) {
	if fields == nil {
		return anyType, nil
	}
	if ft, exact := fields[key]; exact {
		return ft, nil
	}
	for name := range fields {
		if strings.EqualFold(name, key) {
			return anyType, fmt.Errorf("key %q must be written exactly as %q", full, name)
		}
	}
	return anyType, nil
}

// scanObject checks one object. encoding/json matches keys to fields without
// regard to case, so this also rejects keys that differ from the schema only
// by case, and keys that differ from each other only by case (which would
// otherwise let a later spelling silently override an earlier one).
func scanObject(dec *json.Decoder, path string, depth int, schema reflect.Type, problems *[]string) error {
	if depth > maxJSONDepth {
		return errors.New("nesting too deep")
	}
	fields := schemaFields(schema)
	seen := map[string]struct{}{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kt.(string)
		if !ok {
			return errors.New("object key is not a string")
		}
		full := key
		if path != "" {
			full = path + "." + key
		}
		folded := strings.ToLower(key)
		if _, dup := seen[folded]; dup {
			return fmt.Errorf("duplicate key %q (keys are compared without regard to case)", full)
		}
		seen[folded] = struct{}{}
		child, err := schemaChild(fields, key, full)
		if err != nil {
			return err
		}
		if err := scanValue(dec, full, key, depth, child, problems); err != nil {
			return err
		}
	}
	_, err := dec.Token() // closing brace
	return err
}

func scanValue(dec *json.Decoder, full, key string, depth int, schema reflect.Type, problems *[]string) error {
	if depth > maxJSONDepth {
		return errors.New("nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			return scanObject(dec, full, depth+1, schema, problems)
		}
		for i := 0; dec.More(); i++ {
			if err := scanValue(dec, fmt.Sprintf("%s[%d]", full, i), key, depth+1, anyType, problems); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case nil:
		return nil
	default:
		lk := strings.ToLower(key)
		if secretLike(key) && !strings.HasSuffix(lk, "_file") {
			*problems = append(*problems, full+
				": inline secrets are not accepted; put the secret in a file with mode 0600 and set the matching *_file key")
		}
		return nil
	}
}
