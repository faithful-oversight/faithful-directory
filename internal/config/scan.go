// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	if err := scanObject(dec, "", 1, &problems); err != nil {
		return problems, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return problems, errors.New("unexpected data after top-level object")
	}
	return problems, nil
}

func scanObject(dec *json.Decoder, path string, depth int, problems *[]string) error {
	if depth > maxJSONDepth {
		return errors.New("nesting too deep")
	}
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
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate key %q", full)
		}
		seen[key] = struct{}{}
		if err := scanValue(dec, full, key, depth, problems); err != nil {
			return err
		}
	}
	_, err := dec.Token() // closing brace
	return err
}

func scanValue(dec *json.Decoder, full, key string, depth int, problems *[]string) error {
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
			return scanObject(dec, full, depth+1, problems)
		}
		for i := 0; dec.More(); i++ {
			if err := scanValue(dec, fmt.Sprintf("%s[%d]", full, i), key, depth+1, problems); err != nil {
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
