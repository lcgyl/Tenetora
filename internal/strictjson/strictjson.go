// Package strictjson implements the bounded JSON boundary used by new Go
// evidence. Ordinary encoding/json accepts duplicate keys and substitutes
// malformed Unicode; evidence readers must reject both before typed decoding.
package strictjson

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const (
	MaxBytes = 1024 * 1024
	MaxDepth = 64
)

func unicodeEscapes(raw []byte) error {
	quoted := false
	for index := 0; index < len(raw); index++ {
		switch raw[index] {
		case '"':
			quoted = !quoted
		case '\\':
			if !quoted {
				continue
			}
			index++
			if index >= len(raw) {
				return errors.New("incomplete JSON escape")
			}
			if raw[index] != 'u' {
				continue
			}
			if index+4 >= len(raw) {
				return errors.New("incomplete Unicode escape")
			}
			value, err := strconv.ParseUint(string(raw[index+1:index+5]), 16, 16)
			if err != nil {
				return errors.New("invalid Unicode escape")
			}
			index += 4
			if value >= 0xDC00 && value <= 0xDFFF {
				return errors.New("unpaired low surrogate")
			}
			if value >= 0xD800 && value <= 0xDBFF {
				if index+6 >= len(raw) || string(raw[index+1:index+3]) != `\u` {
					return errors.New("unpaired high surrogate")
				}
				low, err := strconv.ParseUint(string(raw[index+3:index+7]), 16, 16)
				if err != nil || low < 0xDC00 || low > 0xDFFF {
					return errors.New("invalid surrogate pair")
				}
				index += 6
			}
		}
	}
	return nil
}

// ObjectFields describes the exact non-null members of a JSON object. A nil
// child accepts any non-null JSON value. A non-nil child describes an object.
type ObjectFields map[string]ObjectFields

func scan(decoder *json.Decoder, depth int, fields ObjectFields, nonNull bool) error {
	if depth > MaxDepth {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if nonNull && token == nil {
		return errors.New("JSON object requires non-null fields")
	}
	if fields != nil && token != json.Delim('{') {
		return errors.New("JSON value must be an object")
	}
	switch token {
	case json.Delim('{'):
		keys := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return errors.New("duplicate or invalid JSON key")
			}
			keys[name] = true
			child, allowed := fields[name]
			if fields != nil && !allowed {
				return errors.New("JSON object has an unknown field")
			}
			if err := scan(decoder, depth+1, child, fields != nil); err != nil {
				return err
			}
		}
		if fields != nil && len(fields) != len(keys) {
			return errors.New("JSON object has missing fields")
		}
		_, err = decoder.Token()
	case json.Delim('['):
		for decoder.More() {
			if err := scan(decoder, depth+1, nil, false); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
	}
	return err
}

// Decode validates the exact document, rejects unknown typed fields, and
// preserves number tokens for callers decoding into interface values.
func Decode(raw []byte, destination any) error { return DecodeBounded(raw, destination, MaxBytes) }

// DecodeBounded permits a caller's explicit finite document budget while
// retaining duplicate-key, Unicode and nesting checks. Evidence keeps1MiB.
func DecodeBounded(raw []byte, destination any, limit int) error {
	return decode(raw, destination, limit, nil)
}

// DecodeObject validates an exact object field schema during the strict scan,
// before decoding the JSON into destination.
func DecodeObject(raw []byte, destination any, fields ObjectFields) error {
	return decode(raw, destination, MaxBytes, fields)
}

func decode(raw []byte, destination any, limit int, fields ObjectFields) error {
	if limit <= 0 || limit > 16*1024*1024 {
		return errors.New("invalid JSON document budget")
	}
	if len(raw) > limit || !utf8.Valid(raw) {
		return errors.New("JSON size or UTF-8 is invalid")
	}
	if err := unicodeEscapes(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scan(decoder, 0, fields, false); err != nil {
		return fmt.Errorf("invalid JSON document: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("JSON document has trailing content")
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	return decoder.Decode(destination)
}

// DecodeFields fixes an exact object schema before encoding/json's typed
// decoding, which otherwise accepts case-insensitive field aliases and null
// into zero-valued scalar fields. Every listed field is required and non-null.
func DecodeFields(raw []byte, destination any, required ...string) error {
	var fields map[string]json.RawMessage
	if err := Decode(raw, &fields); err != nil {
		return err
	}
	if fields == nil || len(fields) != len(required) {
		return errors.New("JSON object has missing or unknown fields")
	}
	for _, name := range required {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("JSON object requires exact non-null fields")
		}
	}
	return Decode(raw, destination)
}

// ObjectValidator reuses the strict lexical decoder between independent
// records. It must be owned by one reader, and consumes no input after Check.
type ObjectValidator struct {
	decoder jsontext.Decoder
	input   bytes.Buffer
}

func (v *ObjectValidator) Check(raw []byte, fields ObjectFields) error {
	if len(raw) > MaxBytes || !utf8.Valid(raw) {
		return errors.New("JSON size or UTF-8 is invalid")
	}
	if err := unicodeEscapes(raw); err != nil {
		return err
	}
	v.input = *bytes.NewBuffer(raw)
	v.decoder.Reset(&v.input)
	if err := scanObject(&v.decoder, 0, fields, false); err != nil {
		return err
	}
	if _, err := v.decoder.ReadToken(); err != io.EOF {
		return errors.New("JSON document has trailing content")
	}
	return nil
}

func scanObject(decoder *jsontext.Decoder, depth int, fields ObjectFields, nonNull bool) error {
	if depth > MaxDepth {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := decoder.ReadToken()
	if err != nil {
		return err
	}
	kind := token.Kind()
	if nonNull && kind == 'n' {
		return errors.New("JSON object requires non-null fields")
	}
	if fields != nil && kind != '{' {
		return errors.New("JSON value must be an object")
	}
	switch kind {
	case '{':
		count := 0
		for decoder.PeekKind() != '}' {
			key, err := decoder.ReadToken()
			if err != nil {
				return err
			}
			var child ObjectFields
			if fields != nil {
				var allowed bool
				child, allowed = fields[key.String()]
				if !allowed {
					return errors.New("JSON object has an unknown field")
				}
			}
			count++
			if err := scanObject(decoder, depth+1, child, fields != nil); err != nil {
				return err
			}
		}
		if fields != nil && len(fields) != count {
			return errors.New("JSON object has missing fields")
		}
		_, err = decoder.ReadToken()
	case '[':
		for decoder.PeekKind() != ']' {
			if err := scanObject(decoder, depth+1, nil, false); err != nil {
				return err
			}
		}
		_, err = decoder.ReadToken()
	}
	return err
}
