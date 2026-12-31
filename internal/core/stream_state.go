package core

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Stream arrays and structs instead of allocating a second copy of the entire
// database on every save. Values such as time.Time retain their JSON contract.
func writeState(w io.Writer, state State) error {
	b := bufio.NewWriterSize(w, 64*1024)
	if err := streamJSON(b, reflect.ValueOf(state)); err != nil {
		return err
	}
	return b.Flush()
}

func readState(r io.Reader, state *State) error {
	reader := bufio.NewReader(r)
	if _, err := reader.Peek(1); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	dec := json.NewDecoder(reader)
	if err := readJSONValue(dec, reflect.ValueOf(state).Elem()); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing state data: %v", err)
	}
	return nil
}
func readJSONValue(dec *json.Decoder, v reflect.Value) error {
	if _, ok := v.Addr().Interface().(json.Unmarshaler); ok {
		return dec.Decode(v.Addr().Interface())
	}
	if v.Kind() != reflect.Struct && v.Kind() != reflect.Slice {
		return dec.Decode(v.Addr().Interface())
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token == nil {
		v.SetZero()
		return nil
	}
	if v.Kind() == reflect.Struct {
		if token != json.Delim('{') {
			return fmt.Errorf("expected state object")
		}
		fields := map[string]int{}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if f.PkgPath != "" {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "" {
				name = f.Name
			}
			fields[name] = i
		}
		for dec.More() {
			key, e := dec.Token()
			if e != nil {
				return e
			}
			index, ok := fields[key.(string)]
			if !ok {
				var skip json.RawMessage
				if e = dec.Decode(&skip); e != nil {
					return e
				}
				continue
			}
			if e = readJSONValue(dec, v.Field(index)); e != nil {
				return e
			}
		}
	} else {
		if token != json.Delim('[') {
			return fmt.Errorf("expected state array")
		}
		v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		for dec.More() {
			item := reflect.New(v.Type().Elem()).Elem()
			// Stream one record at a time. encoding/json caches its field
			// metadata, avoiding per-field tokenization on large histories.
			if e := dec.Decode(item.Addr().Interface()); e != nil {
				return e
			}
			v.Set(reflect.Append(v, item))
		}
	}
	_, err = dec.Token()
	return err
}
func streamJSON(w io.Writer, v reflect.Value) error {
	write := func(s string) error { _, err := io.WriteString(w, s); return err }
	if v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return write("null")
		}
		return streamJSON(w, v.Elem())
	}
	if v.CanInterface() {
		if _, ok := v.Interface().(json.Marshaler); ok {
			return json.NewEncoder(w).Encode(v.Interface())
		}
	}
	switch v.Kind() {
	case reflect.Struct:
		if err := write("{"); err != nil {
			return err
		}
		first := true
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if f.PkgPath != "" {
				continue
			}
			tag := strings.Split(f.Tag.Get("json"), ",")
			name := tag[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			fv := v.Field(i)
			omit := len(tag) > 1 && tag[1] == "omitempty"
			if omit && (fv.IsZero() || ((fv.Kind() == reflect.Slice || fv.Kind() == reflect.Map || fv.Kind() == reflect.String) && fv.Len() == 0)) {
				continue
			}
			if !first {
				if err := write(","); err != nil {
					return err
				}
			}
			first = false
			if err := json.NewEncoder(w).Encode(name); err != nil {
				return err
			}
			if err := write(":"); err != nil {
				return err
			}
			if err := streamJSON(w, fv); err != nil {
				return err
			}
			if a, ok := w.(interface{ align() error }); ok && v.Type() == reflect.TypeOf(State{}) {
				if err := a.align(); err != nil {
					return err
				}
			}
		}
		return write("}")
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return write("null")
		}
		if err := write("["); err != nil {
			return err
		}
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				if err := write(","); err != nil {
					return err
				}
			}
			if err := streamJSON(w, v.Index(i)); err != nil {
				return err
			}
		}
		return write("]")
	default:
		return json.NewEncoder(w).Encode(v.Interface())
	}
}
