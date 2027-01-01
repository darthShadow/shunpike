package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// TestDecodePartition puts each decoder through every class of input document,
// built around one minimal and one fully populated message.
func TestDecodePartition(t *testing.T) {
	t.Run("registration", func(t *testing.T) {
		minimal := Registration{NodeKey: NodeKey{2, 1}, DiscoKey: DiscoKey{2, 2}, Endpoints: partitionEndpoints(0)}
		full := partitionRegistration(2, 2)
		largest := partitionRegistration(MaxEndpoints, MaxConfirmations)
		testDecodeClasses(t, maxRegistrationBytes, DecodeRegistration, minimal, full, largest)
	})
	t.Run("netmap", func(t *testing.T) {
		minimal := Netmap{LeaseSeconds: minLeaseSeconds, RefreshSeconds: 1, Hosts: []Host{}}
		full := partitionNetmap(2, 2)
		largest := partitionNetmap(maxHosts, MaxEndpoints)
		testDecodeClasses(t, maxNetmapBytes, DecodeNetmap, minimal, full, largest)
	})
}

func testDecodeClasses[T any](t *testing.T, limit int, decode func(io.Reader) (T, error), minimal, full, largest T) {
	t.Helper()
	// accept fails unless data decodes to exactly want.
	accept := func(t *testing.T, class string, data []byte, want T) {
		t.Helper()
		got, err := decode(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", class, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: decoded %#v, want %#v", class, got, want)
		}
	}
	// refuse fails unless data is refused with want alone and a zero message.
	refuse := func(t *testing.T, class string, data []byte, want error) {
		t.Helper()
		got, err := decode(bytes.NewReader(data))
		if !errors.Is(err, want) {
			t.Fatalf("%s: error = %v, want %v", class, err, want)
		}
		if errors.Is(err, ErrInvalid) && errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s: error %v is both invalid and too large", class, err)
		}
		if !reflect.ValueOf(got).IsZero() {
			t.Fatalf("%s: refused message is not zero: %#v", class, got)
		}
	}
	short, long := partitionJSON(t, minimal), partitionJSON(t, full)

	t.Run("valid", func(t *testing.T) {
		accept(t, "minimal", short, minimal)
		accept(t, "full", long, full)
		accept(t, "largest", partitionJSON(t, largest), largest)
	})
	// The decoders trim whitespace as bytes.TrimSpace does. The single bytes it
	// takes are JSON's four, the vertical tab and the form feed.
	const space = " \t\r\n\v\f"
	t.Run("leading-byte", func(t *testing.T) {
		for b := range 256 {
			data := append([]byte{byte(b)}, short...)
			if strings.IndexByte(space, byte(b)) >= 0 {
				accept(t, "leading space", data, minimal)
				continue
			}
			got, err := decode(bytes.NewReader(data))
			if !errors.Is(err, ErrInvalid) || !reflect.ValueOf(got).IsZero() {
				t.Fatalf("leading byte %#02x: error = %v, want ErrInvalid", b, err)
			}
		}
	})
	t.Run("trailing-byte", func(t *testing.T) {
		for b := range 256 {
			data := append(bytes.Clone(short), byte(b))
			if strings.IndexByte(space, byte(b)) >= 0 {
				accept(t, "trailing space", data, minimal)
				continue
			}
			got, err := decode(bytes.NewReader(data))
			if !errors.Is(err, ErrInvalid) || !reflect.ValueOf(got).IsZero() {
				t.Fatalf("appended byte %#02x: error = %v, want ErrInvalid", b, err)
			}
		}
	})
	t.Run("truncated", func(t *testing.T) {
		for n := range len(long) {
			refuse(t, "prefix "+string(long[:n]), long[:n], ErrInvalid)
		}
	})
	t.Run("not-one-object", func(t *testing.T) {
		object := string(short)
		for class, data := range map[string]string{
			"blank":             space,
			"array":             "[]",
			"wrapped":           "[" + object + "]",
			"string":            `"object"`,
			"number":            "1",
			"true":              "true",
			"false":             "false",
			"null":              "null",
			"byte-order-mark":   "\ufeff" + object,
			"second-object":     object + object,
			"second-after-gap":  object + " {}",
			"value-after":       object + "null",
			"unterminated-next": object + "{",
		} {
			refuse(t, class, []byte(data), ErrInvalid)
		}
	})

	var document any
	if err := json.Unmarshal(long, &document); err != nil {
		t.Fatal(err)
	}
	t.Run("unknown-member", func(t *testing.T) {
		partitionObjects(document, func(object map[string]any) {
			object["x_unknown"] = 1
			refuse(t, "unknown member", partitionJSON(t, document), ErrInvalid)
			delete(object, "x_unknown")
		})
	})
	// No member or element is a boolean, so true is the wrong type at each place.
	t.Run("wrong-type", func(t *testing.T) {
		partitionValues(document, func(place string, set func(any), old any) {
			set(true)
			refuse(t, "true at "+place, partitionJSON(t, document), ErrInvalid)
			set(old)
		})
	})
	t.Run("name-case", func(t *testing.T) {
		var upper any
		if err := json.Unmarshal(long, &upper); err != nil {
			t.Fatal(err)
		}
		partitionObjects(upper, func(object map[string]any) {
			renamed := make(map[string]any, len(object))
			for name, value := range object {
				renamed[strings.ToUpper(name)] = value
			}
			clear(object)
			for name, value := range renamed {
				object[name] = value
			}
		})
		accept(t, "upper-case names", partitionJSON(t, upper), full)
	})
	t.Run("size", func(t *testing.T) {
		pad := func(n int) string { return strings.Repeat(" ", n) }
		object := string(short)
		room := limit - len(object)
		accept(t, "at limit, padded after", []byte(object+pad(room)), minimal)
		accept(t, "at limit, padded before", []byte(pad(room)+object), minimal)
		for class, data := range map[string]string{
			"over, padded after":  object + pad(room+1),
			"over, padded before": pad(room+1) + object,
			"over, trailing data": object + pad(room) + "x",
			"over, not an object": pad(limit + 1),
		} {
			refuse(t, class, []byte(data), ErrTooLarge)
		}
	})
}

func partitionJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// partitionObjects calls visit for every JSON object at any depth of value.
func partitionObjects(value any, visit func(map[string]any)) {
	switch v := value.(type) {
	case map[string]any:
		for _, member := range v {
			partitionObjects(member, visit)
		}
		visit(v)
	case []any:
		for _, element := range v {
			partitionObjects(element, visit)
		}
	}
}

// partitionValues calls visit for every object member and array element at any
// depth of value, with a setter for that place and its present value.
func partitionValues(value any, visit func(place string, set func(any), old any)) {
	switch v := value.(type) {
	case map[string]any:
		for name, member := range v {
			partitionValues(member, visit)
			visit(name, func(x any) { v[name] = x }, member)
		}
	case []any:
		for i, element := range v {
			partitionValues(element, visit)
			visit("element", func(x any) { v[i] = x }, element)
		}
	}
}
