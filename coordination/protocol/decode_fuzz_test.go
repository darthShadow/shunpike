package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"
)

// FuzzDecodeRegistration checks what every input does to the registration
// decoder, starting from the shared vectors and testdata/fuzz.
func FuzzDecodeRegistration(f *testing.F) {
	addVectorSeeds(f, "registration")
	f.Fuzz(func(t *testing.T, input []byte) {
		checkDecoded(t, input, maxRegistrationBytes, DecodeRegistration, Registration.Validate)
	})
}

// FuzzDecodeNetmap does the same for the netmap decoder, and checks that the
// order of an accepted netmap's hosts, regions and endpoints leaves its version
// unchanged.
func FuzzDecodeNetmap(f *testing.F) {
	addVectorSeeds(f, "netmap")
	f.Fuzz(func(t *testing.T, input []byte) {
		m, accepted := checkDecoded(t, input, maxNetmapBytes, DecodeNetmap, Netmap.Validate)
		if !accepted {
			return
		}
		want := NetmapVersion(m)
		slices.Reverse(m.Hosts)
		slices.Reverse(m.Regions)
		for i := range m.Hosts {
			slices.Reverse(m.Hosts[i].Endpoints)
		}
		if got := NetmapVersion(m); got != want {
			t.Fatalf("reversed netmap version = %q, want %q", got, want)
		}
	})
}

// addVectorSeeds adds the small vector inputs; mutating the large ones is slow.
func addVectorSeeds(f *testing.F, name string) {
	f.Helper()
	data, err := os.ReadFile("../vectors/" + name + ".json")
	if err != nil {
		f.Fatal(err)
	}
	var vectors []documentVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		f.Fatal(err)
	}
	for _, v := range vectors {
		if len(v.Body) <= 4<<10 {
			f.Add(append([]byte(v.Body), v.Suffix...))
		}
	}
}

// checkDecoded checks a decoder's promises on input: a refusal carries one of
// the two errors and a zero message; an accepted input is one object within the
// limit whose message is valid and survives encoding again.
func checkDecoded[T any](t *testing.T, input []byte, limit int, decode func(io.Reader) (T, error), validate func(T) error) (T, bool) {
	t.Helper()
	got, err := decode(bytes.NewReader(input))
	if err != nil {
		want, other := ErrInvalid, ErrTooLarge
		if len(input) > limit {
			want, other = ErrTooLarge, ErrInvalid
		}
		if !errors.Is(err, want) || errors.Is(err, other) {
			t.Fatalf("error = %v, want %v alone", err, want)
		}
		if !reflect.ValueOf(got).IsZero() {
			t.Fatalf("refused message is not zero: %#v", got)
		}
		return got, false
	}
	object := bytes.TrimSpace(input)
	if len(input) > limit || !json.Valid(object) || object[0] != '{' {
		t.Fatalf("accepted %d bytes that are not one object within %d: %q", len(input), limit, input)
	}
	if err := validate(got); err != nil {
		t.Fatalf("accepted message is invalid: %v", err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	// Escaping can carry an accepted message's encoding past the limit.
	if len(encoded) > limit {
		return got, true
	}
	again, err := decode(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("encoded message %s is refused: %v", encoded, err)
	}
	if second, err := json.Marshal(again); err != nil || !bytes.Equal(second, encoded) {
		t.Fatalf("encoding changes from %s to %s (%v)", encoded, second, err)
	}
	return got, true
}
