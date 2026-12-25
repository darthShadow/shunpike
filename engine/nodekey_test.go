package engine

import "testing"

func TestGenerateNodePrivate(t *testing.T) {
	a := GenerateNodePrivate()
	b := GenerateNodePrivate()
	if a.Public() == b.Public() {
		t.Error("two generated keys have the same public key")
	}
	for name, k := range map[string]NodePrivate{"first": a, "second": b} {
		if k.private().IsZero() || k.Public().IsZero() {
			t.Errorf("%s generated key is unconfigured", name)
		}
		// The scalar is clamped as RFC 7748 specifies, and survives a round trip
		// through NodePrivateFromBytes unchanged.
		raw := k.private().Raw32()
		if raw[0]&7 != 0 || raw[31]&0x80 != 0 || raw[31]&0x40 == 0 {
			t.Errorf("%s generated key %x is not clamped", name, raw)
		}
		if back := NodePrivateFromBytes(raw); back.Public() != k.Public() {
			t.Errorf("%s generated key changed its public key through NodePrivateFromBytes", name)
		}
	}
}
