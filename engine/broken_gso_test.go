package engine

import "testing"

// A wrong parse shows no error: uploads on an affected kernel are only slow.
func TestBrokenGSO(t *testing.T) {
	for _, tc := range []struct {
		release, signature string
		want               bool
	}{
		{"6.17.0-41-generic", "", false},
		{"7.0-rc1", "", true},
		{"7.0.0-34-generic", "", true},
		{"7.0.10", "", true},
		{"7.0.11", "", false},
		{"7.0.14-14-pve", "", false},
		{"7.1", "", false},
		{"", "", false},
		{"7.0.0-14-generic", "Ubuntu 7.0.0-14.14-generic 7.0.0\n", true},
		{"7.0.0-31-generic", "Ubuntu 7.0.0-31.31-generic 7.0.14\n", false},
		{"7.0.5", "unreadable\n", true},
		{"6.12.0-253.el10.x86_64", "", false},
		{"6.12.0-254.el10.x86_64", "", true},
		{"6.12.0-264.9.1.el10_3.x86_64", "", true},
		{"6.12.0-284.38.el10nv.aarch64", "", true},
		{"6.12.0-298.el10.x86_64", "", true},
		{"6.12.0-299.el10.x86_64", "", false},
		{"6.12.0-264.1.1.el10uek.x86_64", "", false},
	} {
		if got := brokenGSO(tc.release, tc.signature); got != tc.want {
			t.Errorf("brokenGSO(%q, %q) = %t, want %t", tc.release, tc.signature, got, tc.want)
		}
	}
}
