package main

import "testing"

// TestMultiFlag checks that --namespace accepts both repetition and
// comma-separated lists, and that values() de-duplicates while keeping order.
func TestMultiFlag(t *testing.T) {
	var m multiFlag
	for _, v := range []string{"ci,prod", "prod", " dev , ci "} {
		if err := m.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	got := m.values()
	want := []string{"ci", "prod", "dev"}
	if len(got) != len(want) {
		t.Fatalf("values() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("values()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
