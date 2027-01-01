package match

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		// The agent's own cases (version.rs).
		{"148.0.7778.216", "148.0.7778.216", 0},
		{"148.0.7778.100", "148.0.7778.99", 1},
		{"148.0", "148.0.0.0", 0},
		{"148.0.7778.215", "148.0.7778.216", -1},
		// What is not a number counts as 0.
		{"38.0.0-beta.1", "38.0.0", 1},
		{"v20.11.1", "20.11.1", -1},
		{"", "0.0", 0},
		{" 1.2 ", "1. 2", 0},
		{"99999999999999999999.1", "1", -1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestAffected(t *testing.T) {
	fix := "142.0.0.0"
	for version, want := range map[string]bool{"138.0.7204.251": true, "142.0.0.0": false, "142.0.0.1": false} {
		if got := Affected(version, &fix); got != want {
			t.Errorf("Affected(%q, %q) = %v, want %v", version, fix, got, want)
		}
	}
	if !Affected("999.0", nil) {
		t.Error("an advisory without a fix must affect every version")
	}
}
