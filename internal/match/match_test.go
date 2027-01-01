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

func TestProduct(t *testing.T) {
	for _, c := range []struct {
		runtime, version, product, want string
		ok                              bool
	}{
		{"electron", "37.6.0", "electron", "37.6.0", true},
		{"node", " 22.9.0 ", "node", "22.9.0", true},
		{"electron", " ", "electron", "", false},
		// The agent's CEF cases (lib.rs).
		{"cef", "130.1.18+g5e85b92+chromium-130.0.6723.117", "chromium", "130.0.6723.117", true},
		{"cef", "130.0.6723.117", "chromium", "130.0.6723.117", true},
		{"cef", "unknown", "chromium", "", false},
		{"cef", "", "chromium", "", false},
		{"cef", "130", "chromium", "", false},
		{"cef", "1.2+chromium-130..1", "chromium", "", false},
		{"cef", "1.2+chromium-130.0.6723.117+arm64", "chromium", "130.0.6723.117", true},
	} {
		product, v, ok := Product(c.runtime, c.version)
		if product != c.product || v != c.want || ok != c.ok {
			t.Errorf("Product(%q, %q) = %q, %q, %v; want %q, %q, %v", c.runtime, c.version, product, v, ok, c.product, c.want, c.ok)
		}
	}
}
