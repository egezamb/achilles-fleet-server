// Package match decides which advisories of a VDB snapshot apply to a runtime a
// device reported, by the rule the Achilles agent uses for the same snapshot
// (crates/cve/src/version.rs and sources/snapshot.rs in
// crabnebula-dev/achilles), so the server and the device name the same ones.
package match

import (
	"cmp"
	"strconv"
	"strings"
)

// Compare compares two dotted versions component by component, as numbers. A
// missing component and one that is not a number both count as 0, so 148.0 is
// 148.0.0.0 and 38.0.0-beta.1 is 38.0.0.1. These are the agent's rules:
// Chromium and Node versions are not strict semver.
func Compare(a, b string) int {
	as, bs := strings.Split(strings.TrimSpace(a), "."), strings.Split(strings.TrimSpace(b), ".")
	for i := range max(len(as), len(bs)) {
		if c := cmp.Compare(component(as, i), component(bs, i)); c != 0 {
			return c
		}
	}
	return 0
}

func component(parts []string, i int) uint64 {
	if i >= len(parts) {
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSpace(parts[i]), 10, 64)
	if err != nil {
		return 0 // ParseUint returns the largest value for an overflow; the agent counts it as 0
	}
	return n
}

// Affected reports whether a version is below the fix. An advisory with no
// known fix (nil) affects every version.
func Affected(version string, fixedIn *string) bool {
	return fixedIn == nil || Compare(version, *fixedIn) < 0
}
