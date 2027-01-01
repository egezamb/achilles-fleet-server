package vdb

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const good = `{"schema_version":1,"generated_at":1750598400,"products":{"chromium":[
 {"id":"CVE-2026-1234","source":"nvd","summary":"x","severity":"high","fixed_in":"139.0.7258.0",
  "aliases":[],"published":null,"references":[]}]}}`

// Each case breaks one rule of the agent's matcher (serde derive on
// cve::advisory::Advisory and cve::sources::snapshot::Snapshot). The first two
// were confirmed against the agent: its downloader caches them, its matcher
// then fails to parse them and uses no snapshot at all.
func TestValidateMatchesTheAgentsMatcher(t *testing.T) {
	cases := map[string]struct{ from, to string }{
		"missing aliases":   {`"aliases":[],`, ``},
		"moderate severity": {`"high"`, `"moderate"`},
		"missing refs":      {`,"references":[]`, ``},
		"null aliases":      {`"aliases":[]`, `"aliases":null`},
		"number alias":      {`"aliases":[]`, `"aliases":[1]`},
		"null id":           {`"id":"CVE-2026-1234"`, `"id":null`},
		"missing summary":   {`"summary":"x",`, ``},
		"unknown source":    {`"nvd"`, `"mitre"`},
		"numeric fixed_in":  {`"139.0.7258.0"`, `139`},
		"null product list": {`[` + "\n" + ` {`, `null, "x":[{`},
		"empty products":    {`"products":{`, `"products":{},"ignored":{`},
		"schema 2":          {`"schema_version":1`, `"schema_version":2`},
		"no generated_at":   {`"generated_at":1750598400,`, ``},
		// Checked against serde_json in the agent's cve crate (Rust 1.99.1):
		"null schema":        {`"schema_version":1`, `"schema_version":null`},
		"null alias element": {`"aliases":[]`, `"aliases":["a",null]`},
		"duplicate id":       {`"id":"CVE-2026-1234",`, `"id":"CVE-2026-1234","id":"CVE-2",`},
		"capital Products":   {`"products"`, `"Products"`},
		"float generated_at": {`1750598400`, `1750598400.5`},
		"null generated_at":  {`1750598400`, `null`},
		"null products":      {`"products":{"chromium":[` + "\n" + ` {"id":"CVE-2026-1234","source":"nvd","summary":"x","severity":"high","fixed_in":"139.0.7258.0",` + "\n" + `  "aliases":[],"published":null,"references":[]}]}`, `"products":null`},
	}
	if _, err := Validate([]byte(good)); err != nil {
		t.Fatalf("good snapshot rejected: %v", err)
	}
	for name, c := range cases {
		bad := strings.Replace(good, c.from, c.to, 1)
		if bad == good {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Validate([]byte(bad)); err == nil {
			t.Errorf("%s: accepted, but the agent's matcher would drop the snapshot", name)
		}
	}
}

// Optional fields may be absent or null, as serde allows for Option<T>, and
// unknown fields are ignored, as serde does without deny_unknown_fields.
func TestValidateAcceptsWhatTheMatcherAccepts(t *testing.T) {
	ok := map[string]struct{ from, to string }{
		"no severity":    {`"severity":"high",`, ``},
		"null severity":  {`"high"`, `null`},
		"no fixed_in":    {`"fixed_in":"139.0.7258.0",`, ``},
		"no published":   {`"published":null,`, ``},
		"extra field":    {`"summary":"x",`, `"summary":"x","cvss":9.8,`},
		"no schema":      {`"schema_version":1,`, ``},
		"repeated extra": {`"summary":"x",`, `"summary":"x","cvss":1,"cvss":2,`},
	}
	for name, c := range ok {
		if _, err := Validate([]byte(strings.Replace(good, c.from, c.to, 1))); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
}

// write puts body at path with a given mtime, so that two writes in the same
// second are still told apart.
func write(t *testing.T, path, body string, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func current(t *testing.T, f *File) string {
	t.Helper()
	b, _, err := f.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	return string(b)
}

// The file is rewritten in place by the refresh job: a new valid snapshot is
// served on the next request, a broken one or a missing file keeps the last
// good copy, and a later valid one is picked up again.
func TestFileFollowsRewrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vdb.json")
	t0 := time.Unix(1750598400, 0)
	f := NewFile(path, 0)

	if _, _, err := f.Current(); err != ErrUnavailable {
		t.Fatalf("no file yet: want ErrUnavailable, got %v", err)
	}

	write(t, path, good, t0)
	if got := current(t, f); got != good {
		t.Fatalf("first load: got %q", got)
	}

	newer := strings.Replace(good, "CVE-2026-1234", "CVE-2026-5678", 1)
	write(t, path, newer, t0.Add(time.Hour))
	if got := current(t, f); got != newer {
		t.Fatal("a valid rewrite was not picked up")
	}

	write(t, path, `{"products":{}}`, t0.Add(2*time.Hour))
	if got := current(t, f); got != newer {
		t.Fatal("a broken rewrite replaced the last good copy")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := current(t, f); got != newer {
		t.Fatal("a removed file took the last good copy away")
	}

	third := strings.Replace(good, "CVE-2026-1234", "CVE-2026-9999", 1)
	write(t, path, third, t0.Add(3*time.Hour))
	if got := current(t, f); got != third {
		t.Fatal("a valid file after a broken one was not picked up")
	}
}

func TestValidateRejectsDataAfterTheObject(t *testing.T) {
	if _, err := Validate([]byte(good + `{}`)); err == nil {
		t.Error("accepted a second JSON value after the snapshot")
	}
}

func TestAdvisoriesFollowTheServedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vdb.json")
	f := NewFile(path, 24*time.Hour)
	f.now = func() time.Time { return time.Unix(1750598400, 0).Add(time.Hour) }
	if _, _, err := f.Advisories(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no file: err = %v, want ErrUnavailable", err)
	}

	// A field the host added beside id, in another case, is not the id.
	if err := os.WriteFile(path, []byte(strings.Replace(good, `"source"`, `"ID":"other","source"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, info, err := f.Advisories()
	if err != nil {
		t.Fatal(err)
	}
	list := got["chromium"]
	if len(list) != 1 || list[0].ID != "CVE-2026-1234" || *list[0].FixedIn != "139.0.7258.0" || *list[0].Severity != "high" || list[0].Published != nil {
		t.Errorf("advisories = %+v", got)
	}
	if info.Advisories != 1 {
		t.Errorf("info = %+v, want 1 advisory", info)
	}

	// A broken rewrite keeps the last good copy, for the devices and here.
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, err := f.Advisories(); err != nil || len(got["chromium"]) != 1 {
		t.Errorf("after a broken rewrite: %+v, %v", got, err)
	}

	f.now = func() time.Time { return time.Unix(1750598400, 0).Add(25 * time.Hour) }
	if got, _, err := f.Advisories(); !errors.Is(err, ErrUnavailable) || got != nil {
		t.Errorf("stale snapshot: %+v, %v; want ErrUnavailable", got, err)
	}
}
