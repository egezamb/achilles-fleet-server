package report

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var now = time.Unix(1750598400, 0)

const good = `{"schema_version":1,"generated_at":1750598400,"fleet_id":"acme",
 "device":{"id":"dev-1","hostname":"mac-1","os":"macos","arch":"aarch64","app_version":"0.4.0"},
 "apps":[{"name":"Slack","bundle_id":"com.tinyspeck.slackmacgap","bundle_version":"4.41",
  "framework":"electron","runtimes":{"electron":"33.2.0","chromium":"130.0.6723.137"}}]}`

func TestDecodeAcceptsAReport(t *testing.T) {
	rep, err := Decode(strings.NewReader(good), now)
	if err != nil {
		t.Fatalf("good report rejected: %v", err)
	}
	if rep.Device.ID != "dev-1" || len(rep.Apps) != 1 || rep.Apps[0].Runtimes["electron"] != "33.2.0" {
		t.Fatalf("decoded wrongly: %+v", rep)
	}
}

// Each case breaks one rule; the collector answers it with 400, so the
// report never reaches the database.
func TestDecodeRejects(t *testing.T) {
	cases := map[string]struct{ from, to string }{
		"schema 2":            {`"schema_version":1`, `"schema_version":2`},
		"no schema":           {`"schema_version":1,`, ``},
		"zero generated_at":   {`"generated_at":1750598400`, `"generated_at":0`},
		"negative time":       {`"generated_at":1750598400`, `"generated_at":-5`},
		"a day and 1s ahead":  {`"generated_at":1750598400`, `"generated_at":1750684801`},
		"empty device id":     {`"id":"dev-1"`, `"id":""`},
		"blank device id":     {`"id":"dev-1"`, `"id":"   "`},
		"long device id":      {`"id":"dev-1"`, `"id":"` + strings.Repeat("d", maxDeviceLen+1) + `"`},
		"empty framework":     {`"framework":"electron"`, `"framework":""`},
		"unknown framework":   {`"framework":"electron"`, `"framework":"unknown"`},
		"not JSON":            {`{"schema_version"`, `<"schema_version"`},
		"string generated_at": {`"generated_at":1750598400`, `"generated_at":"1750598400"`},
	}
	for name, c := range cases {
		bad := strings.Replace(good, c.from, c.to, 1)
		if bad == good {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Decode(strings.NewReader(bad), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeRejectsTrailingData(t *testing.T) {
	if _, err := Decode(strings.NewReader(good+`{}`), now); err == nil {
		t.Fatal("a body with a second JSON value was accepted")
	}
}

// A clock up to a day fast still reports; only beyond that is it refused.
func TestDecodeAllowsADayOfClockSkew(t *testing.T) {
	ahead := strings.Replace(good, `"generated_at":1750598400`, `"generated_at":1750684800`, 1)
	if _, err := Decode(strings.NewReader(ahead), now); err != nil {
		t.Fatalf("a report 24 hours ahead was rejected: %v", err)
	}
}

// Unknown fields are ignored, so a newer agent that adds one still reports.
func TestDecodeIgnoresUnknownFields(t *testing.T) {
	extra := strings.Replace(good, `"fleet_id":"acme"`, `"fleet_id":"acme","battery":"87%"`, 1)
	if _, err := Decode(strings.NewReader(extra), now); err != nil {
		t.Fatalf("unknown field rejected: %v", err)
	}
}

func TestValidateLimitsTheAppList(t *testing.T) {
	r := Report{SchemaVersion: 1, GeneratedAt: now.Unix(), Device: Device{ID: "d"}}
	r.Apps = make([]App, maxApps)
	for i := range r.Apps {
		r.Apps[i].Framework = "tauri"
	}
	if err := r.Validate(now); err != nil {
		t.Fatalf("%d apps rejected: %v", maxApps, err)
	}
	r.Apps = append(r.Apps, App{Framework: "tauri"})
	if err := r.Validate(now); err == nil {
		t.Fatalf("%d apps accepted", maxApps+1)
	}

	r.Apps = []App{{Framework: "tauri", Runtimes: map[string]string{}}}
	for i := 0; i <= maxRuntimes; i++ {
		r.Apps[0].Runtimes[strings.Repeat("r", i+1)] = "1"
	}
	if err := r.Validate(now); err == nil {
		t.Fatalf("an app with %d runtimes accepted", maxRuntimes+1)
	}
}

// Over-long strings are cut, not refused, so the device keeps reporting. A
// cut never splits a UTF-8 character, and unusable runtime keys are dropped.
func TestValidateClipsLongFields(t *testing.T) {
	// One ASCII byte, then 2-byte characters: byte maxFieldLen falls inside one.
	long := "a" + strings.Repeat("é", maxFieldLen)
	name := long
	r := Report{
		SchemaVersion: 1, GeneratedAt: now.Unix(),
		Device: Device{ID: "d", Hostname: long},
		Apps: []App{{
			Name: &name, Framework: "electron",
			Runtimes: map[string]string{"electron": long, "": "1", strings.Repeat("k", maxFieldLen+1): "1"},
		}},
	}
	if err := r.Validate(now); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	for field, s := range map[string]string{
		"hostname": r.Device.Hostname, "name": *r.Apps[0].Name, "runtime": r.Apps[0].Runtimes["electron"],
	} {
		if len(s) > maxFieldLen || !utf8.ValidString(s) {
			t.Errorf("%s: %d bytes, valid UTF-8 %v", field, len(s), utf8.ValidString(s))
		}
	}
	if len(r.Apps[0].Runtimes) != 1 {
		t.Errorf("runtimes kept %d keys, want only electron", len(r.Apps[0].Runtimes))
	}
}

// Spaces around the ID do not count against its length, so they must not be stored either.
func TestDecodeTrimsTheDeviceID(t *testing.T) {
	rep, err := Decode(strings.NewReader(strings.Replace(good, `"id":"dev-1"`, `"id":"`+strings.Repeat(" ", 2*maxDeviceLen)+`dev-1 "`, 1)), now)
	if err != nil || rep.Device.ID != "dev-1" {
		t.Fatalf("device.id = %.40q, %v; want dev-1", rep.Device.ID, err)
	}
}
