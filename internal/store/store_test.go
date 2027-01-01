package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/egezamb/achilles-fleet-server/internal/report"
)

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// save stores a report of the device with one app per name.
func save(t *testing.T, st *Store, id, fleet string, generatedAt int64, apps ...string) {
	t.Helper()
	r := &report.Report{SchemaVersion: 1, GeneratedAt: generatedAt, FleetID: fleet}
	r.Device.ID = id
	for _, name := range apps {
		r.Apps = append(r.Apps, report.App{Name: &name, Framework: "electron", Runtimes: map[string]string{"electron": "39.0.0"}})
	}
	if out, err := st.Save(context.Background(), r, time.Unix(generatedAt, 0)); err != nil || out != Stored {
		t.Fatalf("save %s: %v %v", id, out, err)
	}
}

// walk lists what EachDevice hands out, as "id:app,app".
func walk(t *testing.T, st *Store, fleet string) string {
	t.Helper()
	return walkFilter(t, st, Filter{FleetID: fleet})
}

func walkFilter(t *testing.T, st *Store, f Filter) string {
	t.Helper()
	var got []string
	err := st.EachDevice(context.Background(), f, func(d Device) error {
		if d.Apps == nil {
			t.Errorf("device %s: apps is nil, which is null in JSON", d.ID)
		}
		var apps []string
		for _, a := range d.Apps {
			apps = append(apps, *a.Name)
		}
		got = append(got, d.ID+":"+strings.Join(apps, ","))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(got, " ")
}

func TestEachDeviceOrder(t *testing.T) {
	st := open(t)
	save(t, st, "old", "a", 100, "z", "y")
	save(t, st, "tie-2", "b", 200, "x")
	save(t, st, "tie-1", "a", 200, "c", "a", "b")
	save(t, st, "no-apps", "a", 300)

	// Newest report first, then by id; apps in the order the agent sent them.
	if got, want := walk(t, st, ""), "no-apps: tie-1:c,a,b tie-2:x old:z,y"; got != want {
		t.Errorf("all fleets:\n got %s\nwant %s", got, want)
	}
	if got, want := walk(t, st, "a"), "no-apps: tie-1:c,a,b old:z,y"; got != want {
		t.Errorf("fleet a:\n got %s\nwant %s", got, want)
	}
	if got := walk(t, st, "nobody"); got != "" {
		t.Errorf("unknown fleet: got %s", got)
	}
}

func TestEachDeviceStopsWhenTheCallbackFails(t *testing.T) {
	st := open(t)
	for _, id := range []string{"1", "2", "3"} {
		save(t, st, id, "a", 100, "app")
	}
	stop, calls := errors.New("stop"), 0
	err := st.EachDevice(context.Background(), Filter{}, func(Device) error {
		calls++
		return stop
	})
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("want the callback's error after 1 call, got %v after %d", err, calls)
	}
}

// Sorting the devices would make SQLite read the whole inventory before the
// first one, which is the memory EachDevice exists to save. Sorting the last
// term only, the apps of one device, is fine.
func TestEachDeviceReadsInIndexOrder(t *testing.T) {
	st := open(t)
	rows, err := st.db.Query("EXPLAIN QUERY PLAN "+eachDevice, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	p := strings.Join(plan, "; ")
	if !strings.Contains(p, "SCAN d USING INDEX devices_newest") ||
		strings.Contains(strings.ReplaceAll(p, "FOR LAST TERM OF ORDER BY", ""), "ORDER BY") {
		t.Fatalf("the devices are sorted, not read in index order: %s", p)
	}
}

func TestRuntimesCountsDevicesAndApps(t *testing.T) {
	st := open(t)
	name := func(s string) *string { return &s }
	for id, d := range map[string]struct {
		fleet string
		apps  []report.App
	}{
		"1": {"a", []report.App{
			{Name: name("Slack"), Framework: "electron", Runtimes: map[string]string{"electron": "37.6.0", "node": "22.9.0"}},
			{Name: name("Discord"), Framework: "electron", Runtimes: map[string]string{"electron": "37.6.0"}},
			{Name: name("Notes"), Framework: "native"},
		}},
		"2": {"b", []report.App{
			{Name: name("Slack"), Framework: "electron", Runtimes: map[string]string{"electron": "37.6.0"}},
			{Framework: "electron", Runtimes: map[string]string{"electron": "39.0.0", "o'dd \"key": "1"}},
		}},
		"3": {"b", nil},
	} {
		r := &report.Report{SchemaVersion: 1, GeneratedAt: 100, FleetID: d.fleet, Apps: d.apps}
		r.Device.ID = id
		if _, err := st.Save(context.Background(), r, time.Unix(100, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for fleet, want := range map[string][]Usage{
		"": {
			{"electron", "37.6.0", 2, 3, []string{"Discord", "Slack"}, 2},
			{"electron", "39.0.0", 1, 1, nil, 0},
			{"node", "22.9.0", 1, 1, []string{"Slack"}, 1},
			{`o'dd "key`, "1", 1, 1, nil, 0},
		},
		"a": {
			{"electron", "37.6.0", 1, 2, []string{"Discord", "Slack"}, 2},
			{"node", "22.9.0", 1, 1, []string{"Slack"}, 1},
		},
		"nobody": nil,
	} {
		got, err := st.Runtimes(context.Background(), fleet)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("fleet %q:\n got %+v\nwant %+v", fleet, got, want)
		}
	}
}

func TestRuntimesCutsTheNamesAndCountsThem(t *testing.T) {
	st := open(t)
	r := &report.Report{SchemaVersion: 1, GeneratedAt: 100}
	r.Device.ID = "1"
	for i := range maxNames + 5 {
		n := fmt.Sprintf("App %02d", i)
		for range 2 { // the same name twice is one name
			r.Apps = append(r.Apps, report.App{Name: &n, Framework: "tauri", Runtimes: map[string]string{"tauri": "2.0.0"}})
		}
	}
	if _, err := st.Save(context.Background(), r, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	got, err := st.Runtimes(context.Background(), "")
	if err != nil || len(got) != 1 || len(got[0].Names) != maxNames || got[0].NameCount != maxNames+5 || got[0].Apps != 2*(maxNames+5) || got[0].Names[0] != "App 00" {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestEachDeviceByRuntime(t *testing.T) {
	st := open(t)
	name := func(s string) *string { return &s }
	app := func(n, runtime, version string) report.App {
		return report.App{Name: name(n), Framework: "electron", Runtimes: map[string]string{runtime: version}}
	}
	for i, d := range []struct {
		id, fleet string
		apps      []report.App
	}{
		{"1", "a", []report.App{app("slack", "electron", "37.6.0"), app("code", "electron", "39.0.0"), app("term", "node", "37.6.0")}},
		{"2", "b", []report.App{app("slack", "electron", "37.6.0")}},
		{"3", "a", []report.App{app("safari", "webkit", "26.5")}},
		{"4", "a", nil},
	} {
		r := &report.Report{SchemaVersion: 1, GeneratedAt: int64(100 - i), FleetID: d.fleet, Apps: d.apps}
		r.Device.ID = d.id
		if _, err := st.Save(context.Background(), r, time.Unix(100, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		f    Filter
		want string
	}{
		{Filter{}, "1:slack,code,term 2:slack 3:safari 4:"},
		{Filter{Runtime: "electron"}, "1:slack,code 2:slack"},
		{Filter{Runtime: "electron", Version: "37.6.0"}, "1:slack 2:slack"},
		{Filter{FleetID: "a", Runtime: "electron", Version: "37.6.0"}, "1:slack"},
		{Filter{Runtime: "electron", Version: "37.6"}, ""},
		{Filter{DeviceID: "1"}, "1:slack,code,term"},
		{Filter{DeviceID: "1", FleetID: "b"}, ""},
		{Filter{Runtime: "electron' OR 1=1 --"}, ""},
	} {
		if got := walkFilter(t, st, c.f); got != c.want {
			t.Errorf("%+v:\n got %s\nwant %s", c.f, got, c.want)
		}
	}
}

func TestSummaries(t *testing.T) {
	st := open(t)
	save(t, st, "old", "a", 100, "z", "y")
	save(t, st, "new", "b", 200, "x")
	save(t, st, "no-apps", "a", 300)
	for fleet, want := range map[string]string{"": "no-apps:0 new:1 old:2", "a": "no-apps:0 old:2", "nobody": ""} {
		list, err := st.Summaries(context.Background(), fleet)
		if err != nil {
			t.Fatal(err)
		}
		if list == nil {
			t.Errorf("fleet %q: a nil list, which is null in JSON", fleet)
		}
		var got []string
		for _, d := range list {
			got = append(got, fmt.Sprintf("%s:%d", d.ID, d.AppCount))
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("fleet %q: got %s, want %s", fleet, g, want)
		}
	}
}

func TestForgetGoesByArrival(t *testing.T) {
	st := open(t)
	for _, d := range []struct {
		id                  string
		generated, received int64
	}{{"gone", 500, 99}, {"slow-clock", 1, 100}, {"current", 200, 200}} {
		r := &report.Report{SchemaVersion: 1, GeneratedAt: d.generated, Apps: []report.App{{Framework: "native"}}}
		r.Device.ID = d.id
		if _, err := st.Save(context.Background(), r, time.Unix(d.received, 0)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := st.Forget(context.Background(), time.Unix(100, 0))
	if err != nil || n != 1 {
		t.Fatalf("Forget = %d, %v; want 1 device", n, err)
	}
	list, err := st.Summaries(context.Background(), "")
	if err != nil || len(list) != 2 || list[0].ID != "current" || list[1].ID != "slow-clock" {
		t.Errorf("left: %+v, %v; want current and slow-clock", list, err)
	}
	// Its apps go too, or the findings would still count them.
	var apps int
	if err := st.db.QueryRow(`SELECT count(*) FROM apps`).Scan(&apps); err != nil || apps != 2 {
		t.Errorf("%d apps left (%v), want 2", apps, err)
	}
	// A device that comes back is stored again, even with an older report than the one forgotten.
	save(t, st, "gone", "a", 400, "app")
	if got := walk(t, st, "a"); got != "gone:app" {
		t.Errorf("after it came back: %s", got)
	}
}
