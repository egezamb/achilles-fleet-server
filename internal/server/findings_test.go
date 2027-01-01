package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egezamb/achilles-fleet-server/internal/store"
	"github.com/egezamb/achilles-fleet-server/internal/vdb"
)

// snapshotFile writes a snapshot of two products: electron, with one advisory
// per severity, and chromium.
func snapshotFile(t *testing.T, generatedAt time.Time) string {
	t.Helper()
	adv := func(id, severity, fixedIn string) string {
		return fmt.Sprintf(`{"id":%q,"source":"osv","summary":"s","severity":%s,"fixed_in":%s,"aliases":[],"references":[]}`, id, severity, fixedIn)
	}
	body := fmt.Sprintf(`{"schema_version":1,"generated_at":%d,"products":{"electron":[%s],"chromium":[%s]}}`, generatedAt.Unix(),
		strings.Join([]string{
			adv("E-unrated", "null", "null"), adv("E-low", `"low"`, `"38.0.0"`),
			adv("E-critical", `"critical"`, `"36.0.0"`), adv("E-high", `"high"`, `"38.0.0"`),
		}, ","), adv("C-medium", `"medium"`, `"131.0.0.0"`))
	path := filepath.Join(t.TempDir(), "vdb.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func reportOf(device, fleet string, apps string) string {
	return fmt.Sprintf(`{"schema_version":1,"generated_at":%d,"fleet_id":%q,"device":{"id":%q},"apps":[%s]}`, time.Now().Unix(), fleet, device, apps)
}

func TestFindingsMatchTheInventory(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, vdb.NewFile(snapshotFile(t, time.Now()), 0))
	for _, body := range []string{
		reportOf("1", "a", `{"name":"Old","framework":"electron","runtimes":{"electron":"35.1.0","node":"22.9.0"}},
			{"name":"Mid","framework":"electron","runtimes":{"electron":"37.6.0"}}`),
		reportOf("2", "b", `{"name":"Mid","framework":"electron","runtimes":{"electron":"37.6.0"}},
			{"name":"Embed","framework":"cef","runtimes":{"cef":"130.1.18+g5e85b92+chromium-130.0.6723.117"}},
			{"name":"Blank","framework":"cef","runtimes":{"cef":"unknown"}},
			{"name":"Fixed","framework":"chromiumbrowser","runtimes":{"chromium":"131.0.0.0"}}`),
	} {
		if rec := do(t, h, "POST", "/v1/reports", reportToken, body); rec.Code/100 != 2 {
			t.Fatalf("POST: %d %s", rec.Code, rec.Body)
		}
	}

	get := func(query string) (Findings, string) {
		t.Helper()
		rec := do(t, h, "GET", "/v1/findings"+query, readToken, "")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("GET /v1/findings%s: %d %s", query, rec.Code, rec.Body)
		}
		var out Findings
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, f := range out.Findings {
			lines = append(lines, fmt.Sprintf("%s %s on %d (%s): %s", f.Runtime.Runtime, f.Version, f.Devices, strings.Join(f.AppNames, ","), strings.Join(f.Advisories, ",")))
			for _, id := range f.Advisories {
				if !slices.ContainsFunc(out.Advisories[f.Product], func(a vdb.Advisory) bool { return a.ID == id }) {
					t.Errorf("%s names %s, which is not in advisories.%s", f.Version, id, f.Product)
				}
			}
		}
		for _, r := range out.NotCovered {
			lines = append(lines, fmt.Sprintf("not covered: %s %s on %d", r.Runtime, r.Version, r.Devices))
		}
		return out, strings.Join(lines, "\n")
	}

	// Worst first; the fixed Chromium is no finding; an unusable CEF version and
	// Node, which the snapshot does not cover, are said to be unchecked.
	out, got := get("")
	want := `electron 35.1.0 on 1 (Old): E-critical,E-high,E-low,E-unrated
electron 37.6.0 on 2 (Mid): E-high,E-low,E-unrated
cef 130.1.18+g5e85b92+chromium-130.0.6723.117 on 1 (Embed): C-medium
not covered: cef unknown on 1
not covered: node 22.9.0 on 1`
	if got != want {
		t.Errorf("all fleets:\n%s\nwant:\n%s", got, want)
	}
	if len(out.Advisories["electron"]) != 4 || len(out.Advisories["chromium"]) != 1 {
		t.Errorf("advisories = %+v, want each one once", out.Advisories)
	}
	if strings.Join(out.Products, ",") != "chromium,electron" || out.SnapshotGeneratedAt == 0 {
		t.Errorf("products = %v, generated at %d", out.Products, out.SnapshotGeneratedAt)
	}

	if _, got := get("?fleet_id=b"); strings.Contains(got, "35.1.0") || !strings.Contains(got, "electron 37.6.0 on 1") {
		t.Errorf("fleet b:\n%s", got)
	}
}

// A report token is on every device, so what one report can make the server
// answer must stay bounded, and a cut list must say so.
func TestFindingsStayBounded(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, vdb.NewFile(snapshotFile(t, time.Now()), 0))
	var apps []string
	for i := range maxRows + 7 {
		apps = append(apps, fmt.Sprintf(`{"name":"App %d","framework":"electron","runtimes":{"electron":"1.0.%d","node":"1.0.%d","chromium":"1.0"}}`, i, i, i))
	}
	apps = append(apps, `{"name":"App 1","framework":"electron","runtimes":{"chromium":"1.0"}}`)
	if rec := do(t, h, "POST", "/v1/reports", reportToken, reportOf("1", "a", strings.Join(apps, ","))); rec.Code/100 != 2 {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body)
	}
	var out Findings
	if err := json.Unmarshal(do(t, h, "GET", "/v1/findings", readToken, "").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// 507 electron versions and one of chromium are findings, 507 of node are not covered.
	if len(out.Findings) != maxRows || len(out.NotCovered) != maxRows || out.Omitted != 8+7 {
		t.Errorf("%d findings, %d not covered, %d omitted", len(out.Findings), len(out.NotCovered), out.Omitted)
	}
	if len(out.Advisories["electron"]) != 4 {
		t.Errorf("%d electron advisories, want each of the 4 once", len(out.Advisories["electron"]))
	}

	// The names are cut too, and counted without repeats.
	only := do(t, h, "GET", "/v1/findings?fleet_id=b", readToken, "").Body.String()
	if !strings.Contains(only, `"omitted":0`) {
		t.Errorf("another fleet: %s", only)
	}
	used := findings([]store.Usage{{Runtime: "electron", Version: "1.0", Apps: 30, Names: []string{"Slack"}, NameCount: 1}}, map[string][]vdb.Advisory{"electron": {{ID: "E"}}})
	if f := used.Findings[0]; f.AppNameCount != 1 || len(f.AppNames) != 1 {
		t.Errorf("one app on thirty devices: %d of %d names", len(f.AppNames), f.AppNameCount)
	}
}

// Empty lists are [], so a client can loop over them without a null check.
func TestFindingsOfAnEmptyFleet(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, vdb.NewFile(snapshotFile(t, time.Now()), 0))
	body := do(t, h, "GET", "/v1/findings", readToken, "").Body.String()
	if !strings.Contains(body, `"findings":[]`) || !strings.Contains(body, `"not_covered":[]`) {
		t.Errorf("body = %s", body)
	}
}

func TestFindingsNeedTheReadTokenAndASnapshot(t *testing.T) {
	fresh := vdb.NewFile(snapshotFile(t, time.Now()), 0)
	stale := vdb.NewFile(snapshotFile(t, time.Now().Add(-48*time.Hour)), 24*time.Hour)
	for name, c := range map[string]struct {
		cfg   Config
		file  *vdb.File
		token string
		want  int
	}{
		"read API off":   {Config{}, fresh, readToken, http.StatusNotFound},
		"report token":   {Config{ReadToken: readToken}, fresh, reportToken, http.StatusUnauthorized},
		"no token":       {Config{ReadToken: readToken}, fresh, "", http.StatusUnauthorized},
		"no snapshot":    {Config{ReadToken: readToken}, nil, readToken, http.StatusNotFound},
		"stale snapshot": {Config{ReadToken: readToken}, stale, readToken, http.StatusServiceUnavailable},
	} {
		if rec := do(t, newServer(t, c.cfg, c.file), "GET", "/v1/findings", c.token, ""); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}
