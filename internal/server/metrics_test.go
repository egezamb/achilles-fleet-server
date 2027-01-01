package server

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/egezamb/achilles-fleet-server/internal/vdb"
)

func metrics(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := do(t, h, "GET", "/metrics", "", "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("GET /metrics: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	return rec.Body.String()
}

func TestMetricsCountReportsByOutcome(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, nil)
	before := metrics(t, h)
	// A time of 0 would read as "the last report was in 1970".
	if !strings.Contains(before, "fleet_devices 0\n") || strings.Contains(before, "fleet_last_report") || strings.Contains(before, "fleet_vdb") {
		t.Errorf("empty server:\n%s", before)
	}

	report := docReport(t)
	do(t, h, "POST", "/v1/reports", reportToken, report)
	do(t, h, "POST", "/v1/reports", reportToken, strings.Replace(report, "1750598400", "1750598399", 1))
	do(t, h, "POST", "/v1/reports", reportToken, "{}")
	do(t, h, "POST", "/v1/reports", reportToken, "nonsense")
	do(t, h, "POST", "/v1/reports", "wrong", report)

	got := metrics(t, h)
	for _, want := range []string{
		"fleet_devices 1", `fleet_reports_total{outcome="stored"} 1`, `fleet_reports_total{outcome="stale"} 1`,
		`fleet_reports_total{outcome="rejected"} 2`, `fleet_reports_total{outcome="unauthorized"} 1`, `fleet_reports_total{outcome="failed"} 0`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	// No token guards this, so nothing a device reported may be in it.
	for _, secret := range []string{"Janes-MacBook-Pro", "acme-corp", "Discord", "f1e2d3c4"} {
		if strings.Contains(got, secret) {
			t.Errorf("metrics show %q", secret)
		}
	}
	line := regexp.MustCompile(`^(# (HELP|TYPE) fleet_[a-z_]+ .+|fleet_[a-z_]+(\{outcome="[a-z]+"\})? \d+)$`)
	for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if !line.MatchString(l) {
			t.Errorf("not in the text format: %q", l)
		}
	}
}

func TestMetricsSayWhenTheSnapshotIsWithheld(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	for name, c := range map[string]struct {
		file *vdb.File
		want []string
	}{
		"fresh":   {vdb.NewFile(snapshotFile(t, time.Now()), 24*time.Hour), []string{"fleet_vdb_servable 1\n", "fleet_vdb_advisories 5\n"}},
		"stale":   {vdb.NewFile(snapshotFile(t, old), 24*time.Hour), []string{"fleet_vdb_servable 0\n", "fleet_vdb_generated_timestamp_seconds"}},
		"no file": {vdb.NewFile("missing.json", 0), []string{"fleet_vdb_servable 0\n"}},
	} {
		got := metrics(t, newServer(t, Config{}, c.file))
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in:\n%s", name, want, got)
			}
		}
		if name == "no file" && strings.Contains(got, "generated_timestamp") {
			t.Errorf("no file, but a build time:\n%s", got)
		}
	}
}
