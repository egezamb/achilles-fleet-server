package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
)

// reportCounts counts what happened to the reports since the start.
type reportCounts struct {
	stored, stale, unauthorized, rejected, failed atomic.Uint64
}

// getMetrics answers in the Prometheus text format. It holds counts only, no
// device, fleet or app name, so it needs no token; the chart's ingress does
// not expose it.
func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request) {
	devices, last, err := s.store.Count(r.Context())
	if err != nil {
		slog.Error("count devices", "err", err)
		fail(w, http.StatusInternalServerError, "could not read the inventory")
		return
	}
	var b strings.Builder
	metric := func(name, kind, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }

	metric("fleet_devices", "gauge", "Devices in the inventory.")
	fmt.Fprintf(&b, "fleet_devices %d\n", devices)
	if devices > 0 {
		metric("fleet_last_report_timestamp_seconds", "gauge", "When the last stored report arrived.")
		fmt.Fprintf(&b, "fleet_last_report_timestamp_seconds %d\n", last)
	}
	metric("fleet_reports_total", "counter", "Reports since the start, by what happened to them.")
	for _, c := range []struct {
		outcome string
		n       *atomic.Uint64
	}{
		{"stored", &s.reports.stored}, {"stale", &s.reports.stale}, {"unauthorized", &s.reports.unauthorized},
		{"rejected", &s.reports.rejected}, {"failed", &s.reports.failed},
	} {
		fmt.Fprintf(&b, "fleet_reports_total{outcome=%q} %d\n", c.outcome, c.n.Load())
	}
	if s.vdb != nil {
		_, info, err := s.vdb.Current()
		servable := 1
		if err != nil {
			servable = 0
		}
		metric("fleet_vdb_servable", "gauge", "1 while there is a valid snapshot younger than the maximum age, else 0.")
		fmt.Fprintf(&b, "fleet_vdb_servable %d\n", servable)
		if !info.GeneratedAt.IsZero() {
			metric("fleet_vdb_generated_timestamp_seconds", "gauge", "When the last valid snapshot was generated.")
			fmt.Fprintf(&b, "fleet_vdb_generated_timestamp_seconds %d\n", info.GeneratedAt.Unix())
			metric("fleet_vdb_advisories", "gauge", "Advisories in that snapshot.")
			fmt.Fprintf(&b, "fleet_vdb_advisories %d\n", info.Advisories)
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprint(w, b.String())
}
