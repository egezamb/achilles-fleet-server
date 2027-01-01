package server

import (
	"cmp"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"slices"

	"github.com/egezamb/achilles-fleet-server/internal/match"
	"github.com/egezamb/achilles-fleet-server/internal/store"
	"github.com/egezamb/achilles-fleet-server/internal/vdb"
)

// Findings is the answer of GET /v1/findings: what the snapshot knows about the
// runtimes the fleet reported.
type Findings struct {
	// SnapshotGeneratedAt is the unix time the snapshot was built.
	SnapshotGeneratedAt int64 `json:"snapshot_generated_at"`
	// Products are the ones the snapshot covers. A runtime of any other product
	// is in NotCovered: no finding there means nobody looked.
	Products []string `json:"products"`
	// Advisories holds, by product, each advisory a finding names, once: repeated
	// in every finding, one report of made-up versions became a 300 MB answer.
	Advisories map[string][]vdb.Advisory `json:"advisories"`
	Findings   []Finding                 `json:"findings"`
	NotCovered []Runtime                 `json:"not_covered"`
	// Omitted counts the findings and uncovered runtimes past maxRows.
	Omitted int `json:"omitted"`
}

// maxRows bounds each list. A real fleet stays far below it, but one device can
// report thousands of versions.
const maxRows = 500

// Runtime is one version of a runtime in the fleet.
type Runtime struct {
	Runtime string `json:"runtime"`
	Version string `json:"version"`
	Devices int    `json:"devices"`
	Apps    int    `json:"apps"`
	// AppNames lists the first 20 distinct names of the apps, of AppNameCount.
	AppNames     []string `json:"app_names"`
	AppNameCount int      `json:"app_name_count"`
}

// Finding is a runtime version with the IDs of the advisories that apply to it,
// worst first. They are in Findings.Advisories under Product.
type Finding struct {
	Runtime
	Product    string   `json:"product"`
	Severity   *string  `json:"severity"`
	Advisories []string `json:"advisories"`
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

func rank(severity *string) int {
	if severity == nil {
		return 0
	}
	return severityRank[*severity]
}

func (s *Server) getFindings(w http.ResponseWriter, r *http.Request) {
	if !s.mayRead(w, r) {
		return
	}
	if s.vdb == nil {
		fail(w, http.StatusNotFound, "this collector has no VDB snapshot to match the inventory against")
		return
	}
	products, info, err := s.vdb.Advisories()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	used, err := s.store.Runtimes(r.Context(), r.URL.Query().Get("fleet_id"))
	if err != nil {
		slog.Error("count runtimes", "err", err)
		fail(w, http.StatusInternalServerError, "could not read the inventory")
		return
	}
	out := findings(used, products)
	out.SnapshotGeneratedAt = info.GeneratedAt.Unix()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		slog.Warn("write findings", "err", err)
	}
}

// findings matches the runtimes against the snapshot: the worst finding first,
// then the one on the most devices.
func findings(used []store.Usage, products map[string][]vdb.Advisory) Findings {
	out := Findings{
		Products:   slices.Sorted(maps.Keys(products)),
		Advisories: map[string][]vdb.Advisory{},
		Findings:   []Finding{},
		NotCovered: []Runtime{},
	}
	for _, u := range used {
		rt := Runtime{Runtime: u.Runtime, Version: u.Version, Devices: u.Devices, Apps: u.Apps,
			AppNames: append([]string{}, u.Names...), AppNameCount: u.NameCount}
		product, version, ok := match.Product(u.Runtime, u.Version)
		list, covered := products[product]
		if !ok || !covered {
			out.NotCovered = append(out.NotCovered, rt)
			continue
		}
		// The worst severity decides the order; the advisories are listed below,
		// for the findings that are kept.
		f, hit := Finding{Runtime: rt, Product: product}, false
		for _, a := range list {
			if match.Affected(version, a.FixedIn) && (!hit || rank(a.Severity) > rank(f.Severity)) {
				f.Severity, hit = a.Severity, true
			}
		}
		if hit {
			out.Findings = append(out.Findings, f)
		}
	}
	slices.SortStableFunc(out.Findings, func(a, b Finding) int {
		return cmp.Or(rank(b.Severity)-rank(a.Severity), b.Devices-a.Devices)
	})
	out.Omitted = max(len(out.Findings)-maxRows, 0) + max(len(out.NotCovered)-maxRows, 0)
	out.Findings = out.Findings[:min(len(out.Findings), maxRows)]
	out.NotCovered = out.NotCovered[:min(len(out.NotCovered), maxRows)]

	named := map[string]map[int]bool{} // by product, the index of each advisory a finding names
	for i := range out.Findings {
		f := &out.Findings[i]
		_, version, _ := match.Product(f.Runtime.Runtime, f.Version)
		list := products[f.Product]
		var hits []int
		for j, a := range list {
			if match.Affected(version, a.FixedIn) {
				hits = append(hits, j)
			}
		}
		slices.SortStableFunc(hits, func(a, b int) int { return rank(list[b].Severity) - rank(list[a].Severity) })
		if named[f.Product] == nil {
			named[f.Product] = map[int]bool{}
		}
		for _, j := range hits {
			f.Advisories = append(f.Advisories, list[j].ID)
			named[f.Product][j] = true
		}
	}
	for product, indexes := range named {
		for _, j := range slices.Sorted(maps.Keys(indexes)) {
			out.Advisories[product] = append(out.Advisories[product], products[product][j])
		}
	}
	return out
}
