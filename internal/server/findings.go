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
	Products   []string  `json:"products"`
	Findings   []Finding `json:"findings"`
	NotCovered []Runtime `json:"not_covered"`
}

// Runtime is one version of a runtime in the fleet.
type Runtime struct {
	Runtime string `json:"runtime"`
	Version string `json:"version"`
	Devices int    `json:"devices"`
	Apps    int    `json:"apps"`
	// AppNames lists at most maxAppNames of the apps.
	AppNames []string `json:"app_names"`
}

// Finding is a runtime version with the advisories that apply to it, worst
// first.
type Finding struct {
	Runtime
	Severity   *string        `json:"severity"`
	Advisories []vdb.Advisory `json:"advisories"`
}

// maxAppNames keeps the answer small: hundreds of apps can share one WebKit.
const maxAppNames = 20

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
		Findings:   []Finding{},
		NotCovered: []Runtime{},
	}
	for _, u := range used {
		rt := Runtime{Runtime: u.Runtime, Version: u.Version, Devices: u.Devices, Apps: u.Apps,
			AppNames: append([]string{}, u.Names[:min(len(u.Names), maxAppNames)]...)}
		product, version, ok := match.Product(u.Runtime, u.Version)
		list, covered := products[product]
		if !ok || !covered {
			out.NotCovered = append(out.NotCovered, rt)
			continue
		}
		f := Finding{Runtime: rt}
		for _, a := range list {
			if match.Affected(version, a.FixedIn) {
				f.Advisories = append(f.Advisories, a)
			}
		}
		if len(f.Advisories) == 0 {
			continue
		}
		slices.SortStableFunc(f.Advisories, func(a, b vdb.Advisory) int { return rank(b.Severity) - rank(a.Severity) })
		f.Severity = f.Advisories[0].Severity
		out.Findings = append(out.Findings, f)
	}
	slices.SortStableFunc(out.Findings, func(a, b Finding) int {
		return cmp.Or(rank(b.Severity)-rank(a.Severity), b.Devices-a.Devices)
	})
	return out
}
