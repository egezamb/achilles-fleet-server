// Package vdb serves a trusted-host vulnerability snapshot to Achilles agents
// (docs/vdb-snapshot-schema.md in crabnebula-dev/achilles).
//
// The agent's matcher (crates/cve/src/sources/snapshot.rs) needs every
// advisory to carry id, source, summary, aliases and references, with a known
// source and severity. If one advisory is off, the agent uses none of the
// snapshot; before achilles#29 it did so without telling anyone. So a snapshot
// is checked against the matcher's rules here, and one that fails is never
// served.
package vdb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"
)

var (
	sources    = map[string]bool{"osv": true, "nvd": true, "euvd": true, "ghsa": true}
	severities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
)

// Info describes the snapshot being served.
type Info struct {
	GeneratedAt time.Time
	Products    int
	Advisories  int
}

// Advisory is the agent's cve::advisory::Advisory. aliases and references
// are never null: the agent's matcher drops the whole snapshot if one is.
type Advisory struct {
	ID         string   `json:"id"`
	Source     string   `json:"source"`
	Summary    string   `json:"summary"`
	Severity   *string  `json:"severity"`
	FixedIn    *string  `json:"fixed_in"`
	Aliases    []string `json:"aliases"`
	Published  *string  `json:"published"`
	References []string `json:"references"`
}

// Validate checks a snapshot the way the agent's matcher will read it.
func Validate(b []byte) (Info, error) {
	info, _, err := parse(b)
	return info, err
}

// parse is Validate that also returns the advisories by product, read from the
// same fields the checks saw: encoding/json would also take "ID" for id.
func parse(b []byte) (Info, map[string][]Advisory, error) {
	top, err := object(b, "schema_version", "generated_at", "products")
	if err != nil {
		return Info{}, nil, fmt.Errorf("not a snapshot: %w", err)
	}
	if v, ok := top["schema_version"]; ok {
		var n uint32
		if err := strict(v, &n); err != nil {
			return Info{}, nil, fmt.Errorf("schema_version: %w", err)
		}
		if n != 1 {
			return Info{}, nil, fmt.Errorf("schema_version %d is not supported (want 1)", n)
		}
	}
	var generated uint64
	if v, ok := top["generated_at"]; !ok || strict(v, &generated) != nil || generated == 0 {
		// The agent defaults a missing value to 0, which makes the cached copy
		// count as stale at once and get deleted on the first failed refresh.
		return Info{}, nil, errors.New("generated_at is missing or not a positive unix time")
	}
	var products map[string]json.RawMessage
	if v, ok := top["products"]; ok {
		if err := strict(v, &products); err != nil {
			return Info{}, nil, fmt.Errorf("products: %w", err)
		}
	}
	if len(products) == 0 {
		return Info{}, nil, errors.New("products is empty; the agent rejects such a snapshot")
	}
	byProduct := make(map[string][]Advisory, len(products))
	info := Info{GeneratedAt: time.Unix(int64(generated), 0).UTC(), Products: len(products)}
	for product, raw := range products {
		var list []json.RawMessage
		if err := strict(raw, &list); err != nil {
			return Info{}, nil, fmt.Errorf("products.%s: want a list: %w", product, err)
		}
		advisories := make([]Advisory, len(list))
		for i, raw := range list {
			if advisories[i], err = parseAdvisory(raw); err != nil {
				return Info{}, nil, fmt.Errorf("products.%s[%d]: %w", product, i, err)
			}
		}
		byProduct[product] = advisories
		info.Advisories += len(list)
	}
	return info, byProduct, nil
}

func parseAdvisory(raw json.RawMessage) (Advisory, error) {
	var a Advisory
	f, err := object(raw, "id", "source", "summary", "severity", "fixed_in", "aliases", "published", "references")
	if err != nil {
		return a, err
	}
	for _, field := range []struct {
		key string
		dst *string
	}{{"id", &a.ID}, {"source", &a.Source}, {"summary", &a.Summary}} {
		v, ok := f[field.key]
		if !ok {
			return a, fmt.Errorf("missing %s", field.key)
		}
		if err := strict(v, field.dst); err != nil {
			return a, fmt.Errorf("%s: %w", field.key, err)
		}
	}
	if !sources[a.Source] {
		return a, fmt.Errorf("source %q is not one of osv, nvd, euvd, ghsa", a.Source)
	}
	for _, field := range []struct {
		key string
		dst *[]string
	}{{"aliases", &a.Aliases}, {"references", &a.References}} {
		v, ok := f[field.key]
		if !ok {
			return a, fmt.Errorf("missing %s (use [] when there are none)", field.key)
		}
		var l []json.RawMessage
		if err := strict(v, &l); err != nil {
			return a, fmt.Errorf("%s: want a list of strings: %w", field.key, err)
		}
		*field.dst = make([]string, len(l))
		for i, e := range l {
			if err := strict(e, &(*field.dst)[i]); err != nil {
				return a, fmt.Errorf("%s: want a list of strings: %w", field.key, err)
			}
		}
	}
	for _, field := range []struct {
		key string
		dst **string
	}{{"severity", &a.Severity}, {"fixed_in", &a.FixedIn}, {"published", &a.Published}} {
		v, ok := f[field.key]
		if !ok || string(v) == "null" {
			continue // Option<T>: absent and null both mean None
		}
		var s string
		if err := strict(v, &s); err != nil {
			return a, fmt.Errorf("%s: want a string or null: %w", field.key, err)
		}
		*field.dst = &s
	}
	if a.Severity != nil && !severities[*a.Severity] {
		return a, fmt.Errorf("severity %q is not one of low, medium, high, critical", *a.Severity)
	}
	return a, nil
}

// strict decodes v into dst but, unlike encoding/json, refuses null: serde
// accepts null only for Option fields, which the callers handle themselves.
func strict(v json.RawMessage, dst any) error {
	if string(bytes.TrimSpace(v)) == "null" {
		return errors.New("is null")
	}
	return json.Unmarshal(v, dst)
}

// object reads a JSON object into its raw fields, matching keys exactly as
// serde does (encoding/json would also match "Products" to products). A
// repeated known field is an error in serde, so it is one here; repeated
// unknown fields are ignored by both.
func object(b []byte, known ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, dup := out[key]; dup && slices.Contains(known, key) {
			return nil, fmt.Errorf("duplicate field %q", key)
		}
		out[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the object")
	}
	return out, nil
}

// File serves the snapshot at a path, reloading it when the file changes. A
// changed file that fails validation is logged and the last good copy keeps
// being served.
type File struct {
	path   string
	maxAge time.Duration
	now    func() time.Time

	mu      sync.Mutex
	modTime time.Time
	size    int64
	body    []byte
	info    Info
	// products holds the advisories of body. It is replaced, never changed, on
	// a reload, so callers may read it without the lock.
	products map[string][]Advisory
}

func NewFile(path string, maxAge time.Duration) *File {
	return &File{path: path, maxAge: maxAge, now: time.Now}
}

// ErrUnavailable means there is no valid, fresh snapshot to serve.
var ErrUnavailable = errors.New("no valid snapshot")

// Current returns the snapshot to serve. A snapshot older than maxAge is
// withheld: the agent only checks freshness when a download fails, so serving
// an old file with a 2xx would keep devices on it indefinitely, while an error
// lets their own max-age rule drop it.
func (f *File) Current() ([]byte, Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(); err != nil {
		return nil, f.info, err
	}
	return f.body, f.info, nil
}

// Advisories returns the advisories of the snapshot Current serves, by
// product, and fails when Current does: the devices do not match against a
// withheld snapshot either.
func (f *File) Advisories() (map[string][]Advisory, Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(); err != nil {
		return nil, f.info, err
	}
	return f.products, f.info, nil
}

// check reloads the file if it changed and says why there is nothing to serve.
func (f *File) check() error {
	f.reload()
	if f.body == nil {
		return ErrUnavailable
	}
	if f.maxAge > 0 && f.now().Sub(f.info.GeneratedAt) > f.maxAge {
		return fmt.Errorf("%w: generated %s, older than %s", ErrUnavailable, f.info.GeneratedAt.Format(time.RFC3339), f.maxAge)
	}
	return nil
}

func (f *File) reload() {
	st, err := os.Stat(f.path)
	if err != nil {
		if f.body != nil {
			slog.Warn("vdb snapshot unreadable, serving the last good copy", "path", f.path, "err", err)
		}
		return
	}
	if st.ModTime().Equal(f.modTime) && st.Size() == f.size {
		return
	}
	b, err := os.ReadFile(f.path)
	if err != nil {
		// Leave modTime alone so the next request tries again.
		slog.Error("read vdb snapshot", "path", f.path, "err", err)
		return
	}
	f.modTime, f.size = st.ModTime(), st.Size()
	info, products, err := parse(b)
	if err != nil {
		slog.Error("vdb snapshot rejected, the agent would ignore it", "path", f.path, "err", err)
		return
	}
	f.body, f.info, f.products = b, info, products
	slog.Info("vdb snapshot loaded", "path", f.path, "generated_at", info.GeneratedAt, "products", info.Products, "advisories", info.Advisories)
}
