// Package store keeps the latest inventory of every device in SQLite.
//
// Only the newest report per device is kept: a report is a full inventory, so
// it replaces the previous one instead of being appended to it.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	_ "modernc.org/sqlite"

	"github.com/egezamb/achilles-fleet-server/internal/report"
)

const schema = `
CREATE TABLE IF NOT EXISTS devices (
	id           TEXT PRIMARY KEY,
	fleet_id     TEXT NOT NULL,
	hostname     TEXT NOT NULL,
	os           TEXT NOT NULL,
	arch         TEXT NOT NULL,
	app_version  TEXT NOT NULL,
	generated_at INTEGER NOT NULL,
	received_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS apps (
	device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	name           TEXT,
	bundle_id      TEXT,
	bundle_version TEXT,
	framework      TEXT NOT NULL,
	runtimes       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS apps_device ON apps(device_id);
-- The order EachDevice reads in. Without it SQLite sorts the whole inventory
-- before the first row.
CREATE INDEX IF NOT EXISTS devices_newest ON devices(generated_at DESC, id);
`

type Store struct {
	db *sql.DB
}

// Open opens (or creates) the database at path. WAL mode lets the read
// endpoints run while a report is being written.
func Open(path string) (*Store, error) {
	// _txlock=immediate takes the write lock at BEGIN: a transaction that
	// starts as a read and later writes can fail with SQLITE_BUSY at once,
	// without waiting out busy_timeout.
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite has one writer, but in WAL mode readers don't wait for it, so a
	// few connections keep /readyz and the read API answering during a write.
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Outcome says what Save did with a report.
type Outcome int

const (
	Stored Outcome = iota
	// Stale means the device already has a newer report; this one was dropped.
	Stale
)

// Save replaces the device's inventory with the report, unless the stored one
// was generated later (a delayed retry must not overwrite a newer inventory).
func (s *Store) Save(ctx context.Context, r *report.Report, now time.Time) (Outcome, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var prev int64
	err = tx.QueryRowContext(ctx, `SELECT generated_at FROM devices WHERE id = ?`, r.Device.ID).Scan(&prev)
	switch {
	case err == sql.ErrNoRows:
	case err != nil:
		return 0, err
	case prev > r.GeneratedAt:
		return Stale, nil
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO devices (id, fleet_id, hostname, os, arch, app_version, generated_at, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			fleet_id = excluded.fleet_id, hostname = excluded.hostname, os = excluded.os,
			arch = excluded.arch, app_version = excluded.app_version,
			generated_at = excluded.generated_at, received_at = excluded.received_at`,
		r.Device.ID, r.FleetID, r.Device.Hostname, r.Device.OS, r.Device.Arch, r.Device.AppVersion,
		r.GeneratedAt, now.Unix()); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM apps WHERE device_id = ?`, r.Device.ID); err != nil {
		return 0, err
	}
	ins, err := tx.PrepareContext(ctx, `
		INSERT INTO apps (device_id, name, bundle_id, bundle_version, framework, runtimes)
		VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer ins.Close()
	for _, a := range r.Apps {
		rt, err := json.Marshal(a.Runtimes)
		if err != nil {
			return 0, err
		}
		if _, err := ins.ExecContext(ctx, r.Device.ID, a.Name, a.BundleID, a.BundleVersion, a.Framework, string(rt)); err != nil {
			return 0, err
		}
	}
	return Stored, tx.Commit()
}

// Count returns the number of devices and the unix time the last report
// arrived, 0 when there is none.
func (s *Store) Count(ctx context.Context) (devices, lastReceived int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(max(received_at), 0) FROM devices`).Scan(&devices, &lastReceived)
	return devices, lastReceived, err
}

// Forget deletes the devices whose last report arrived before the cutoff, with
// their apps, and returns how many there were. It goes by arrival and not by
// generated_at, so a clock that is always slow does not matter. A device whose
// clock went back since its stored report has its reports dropped as stale; it is
// forgotten here and stored again with its next one.
func (s *Store) Forget(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE received_at < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Device is a device with its latest inventory, as returned by the read API.
type Device struct {
	ID          string       `json:"id"`
	FleetID     string       `json:"fleet_id"`
	Hostname    string       `json:"hostname"`
	OS          string       `json:"os"`
	Arch        string       `json:"arch"`
	AppVersion  string       `json:"app_version"`
	GeneratedAt int64        `json:"generated_at"`
	ReceivedAt  int64        `json:"received_at"`
	Apps        []report.App `json:"apps"`
}

// eachDevice is one statement, so a report stored during the walk cannot show
// up as a device's old fields with its new apps.
const eachDevice = `
	SELECT d.id, d.fleet_id, d.hostname, d.os, d.arch, d.app_version, d.generated_at, d.received_at,
		a.name, a.bundle_id, a.bundle_version, a.framework, a.runtimes
	FROM devices d LEFT JOIN apps a ON a.device_id = d.id
		AND (?2 = '' OR EXISTS (SELECT 1 FROM json_each(a.runtimes) r WHERE r.key = ?2 AND (?3 = '' OR r.value = ?3)))
	WHERE (?1 = '' OR d.fleet_id = ?1) AND (?2 = '' OR a.device_id IS NOT NULL) AND (?4 = '' OR d.id = ?4)
	ORDER BY d.generated_at DESC, d.id, a.rowid`

// Filter narrows EachDevice. Its zero value is every device with every app.
type Filter struct {
	FleetID  string
	DeviceID string
	// Runtime keeps the apps that embed it, at Version if that is set, and the
	// devices that have one. Version alone does nothing.
	Runtime, Version string
}

// EachDevice calls fn for every device the filter lets through, newest report
// first. It holds one device at a time, because a fleet's whole
// inventory can be larger than the memory the server is given. An error from
// fn ends the walk and is returned.
func (s *Store) EachDevice(ctx context.Context, f Filter, fn func(Device) error) error {
	rows, err := s.db.QueryContext(ctx, eachDevice, f.FleetID, f.Runtime, f.Version, f.DeviceID)
	if err != nil {
		return err
	}
	defer rows.Close()

	var cur Device
	for rows.Next() {
		var (
			d                                 Device
			name, bundleID, bundleVer, fw, rt sql.NullString
		)
		if err := rows.Scan(&d.ID, &d.FleetID, &d.Hostname, &d.OS, &d.Arch, &d.AppVersion, &d.GeneratedAt, &d.ReceivedAt,
			&name, &bundleID, &bundleVer, &fw, &rt); err != nil {
			return err
		}
		if d.ID != cur.ID {
			if cur.ID != "" {
				if err := fn(cur); err != nil {
					return err
				}
			}
			cur = d
			cur.Apps = []report.App{}
		}
		if !fw.Valid {
			continue // a device without apps: the join has one row of nulls
		}
		a := report.App{Framework: fw.String, Name: ptr(name), BundleID: ptr(bundleID), BundleVersion: ptr(bundleVer)}
		if err := json.Unmarshal([]byte(rt.String), &a.Runtimes); err != nil {
			return fmt.Errorf("device %s: runtimes: %w", d.ID, err)
		}
		cur.Apps = append(cur.Apps, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if cur.ID == "" {
		return nil
	}
	return fn(cur)
}

// Summary is a device without its apps.
type Summary struct {
	ID          string `json:"id"`
	FleetID     string `json:"fleet_id"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	AppVersion  string `json:"app_version"`
	GeneratedAt int64  `json:"generated_at"`
	ReceivedAt  int64  `json:"received_at"`
	AppCount    int    `json:"app_count"`
}

// Summaries lists the devices, optionally of one fleet, newest report first.
// A device is under 1 KB here, where its apps can take 100.
func (s *Store) Summaries(ctx context.Context, fleetID string) ([]Summary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, fleet_id, hostname, os, arch, app_version, generated_at, received_at,
			(SELECT count(*) FROM apps WHERE device_id = devices.id)
		FROM devices WHERE ?1 = '' OR fleet_id = ?1
		ORDER BY generated_at DESC, id`, fleetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Summary{}
	for rows.Next() {
		var d Summary
		if err := rows.Scan(&d.ID, &d.FleetID, &d.Hostname, &d.OS, &d.Arch, &d.AppVersion, &d.GeneratedAt, &d.ReceivedAt, &d.AppCount); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func ptr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}

// Usage is one version of a runtime and how much of the fleet runs it.
type Usage struct {
	Runtime string
	Version string
	Devices int
	Apps    int
	// Names are the first maxNames distinct names of those apps, and NameCount
	// is how many there are; an app without a name is counted in Apps only.
	Names     []string
	NameCount int
}

// maxNames keeps the answer small: hundreds of apps can share one WebKit.
const maxNames = 20

const usage = `
	SELECT r.key, r.value, count(DISTINCT a.device_id), count(*), json_group_array(DISTINCT a.name)
	FROM apps a JOIN devices d ON d.id = a.device_id, json_each(a.runtimes) r
	WHERE (?1 = '' OR d.fleet_id = ?1) AND r.key IS NOT NULL
	GROUP BY r.key, r.value
	ORDER BY r.key, r.value`

// Runtimes counts the devices and apps on each version of each runtime,
// optionally in one fleet. An app that embeds two runtimes counts under both.
func (s *Store) Runtimes(ctx context.Context, fleetID string) ([]Usage, error) {
	rows, err := s.db.QueryContext(ctx, usage, fleetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var (
			u     Usage
			names string
			list  []*string
		)
		if err := rows.Scan(&u.Runtime, &u.Version, &u.Devices, &u.Apps, &names); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(names), &list); err != nil {
			return nil, fmt.Errorf("%s %s: app names: %w", u.Runtime, u.Version, err)
		}
		for _, n := range list {
			if n != nil && *n != "" {
				u.Names = append(u.Names, *n)
			}
		}
		slices.Sort(u.Names)
		u.NameCount = len(u.Names)
		u.Names = slices.Clone(u.Names[:min(len(u.Names), maxNames)]) // lets go of the full list
		out = append(out, u)
	}
	return out, rows.Err()
}
