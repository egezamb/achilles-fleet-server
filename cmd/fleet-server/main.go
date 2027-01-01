// Command fleet-server is a collector and VDB host for Achilles fleet agents.
//
// Configuration comes from the environment, so the same binary runs the same
// way under Docker, Kubernetes and a shell:
//
//	FLEET_LISTEN        address to listen on (default :8080)
//	FLEET_DB            SQLite database path (default fleet.db)
//	FLEET_REPORT_TOKEN  bearer token agents report with (required)
//	FLEET_VDB_TOKEN     bearer token for the snapshot (default: the report token)
//	FLEET_READ_TOKEN    bearer token for the inventory page and the read API (unset: off)
//	FLEET_VDB_FILE      snapshot to serve at GET /v1/vdb (unset: endpoint off)
//	FLEET_VDB_MAX_AGE   withhold a snapshot older than this (default 336h, the agent's own default)
//	FLEET_VDB_BUILD_EVERY  build FLEET_VDB_FILE from OSV at start and then this often (unset: never)
//	FLEET_RETENTION     delete a device that has not reported for this long, at least 24h (unset: never)
//	FLEET_MAX_BODY      largest report accepted, in bytes (default 8388608)
//
// "fleet-server build-vdb -o FILE" builds a snapshot from OSV instead of
// serving, checks it as the server would and replaces FILE only if it passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/egezamb/achilles-fleet-server/internal/osv"
	"github.com/egezamb/achilles-fleet-server/internal/server"
	"github.com/egezamb/achilles-fleet-server/internal/snapshot"
	"github.com/egezamb/achilles-fleet-server/internal/store"
	"github.com/egezamb/achilles-fleet-server/internal/vdb"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) > 1 && os.Args[1] == "build-vdb" {
		if err := buildVDB(os.Args[2:]); err != nil {
			slog.Error("build-vdb failed", "err", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("fleet-server stopped", "err", err)
		os.Exit(1)
	}
}

// config is what the environment sets.
type config struct {
	server     server.Config
	listen     string
	db         string
	vdbFile    string
	vdbMaxAge  time.Duration
	buildEvery time.Duration
	retention  time.Duration // 0 keeps every device
}

// minRetention is far above the agents' reporting interval (6 hours by
// default), so a typo such as 90m cannot empty the inventory.
const minRetention = 24 * time.Hour

// loadConfig reads the configuration through getenv and refuses a value it
// cannot use, naming the variable, before anything is opened.
func loadConfig(getenv func(string) string) (config, error) {
	env := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	c := config{
		server: server.Config{
			ReportToken: getenv("FLEET_REPORT_TOKEN"),
			VDBToken:    getenv("FLEET_VDB_TOKEN"),
			ReadToken:   getenv("FLEET_READ_TOKEN"),
		},
		listen:  env("FLEET_LISTEN", ":8080"),
		db:      env("FLEET_DB", "fleet.db"),
		vdbFile: getenv("FLEET_VDB_FILE"),
	}
	if c.server.ReportToken == "" {
		return c, errors.New("FLEET_REPORT_TOKEN is not set; refusing to accept reports from anyone")
	}
	var err error
	if c.server.MaxBody, err = strconv.ParseInt(env("FLEET_MAX_BODY", "8388608"), 10, 64); err != nil || c.server.MaxBody <= 0 {
		return c, fmt.Errorf("FLEET_MAX_BODY: want a positive number of bytes, got %q", getenv("FLEET_MAX_BODY"))
	}
	if c.vdbMaxAge, err = time.ParseDuration(env("FLEET_VDB_MAX_AGE", "336h")); err != nil {
		return c, fmt.Errorf("FLEET_VDB_MAX_AGE: %w", err)
	}
	if v := getenv("FLEET_VDB_BUILD_EVERY"); v != "" {
		if c.buildEvery, err = time.ParseDuration(v); err != nil || c.buildEvery <= 0 {
			return c, fmt.Errorf("FLEET_VDB_BUILD_EVERY: want a positive Go duration, got %q", v)
		}
		if c.vdbFile == "" {
			return c, errors.New("FLEET_VDB_BUILD_EVERY needs FLEET_VDB_FILE, the file to build")
		}
	}
	if v := getenv("FLEET_RETENTION"); v != "" && v != "0" {
		if c.retention, err = time.ParseDuration(v); err != nil || c.retention < minRetention {
			return c, fmt.Errorf("FLEET_RETENTION: want a Go duration of at least %s, such as 2160h for 90 days, got %q", minRetention, v)
		}
	}
	return c, nil
}

func run() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	if cfg.buildEvery > 0 && cfg.vdbMaxAge > 0 && cfg.buildEvery >= cfg.vdbMaxAge {
		slog.Warn("FLEET_VDB_BUILD_EVERY is not below FLEET_VDB_MAX_AGE: the snapshot will be withheld as stale between builds",
			"build_every", cfg.buildEvery, "max_age", cfg.vdbMaxAge)
	}

	st, err := store.Open(cfg.db)
	if err != nil {
		return err
	}
	defer st.Close()

	var served *vdb.File
	if cfg.vdbFile != "" {
		served = vdb.NewFile(cfg.vdbFile, cfg.vdbMaxAge)
		if _, info, err := served.Current(); err != nil {
			// Not fatal: reports still work, and the file may appear later.
			slog.Warn("no servable vdb snapshot yet", "path", cfg.vdbFile, "err", err)
		} else {
			slog.Info("serving vdb snapshot", "generated_at", info.GeneratedAt, "advisories", info.Advisories)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cfg.retention > 0 {
		go st.Retain(ctx, cfg.retention)
	}
	if cfg.buildEvery > 0 {
		go snapshot.Refresh(ctx, cfg.vdbFile, cfg.buildEvery, buildFromOSV)
	}

	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           server.New(cfg.server, st, served).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errc := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", srv.Addr, "vdb", served != nil, "read_api", cfg.server.ReadToken != "")
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// buildVDB writes a snapshot built from OSV. An existing file is replaced only
// by a snapshot that passes the server's own checks.
func buildVDB(args []string) error {
	fs := flag.NewFlagSet("build-vdb", flag.ContinueOnError)
	out := fs.String("o", os.Getenv("FLEET_VDB_FILE"), "snapshot file to write (default $FLEET_VDB_FILE)")
	timeout := fs.Duration("timeout", 5*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() > 0 {
		return errors.New("usage: fleet-server build-vdb -o FILE (or set FLEET_VDB_FILE)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	s, err := buildFromOSV(ctx)
	if err != nil {
		return err
	}
	info, err := snapshot.Write(*out, s)
	if err != nil {
		return err
	}
	slog.Info("vdb snapshot written", "path", *out, "products", info.Products, "advisories", info.Advisories)
	return nil
}

// buildFromOSV builds a snapshot of the products Achilles looks up in OSV.
func buildFromOSV(ctx context.Context) (snapshot.Snapshot, error) {
	return snapshot.Build(ctx, osv.Client{}.Package, snapshot.Products, time.Now())
}
