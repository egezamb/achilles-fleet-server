package main

import (
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, env map[string]string) (config, error) {
	t.Helper()
	all := map[string]string{"FLEET_REPORT_TOKEN": "r"}
	for k, v := range env {
		all[k] = v
	}
	return loadConfig(func(k string) string { return all[k] })
}

func TestConfigDefaults(t *testing.T) {
	c, err := load(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.listen != ":8080" || c.db != "fleet.db" || c.server.MaxBody != 8<<20 || c.vdbMaxAge != 14*24*time.Hour || c.buildEvery != 0 || c.retention != 0 {
		t.Errorf("defaults = %+v", c)
	}
	// Each of these is off until it is set.
	if c.server.ReadToken != "" || c.server.VDBToken != "" || c.vdbFile != "" {
		t.Errorf("something is on by default: %+v", c)
	}
}

func TestConfigFromTheEnvironment(t *testing.T) {
	c, err := load(t, map[string]string{
		"FLEET_LISTEN": "127.0.0.1:9000", "FLEET_DB": "/data/f.db", "FLEET_MAX_BODY": "1024", "FLEET_READ_TOKEN": "read", "FLEET_VDB_TOKEN": "vdb",
		"FLEET_VDB_FILE": "/data/vdb.json", "FLEET_VDB_MAX_AGE": "0", "FLEET_VDB_BUILD_EVERY": "12h", "FLEET_RETENTION": "2160h",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.listen != "127.0.0.1:9000" || c.db != "/data/f.db" || c.server.MaxBody != 1024 || c.server.ReadToken != "read" ||
		c.server.VDBToken != "vdb" || c.vdbFile != "/data/vdb.json" || c.vdbMaxAge != 0 || c.buildEvery != 12*time.Hour || c.retention != 90*24*time.Hour {
		t.Errorf("config = %+v", c)
	}
}

// A bad value stops the start and names its variable; falling back to the
// default would hide the typo.
func TestConfigRefusesWhatItCannotUse(t *testing.T) {
	for key, values := range map[string][]string{
		"FLEET_REPORT_TOKEN":    {""},
		"FLEET_MAX_BODY":        {"8MB", "0", "-1"},
		"FLEET_VDB_MAX_AGE":     {"14d", "two weeks"},
		"FLEET_VDB_BUILD_EVERY": {"1d", "0s", "-24h"},
		"FLEET_RETENTION":       {"90d", "90m", "-2160h"},
	} {
		for _, v := range values {
			if _, err := load(t, map[string]string{key: v, "FLEET_VDB_FILE": "vdb.json"}); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%q: err = %v, want one that names the variable", key, v, err)
			}
		}
	}
	if _, err := load(t, map[string]string{"FLEET_VDB_BUILD_EVERY": "24h"}); err == nil || !strings.Contains(err.Error(), "FLEET_VDB_FILE") {
		t.Errorf("a build without a file: err = %v", err)
	}
}
