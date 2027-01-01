# achilles-fleet-server

A collector and VDB snapshot host for [Achilles](https://github.com/crabnebula-dev/achilles) fleet agents, with a Helm chart.

Achilles can run as a background fleet agent: every few hours it inventories the apps on a device and POSTs the list to a collector, and it can fetch its vulnerability data from a trusted host instead of querying NVD, OSV and EUVD from every device. Achilles ships the agent only. Its docs describe what the server must accept ([`collector-schema.md`](https://github.com/crabnebula-dev/achilles/blob/main/docs/collector-schema.md), [`vdb-snapshot-schema.md`](https://github.com/crabnebula-dev/achilles/blob/main/docs/vdb-snapshot-schema.md)) and leave the server to you. This is that server.

## What it does

| Endpoint | Token | |
|---|---|---|
| `POST /v1/reports` | report token | Stores the latest inventory of each device. A report generated earlier than the stored one (a late retry) is acknowledged and dropped. |
| `GET /v1/vdb` | VDB token, or the report token if none is set | Serves the snapshot file. |
| `GET /` | none for the page, read token for its data | The inventory page (below). |
| `GET /v1/findings[?fleet_id=…]` | read token | The runtime versions in the fleet with a known advisory, worst first, with the devices and apps on each. Each list stops at 500 rows; `omitted` counts the rest. |
| `GET /v1/devices[?fleet_id=…&device_id=…&runtime=…&version=…]` | read token | Devices with their apps and runtime versions. With `runtime`, only the devices and apps that embed it. |
| `GET /v1/devices/summary[?fleet_id=…]` | read token | The devices with a count of apps instead of the list. |
| `GET /metrics` | none | Prometheus metrics: reports by outcome, the number of devices, the age of the snapshot. Counts only, no names. |
| `GET /healthz`, `GET /readyz` | none | Liveness; readiness checks the database. |

The page and the read API are off unless a read token is set. The chart sets one, but its ingress exposes only the two agent endpoints.

Errors are a one-line plain-text reason, because the agent shows the first 200 characters of a failed response to the user.

### Snapshots the agent would ignore are never served

The agent's matcher needs every advisory to have `id`, `source`, `summary`, `aliases` and `references`, with known values for `source` and `severity`. One advisory that misses `aliases`, or has `"severity": "moderate"`, makes it drop the whole snapshot and use the public feeds. Agents built before [achilles#29](https://github.com/crabnebula-dev/achilles/pull/29) (25 November 2026) don't notice: they cache such a snapshot and report it as fine. Later ones refuse it at download and show an error.

So the server checks a snapshot against the matcher's rules before serving it. A file that fails is not served; if an update breaks a file that was good, the last good copy keeps being served and the error is logged. A snapshot older than `FLEET_VDB_MAX_AGE` (default 14 days, the agent's own default) is withheld with a 503: the agent only checks a snapshot's age when a download fails, so an old file served with a 200 would stay in use on every device.

### Which devices run something vulnerable

`GET /` shows the runtimes in the fleet that have a known advisory, the apps that embed them, and every device with its last report. It asks for the read token, keeps it until the tab is closed, and loads nothing from other hosts.

The server finds them by matching the inventory against the snapshot it serves, so this needs one (`FLEET_VDB_FILE`). The rule is the agent's own: an advisory applies when the version is below `fixed_in`, or when there is no known fix, and CEF is looked up as the Chromium build it embeds. Two things to know when you compare it with a device:

- **Runtimes the snapshot does not cover are listed as not checked.** On those the device asks the public feeds itself, so it can show advisories the server does not know.
- **The server can list a few more.** The agent hides advisories published before a cutoff, five years ago by default. It also reads the advisory's text, and drops one that names another operating system or, when `fixed_in` is missing, a version already passed. The server uses the structured fields only.

## Building a snapshot

```sh
fleet-server build-vdb -o vdb.json    # or set FLEET_VDB_FILE
```

It asks OSV for every advisory of the three products Achilles itself looks up in OSV: `electron` (npm), `tauri` (crates.io) and `react_native` (npm). It then checks the snapshot with the same rules the server applies before serving, and replaces the file atomically only if it passes; a failed build leaves the old file in place. On 28 December 2026 it wrote 89 advisories (electron 79, tauri 9, react_native 1), 77 KB, which fits in the chart's ConfigMap.

Three things to know before you serve it:

- **A covered product asks no other source.** The agent uses the snapshot instead of OSV, GHSA and EUVD for these three products. OSV carries GitHub's reviewed advisories for npm and crates.io, but an advisory only EUVD has is not in the snapshot.
- **`fixed_in` is the highest fix.** The agent reports an advisory for version V when V < `fixed_in`, and the schema has no field for where a range starts. Electron fixes most advisories on several majors at once, so the snapshot takes the highest fix: every affected version is reported, and so are older majors that already got their own fix. A range with no fix makes `fixed_in` null, so the advisory applies to every version.
- **Severity** maps OSV's `database_specific.severity` as the agent does (MODERATE becomes medium); anything else is null.

The server can also do this itself: set `FLEET_VDB_BUILD_EVERY` (a Go duration such as `24h`) beside `FLEET_VDB_FILE`, and it builds the file at start when there is no fresh one, then at that interval. A failed build keeps the current file and is tried again 15 minutes later. With the chart that is `vdb.source=osv` (below).

Or, with the chart, build the file yourself and put it in the ConfigMap the release reads:

```sh
fleet-server build-vdb -o vdb.json
kubectl -n fleet create configmap fleet-vdb --from-file=vdb-snapshot.json=vdb.json --dry-run=client -o yaml | kubectl apply -f -
helm upgrade fleet oci://ghcr.io/egezamb/charts/achilles-fleet-server -n fleet --reset-then-reuse-values \
  --set vdb.enabled=true --set vdb.configMap.name=fleet-vdb    # once
```

## Run it

A tag `vX.Y.Z` publishes the image `ghcr.io/egezamb/achilles-fleet-server` (amd64 and arm64) and the chart `oci://ghcr.io/egezamb/charts/achilles-fleet-server`, both signed with keyless cosign. To build it yourself:

```sh
docker build -t achilles-fleet-server .
docker run -p 8080:8080 -e FLEET_REPORT_TOKEN=change-me -e FLEET_READ_TOKEN=change-me-too \
  -v fleet-data:/data achilles-fleet-server
```

In Achilles, open **Settings → Fleet reporting**, set the collector URL to `http://<host>:8080/v1/reports` and the token to `FLEET_REPORT_TOKEN`.

| Variable | Default | |
|---|---|---|
| `FLEET_REPORT_TOKEN` | (required) | |
| `FLEET_VDB_TOKEN` | the report token | |
| `FLEET_READ_TOKEN` | unset: page and read API off | |
| `FLEET_VDB_FILE` | unset: `/v1/vdb` off | Re-read when the file changes. |
| `FLEET_VDB_MAX_AGE` | `336h` | Go duration. `0` serves any age. |
| `FLEET_VDB_BUILD_EVERY` | unset: never | Build `FLEET_VDB_FILE` from OSV at start and then this often. Keep it below the max age. |
| `FLEET_RETENTION` | unset: never | Delete a device that has not reported for this long, at least `24h` (`2160h` is 90 days). The first check is a day after the start, so time the server was not running does not count. An ingress or network outage longer than this does. |
| `FLEET_DB` | `fleet.db` (`/data/fleet.db` in the image) | SQLite file. |
| `FLEET_LISTEN` | `:8080` | |
| `FLEET_MAX_BODY` | `8388608` | Largest report, in bytes. |

## Helm

```sh
helm install fleet oci://ghcr.io/egezamb/charts/achilles-fleet-server -n fleet --create-namespace
kubectl -n fleet get secret fleet-achilles-fleet-server -o jsonpath='{.data.report-token}' | base64 -d
```

- **Tokens** are generated on install unless you set them or point `tokens.existingSecret` at your own Secret. They stay the same across upgrades and across uninstall and reinstall, because a changed token would cut off every enrolled device until someone retypes it on each one. Changing a token inside an existingSecret does not restart the pod; restart it yourself.
- **GitOps (Argo CD):** Argo CD renders charts with `helm template`, where the chart cannot look up the tokens already in the cluster, so a generated token would change on every sync. Create the Secret yourself and set `tokens.existingSecret`, or set `tokens.reportToken` and `tokens.readToken`. `helm install` and `helm upgrade`, and Flux, which uses them, are not affected.
- **Storage** is SQLite on a PersistentVolumeClaim, which is kept on uninstall (`persistence.keep`). The Deployment runs one replica with the Recreate strategy, because SQLite has a single writer and the volume is ReadWriteOnce; WAL mode needs a local filesystem, so no NFS. There is no backup: if the volume is lost, the inventory fills up again as devices report, within one reporting interval.
- **VDB snapshot**: with `vdb.enabled=true` and `vdb.source=osv`, the server builds it from OSV every `vdb.osv.every` (24h) and keeps it on the data volume, so a restart serves the last build at once. The pod then needs HTTPS to `api.osv.dev`. The default, `vdb.source=configMap`, reads a snapshot you put in the ConfigMap named by `vdb.configMap.name`. Updates to the ConfigMap are picked up without a restart. A ConfigMap holds at most 1 MiB.
- **Ingress** routes only `/v1/reports` and `/v1/vdb`. The inventory page and the read API show every device and its app versions; reach them with `kubectl port-forward`.
- **Retention**: `retention=2160h` drops devices that have not reported for 90 days. By default every device is kept, also retired ones.
- **Metrics**: `metrics.serviceMonitor.enabled` adds a ServiceMonitor for the Prometheus Operator. `fleet_vdb_servable == 0` means the agents get no snapshot, and `time() - fleet_last_report_timestamp_seconds` above the reporting interval means no device gets through; add `or fleet_devices == 0`, since without a device there is no last report to measure.
- `networkPolicy.enabled` allows ingress to the HTTP port only. It allows no egress, since the server opens no connections, except with `vdb.source=osv`: then DNS and HTTPS to any address are allowed, because OSV's addresses are not fixed. `networkPolicy.from` limits who may connect; the `helm test` pod is always let in.
- **Restarts** take the server away for a few seconds, because it runs one pod and the old one stops before the new one starts. An agent whose report fails then sends it again at its next scheduled run, six hours later by default.
- `helm test` posts an empty report with the release's token and expects the 400 that comes only after the token is accepted, so it writes nothing to the inventory.

## Tested

- `go test ./...`: the request examples from both Achilles docs, token checks, late, future-dated and replaced reports, clipped fields, concurrent writes, the body limit, the probes and the read API with the database gone, the agent's own cases for comparing versions and reading a CEF version, the findings of a small fleet, a snapshot file that is rewritten, broken or removed under the server, and every snapshot rule the agent's matcher applies. The edge cases of those rules (nulls, repeated fields, key case, floats) were checked against serde_json in Achilles' `cve` crate. Seventeen mutants of the server, each removing one rule, are all caught.
- `helm unittest charts/achilles-fleet-server -f '../../tests/unit/*_test.yaml'`: tokens kept from the cluster on upgrade, where the snapshot is read from, and the NetworkPolicy's egress.
- CI runs the tests with `-race`, `helm lint --strict`, the chart unit tests, kubeconform for Kubernetes 1.29 and 1.34, and on kind installs the chart with an image built from the commit: `helm test`, an upgrade, and an uninstall and reinstall that must keep the report token. It then switches the release to `vdb.source=osv` with the NetworkPolicy on and fetches the snapshot the server built.
- On kind (Kubernetes 1.37, Helm 4.3): install, `helm test`, upgrade, uninstall and reinstall keep the token and the inventory; a broken ConfigMap update keeps the last good snapshot in service; a stale snapshot gets a 503. Removing the token `lookup` or the `keep` policy from the chart makes the token change on upgrade or reinstall.
- With [Helmbulance](https://github.com/Git-Hospital/helmbulance): `reinstall` passes. `gitops-render` fails with generated tokens, which is why the GitOps note above exists, and passes with the tokens set in values; `upgrade-without-values` passes the same way. `zero-downtime` fails: 1 or 2 of about 50 requests during a restart (two runs), the single-pod gap described above.

## Not yet

- Snapshots from NVD and EUVD, for the products Achilles looks up there (chromium, node, deno and the rest). `build-vdb` covers the OSV products only.
- Postgres, for more than one replica.

## License

Apache-2.0
