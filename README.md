# Lightkeeper

Certificate expiration monitoring, so a lapsed TLS cert never takes a
service down again.

The end state is a fleet-wide service (working name: Looker) that scans
every machine daily, discovers the certificates it presents, works out
who owns them from inventory (LDAP/CMDB), and warns the owning team on
an escalation ladder long before anything expires. This repo builds
toward that one slice at a time, starting with the dependency-free core.

## Status

Working now: the scan core and a CLI over it.

```bash
go run ./cmd/lightkeeper google.com github.com expired.badssl.com
go run ./cmd/lightkeeper -f examples/endpoints.txt
go run ./cmd/lightkeeper -f endpoints.txt -json   # for cron and pipelines
```

The endpoint file is one `host[:port]` per line, with `#` comments
allowed, and `-f -` reads stdin. Positional args and file entries merge,
duplicates are scanned once. Lines can carry ownership routing:

```
api.example.com owner=platform webhook=https://hooks.slack.com/services/...
web.example.com owner=web-team
```

`owner=` names the responsible team (shown in output and alerts);
`webhook=` sends that endpoint's alerts to the team's channel instead
of the global `-webhook`. Unknown attributes are an error, because a
typo that silently unroutes alerts is worse than failing loudly. The
file is the CMDB until a real inventory source exists. `-json` emits the same sorted results as
JSON, with the ladder level and remaining seconds precomputed so
consumers do not reimplement the ladder.

Output looks like:

```
LEVEL    ENDPOINT                EXPIRES     REMAINING  ISSUER
EXPIRED  expired.badssl.com:443  2015-04-12  -4278d     CN=*.badssl.com,...
OK       google.com:443          2027-03-01  61d        CN=WR2,O=Google Trust Services,...
```

Endpoints are scanned concurrently and printed soonest-expiry first.
Exit status is scriptable: `0` all healthy, `1` any warning or scan
error, `2` any page-level or expired certificate.

With `-state`, scans remember what they have already alerted, so a
daily run warns once per ladder rung instead of every day:

```bash
# cron, daily at 00:00 UTC
lightkeeper -f endpoints.txt -state /var/lib/lightkeeper/state.json -webhook "$SLACK_WEBHOOK"

# or run it as a scheduled process
lightkeeper -f endpoints.txt -state state.json -watch 24h -webhook "$SLACK_WEBHOOK"
```

Alerts fire on escalation to a new rung, once per scan-error streak,
and once when a certificate recovers or is renewed. Notifications go
to stderr and, with `-webhook`, as Slack-compatible `{"text": ...}`
JSON. The state file also keeps scan history (last 1000 records).

Run it as a container with the included compose file:

```bash
LIGHTKEEPER_WEBHOOK=https://hooks.slack.com/services/... docker compose up -d
```

The image is a static binary on distroless nonroot. The endpoint file
mounts read-only at `/config/endpoints.txt`; dedupe state and history
live in a named volume at `/data`, because losing state means
re-alerting every rung on restart.

Add `-serve :8080` (requires `-state`) for the ops dashboard: current
level per endpoint worst-first, counts by level, owner, expiry, and
recent scan history, at `http://localhost:8080`. It reads the state
file on every request, so it works alongside `-watch` in one process
or standalone against a state file another process writes:

```bash
lightkeeper -state /var/lib/lightkeeper/state.json -serve :8080
```

Not built yet: real inventory lookup (LDAP/CMDB) behind the ownership
routing. That is the roadmap below.

## The alert ladder

Every certificate is classified by time remaining:

| Remaining | Level | Response |
|---|---|---|
| > 30 days | `OK` | none |
| <= 30 days | `WARN-30D` | first warning to the owning team |
| <= 14 days | `WARN-14D` | second warning |
| <= 3 days | `ALERT-3D` | business-hours alert |
| <= 1 day | `PAGE-1D` | page, 24x7 |
| <= 12 hours | `PAGE-12H` | page, 24x7 |
| <= 1 hour | `PAGE-1H` | page plus escalation |
| expired | `EXPIRED` | the outage already happened |

Boundaries are inclusive on the urgent side: exactly 30 days left is
already `WARN-30D`, because that is when the first warning should fire.

## Design notes

- **Inspect, then verify.** The TLS dial uses `InsecureSkipVerify`,
  because the certificates this tool exists to catch (expired,
  self-signed, wrong name) are exactly the ones a verifying handshake
  refuses. Validation still happens afterwards against the system
  roots, and failures are reported separately from the expiry level: a
  cert can be unexpired and still broken.
- **Pure classifier.** `Classify(now, notAfter)` is a pure function, so
  every ladder boundary is table-tested without a network or a clock.
- **DTO boundary.** `pkg/certscan` maps `x509.Certificate` to a
  `CertSummary`; nothing above it touches raw x509 types.
- **Standard library only.** `crypto/tls` and `crypto/x509` do all the
  work. No dependencies to audit.
- **Dedupe is the product.** A scanner that re-alerts daily trains teams
  to ignore it. State is one JSON file written atomically; a corrupt
  state file is a hard error rather than a silent reset that would
  re-alert everything.

## Layout

```
cmd/lightkeeper/   CLI: concurrent scan, sorted table/JSON report, exit codes
pkg/alert/         dedupe rules: when a scan earns a notification
pkg/store/         JSON state file: per-endpoint state + scan history
examples/          sample endpoint file
pkg/certscan/      Classify (the ladder) + Fetch (TLS dial to DTO)
```

## Roadmap

- [x] Scan core: fetch, classify, CLI
- [x] Endpoint list from a file, JSON output
- [x] Scheduled scans with persisted history
- [x] Alert dedupe: one warning per rung, not one per scan
- [x] Ownership routing per endpoint (owner + per-team webhook)
- [ ] Inventory lookup (LDAP/CMDB) replacing the endpoint file as source of truth
- [x] Container image and compose file for -watch mode
- [x] Ops dashboard: worst-first endpoints, counts, owners, scan history
