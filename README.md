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
duplicates are scanned once. `-json` emits the same sorted results as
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

Not built yet: scheduled fleet scans, inventory/ownership lookup,
alert routing and dedupe, dashboard. Those are the roadmap below.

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

## Layout

```
cmd/lightkeeper/   CLI: concurrent scan, sorted table/JSON report, exit codes
examples/          sample endpoint file
pkg/certscan/      Classify (the ladder) + Fetch (TLS dial to DTO)
```

## Roadmap

- [x] Scan core: fetch, classify, CLI
- [x] Endpoint list from a file, JSON output
- [ ] Scheduled scans with persisted history
- [ ] Alert dedupe: one warning per rung, not one per scan
- [ ] Ownership routing via inventory (LDAP/CMDB) to Slack/email/on-call
- [ ] Ops dashboard: scan health, expiry timeline, per-team views
