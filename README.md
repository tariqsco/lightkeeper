# lightkeeper

**Looker** is a fleet-wide certificate discovery and expiration monitoring service.

The idea is simple: once every day at **00:00 UTC**, Looker scans every machine in an enterprise fleet, discovers certificates, tracks expiration dates, and proactively notifies the teams that own them.

Ownership is determined through enterprise inventory (LDAP, directory services, CMDB, etc.), allowing alerts to automatically route to the right Slack channel, email distribution list, or on-call rotation.

### Planned alerting

* ⚠️ 30 days — warning
* ⚠️ 14 days — warning
* 🚨 3 days — business-hours alert
* 🚨 1 day — 24×7 page
* 🚨 12 hours — 24×7 page
* 🔥 1 hour — page + escalation if necessary

### Dashboard

Looker includes its own operational dashboard for service health and scan metrics. Teams can also use provided dashboard templates to monitor certificate health within their own services.

---

The goal is straightforward: eliminate certificate-related outages before they happen.
