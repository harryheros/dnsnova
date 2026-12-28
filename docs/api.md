# Admin API

Everything the DNSNova web interface does goes through this API, so scripts
and tools such as Ansible can do the same. The interface has no special
access of its own.

The API is served on `[admin] listen` (port 7000 by default when the
installer sets it up). All endpoints are under `/api/v1/` and use JSON.
The web interface itself is served on the same port: `/` and `/assets/`,
built into the binary, with a Content Security Policy that allows no inline
code and no other origins. `/#setup=CODE` opens the setup wizard with the
code filled in.

## Access

- **Host names.** Requests are answered only when the `Host` header is an IP
  address, `localhost`, or one of `tls.domains`. Anything else gets `421`.
  This stops other web pages from reaching the API through a visitor's
  browser (DNS rebinding).
- **HTTPS.** The admin port speaks HTTPS as soon as a certificate is
  available, on the same port as plain HTTP. Plain HTTP is answered on the
  server itself (loopback, which includes an SSH tunnel), for a reverse
  proxy on the server that says the visitor used HTTPS
  (`X-Forwarded-Proto: https` or `Forwarded: proto=https`) and, on a server
  for a home or office network (`server.mode = "private"`), to clients in
  `access.allow` whose address is private, shared (100.64.0.0/10) or
  link-local. Plain requests from anywhere else are redirected to HTTPS when the certificate covers the
  name they used, and otherwise refused with `403` and directions (JSON
  under `/api/`, text elsewhere).
- **Sessions.** `POST /api/v1/setup` and `POST /api/v1/login` set a
  `dnsnova_session` cookie (`HttpOnly`, `SameSite=Strict`, `Secure` over
  HTTPS, including behind such a proxy) and return a `csrf` token. Sessions live in memory: they end after
  12 hours without use, after 7 days in any case, and when DNSNova restarts.
- **State-changing requests** (`POST`, `PUT`, `PATCH`, `DELETE`) must:
  - send their body as `Content-Type: application/json`;
  - carry the session's token in an `X-CSRF-Token` header (except setup and
    sign-in);
  - come from the same origin, if they send an `Origin` header.
- **Lockout.** Five failed sign-ins, setup codes or password checks within 15
  minutes lock the client out for 15 minutes (`429` with `Retry-After`).
  IPv6 clients are counted per /64.
- **Errors** are `{"error": "…"}` with a suitable status. Validation errors
  also list `problems`: `[{"line": 12, "key": "server.mode", "message": "…"}]`.
- **Local Unix domain socket.** Setting `[admin] unix_socket` (file-only, mode
  `0660`) serves read and control endpoints (`GET /status`, `/stats`,
  `/clients`, `/upstreams`, `/events`, `/querylog`, `/nod`, `/dnssec`,
  `POST /querylog`, `/cache/clear`, `/stats/clear`, `/tools/lookup`,
  `/tools/trace`, `/filter/why`, `/filter/update`, and `DELETE /querylog`,
  `/dnssec/failures`) over HTTP on a local Unix socket without
  the web UI, accounts, or CSRF; access is controlled by filesystem
  permissions. Works even when `admin.listen = ""` for headless integrations.
  With the installed service, put it under `/run/dnsnova` (for example
  `/run/dnsnova/control.sock`, the only place its sandbox can write a socket)
  and add the users who need it to the `dnsnova` group:
  `curl --unix-socket /run/dnsnova/control.sock http://localhost/api/v1/status`.
  If the socket cannot be created, DNS is served without it and the error is
  logged; `dnsnova -t` warns about a directory it cannot write to.

A session from the command line:

```sh
api=http://127.0.0.1:7000/api/v1
csrf=$(curl -s -c jar -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"…"}' $api/login | jq -r .csrf)
curl -s -b jar $api/status
curl -s -b jar -X POST -H "X-CSRF-Token: $csrf" $api/cache/clear
```

## Setup and sign-in

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /setup` | | `{"needed": true, "pending": false, "code_required": false, "secure": false}`. `needed`: no administrator account exists yet. `pending`: the account exists, but the setup wizard was neither finished nor skipped and DNS is not served; signing in resumes the wizard (once DNS is served, setup counts as done). `code_required`, `secure`: whether this client must give the setup code (everyone but the server itself, through loopback or an SSH tunnel, and, in private mode, the allowed private networks as above; a request forwarded by a reverse proxy, recognized by its Forwarded, X-Forwarded-For, X-Real-IP or Via header, always needs the code), and whether this connection is HTTPS |
| `POST /setup` | `{"code", "username", "password"}` | `201` and a session. `code` is the one-time setup code from `<data_dir>/secrets/setup-code`, which the installer prints: 8 letters and digits as `XXXX-XXXX`; case, spaces and dashes are ignored. After 20 wrong codes from any addresses, a new code replaces it. Passwords need at least 10 characters. |
| `POST /setup/done` | | Signed in. `204`: ends the setup wizard (finished or skipped), so signing in opens the dashboard. |
| `POST /login` | `{"username", "password", "totp"}` | A session: `{"username", "csrf", "totp", "secure", "client_ip"}`. With two-step verification on and no `totp`, `401` with `"totp_required": true`. |
| `POST /logout` | | `204` |
| `GET /session` | | `{"username", "csrf", "totp", "secure", "client_ip"}`. `client_ip` is the address DNSNova sees, used by the setup wizard to fill in the allow list. |

## Account

| Method and path | Body | Result |
| --- | --- | --- |
| `POST /account/password` | `{"current", "new"}` | `204`. Every other session is logged out. |
| `POST /account/totp` | | `{"secret", "uri"}` to add to an authenticator app (`uri` is an `otpauth://` link for a QR code). Not active until confirmed. |
| `POST /account/totp/confirm` | `{"code"}` | `204`: two-step verification is on. |
| `DELETE /account/totp` | `{"password"}` | `204`: two-step verification is off. |

Codes are TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds), accepted one step
early or late, and each code works only once.

## Status

| Method and path | Result |
| --- | --- |
| `GET /status` | Version, start time, mode, domains, every open listener by protocol, certificate state, cache size, privacy facts, configuration warnings, `filter` (`{"enabled", "rules", "lists": [{"source", "rules", "skipped", "updated", "checked", "error"}]}`), `hosts_files` (`{"files", "names", "problems"}`: what `local.hosts_files` gave at the last reading, and each file that is missing, unreadable or cut short), and `features`, what is on, for the overview: `{"recursion", "dnssec", "fallback", "upstreams", "filter", "groups", "rebinding", "cookies", "rrl", "name_cookies", "nod", "alerts", "status_page", "query_days", "dnstap", "prefetch", "persist", "serve_stale", "ecs", "ecs_clients", "locality", "locality_exits", "cluster", "anycast", "anycast_degraded", "local_forward", "local_records", "local_hosts"}` (counts for `upstreams`, `groups`, `locality_exits`, `anycast_degraded` (protocols failing their anycast check), `local_forward`, `local_records` and `local_hosts` (names read from `local.hosts_files`); `ecs` is the one network sent for all clients, or `""`; `ecs_clients` whether each client's own network is sent instead; `cluster` is the role, or `""`; `anycast` is this node's announcement, `"announced"` or `"withdrawn"`, or `""` when anycast is off), and `anycast_checks` (`null` when anycast is off or before the first check): `{"checked", "every", "protocols": [{"protocol", "ok", "since"}]}`, each protocol this node listens on (`udp`, `tcp`, `dot`, `doh`, `doq`) asked every `every` seconds; one failing does not withdraw the route (docs/cluster.md). |
| `GET /stats?range=1h\|24h\|7d\|30d` | Totals for the range (default `24h`): queries by protocol (`udp`, `tcp`, `dot`, `doh`, `doh3`, `doq`), rejections by reason, answers by source, `cache_ratio`, response-time percentiles (`p50_ms`, `p95_ms`) for cache hits, upstream answers and all; `series`, one point per minute, five minutes or hour, for charts; `top_domains` and `top_nxdomains` (`[{"name", "count"}]`: on a public server, domains asked for by at least `list_min` (5) networks within an hour, with `list_by` `"networks"`; on a private server every domain, with `list_min` 0 and `list_by` `""`; empty, with `domain_lists` false, when `stats.domain_lists` is off; `top_nxdomains` leaves out names blocked by filtering); and `top_limited_networks`, the /24 and /48 networks that hit the rate limits most (at most the last 24 hours). Kept in memory only. |
| `GET /clients?limit=200` | Per-client query and blocking totals in memory (`limit` `1..1024`, private mode only, when `stats.per_client` is true): `{"on", "clients": [{"client", "group", "queries", "blocked", "blocked_cname", "blocked_group", "last_seen", "top_blocked": [{"name", "count"}]}]}`, sorted by blocked count, then query count (`group` and `top_blocked` are omitted when empty; `top_blocked` lists up to 10 domains and keeps the most blocked ones even after many others, so counts may be high by a little once more than 64 domains were blocked). Always off (`"on": false`, empty list) in public mode. Cleared immediately when `stats.per_client` is turned off or on `POST /stats/clear`. |
| `GET /querylog?limit=500&q=` | The query log: `{"state": {"on", "until", "full_ip", "stopped", "count"}, "entries": [{"time", "client", "proto", "name", "type", "rcode", "source", "ms", "filtered", "group", "new_domain"}], "archive": {"on", "days", "full_ip", "full_ip_on_disk", "full_ip_until", "full_ip_check", "written", "dropped", "errors", "last_error", "bytes", "files"}, "files": [{"name", "day", "size", "gzip"}], "dnstap": {"on", "target", "connected", "sent", "dropped", "errors", "last_error", "full_ip"}}`, newest first. `source` is `blocked` for a name the block lists answered and `blocked (group)` for a rule of the client's group; `filtered` marks queries the block lists applied to; `group` is the client's group; `new_domain` marks the first lookup of a domain (`[nod]`). `q` keeps entries whose name or client contains it. |
| `GET /querylog/archive?day=&name=&client=&group=&result=&limit=500` | Searches the query records on disk (`log.query_days`): `{"entries": [...], "partial": ""}`, newest first. `day` is one day (2006-01-02, UTC) or every day; `name` contained in the name; `client` a client IP address prefix; `result` `blocked` or `error` (anything but NOERROR); `limit` up to 1000. A search that takes over 10 seconds returns what it found, with `partial` saying why. |
| `GET /querylog/files/{name}` | Downloads one day of the query records as stored (`2006-01-02.tsv`, or `.tsv.gz` once the day is over). Each download is logged. |
| `GET /nod` | Newly observed domains: `{"on", "state": {"learning", "learn_until", "total", "since"}, "domains": [{"time", "domain", "name", "client", "type"}]}`, newest first, at most 500. |
| `GET /upstreams` | Each upstream: `address`, `role` (`primary` or `fallback`; with recursion on, every upstream is a `fallback`), `healthy` (its last query succeeded, or none was sent), `idle` (present and true when its last query failed over five minutes ago and none has been sent since), `latency_ms` (smoothed over its answers; failures do not count), `queries`, `errors`, `last_ok`, `last_error`. Kept across settings changes for upstreams whose address and role stay the same. |
| `GET /cluster` | This node in its cluster (docs/cluster.md): `role` (`""` on its own, `primary`, `follower`), `name`, `region`. A follower adds `primary`, `primary_name`, `last_sync`, `sync_error`, `config_hash`, `overrides`; a primary adds `nodes`, each with `name`, `region`, `address`, `self`, `online`, `last_seen`, `version`, `status`, `anycast`, `anycast_degraded`, `in_sync`, `config_error`, `cert_until`, `uptime_seconds`, `overrides`. On a follower, changing the configuration answers `409`; changing `[cluster]`, `[anycast]`, `[locality]`, `local.hosts_files` or `admin.unix_socket` answers `403` everywhere (file only), except `locality.enabled`. |
| `GET /locality` | Private locality (docs/private-locality.md): `{"enabled", "exits": [{"name", "up", "down_until", "rtt_ms", "last_ok", "queries", "timeouts", "fallbacks", "subnet", "subnet_answers", "subnet_used", "serves"}], "zones", "countries": {"blocks", "updated", "checked", "error"}, "report": [{"country", "queries", "varying"}], "status": {"zones_varying", "zones_known", "forks", "forks_limited", "probes"}}`. `zones` are the zones found to answer by where they are asked from; `report` counts queries by the client's country (`--`: not known) and those for names that vary, in memory only; `fallbacks` counts clients given this server's answer because their exit's was late or failed; a hint exit has its network in `subnet` (absent for a tunnel exit), the answers to questions that carried it in `subnet_answers`, and those whose name server said it used it (a client subnet scope above 0) in `subnet_used`. With recursion on, `GET /status` adds `locality_exits`, `locality_up` and `locality_zones` under `recursion`. |
| `GET /events?limit=50` | Recent log records, newest first (up to 200): startup, errors, setting changes with the user and keys, certificates: `{"events": [{"time", "level", "message", "text", "attrs": [{"key", "value"}]}]}`. `message` is the record as one line, as in the service log; `text` and `attrs` are its message and attributes apart (`attrs` is left out when there are none). Queries are never among them. |
| `POST /cache/clear` | `204`; `500` when the cache was cleared but its copy on disk could not be deleted. |
| `POST /filter/why` | Body `{"name"}`: which filter lists block the name and which rules let it through: `{"enabled", "blocked", "blocked_by": [sources], "allowed_by": [sources]}`; your own rules are `filter.block` and `filter.allow`. |
| `POST /filter/update` | Returns `200 OK` with the current filter status (as `filter` in `GET /status`) after attempting to refresh every list, whatever its age. A list that fails keeps its previous copy and reports its error. |
| `POST /stats/clear` | `204`: forgets the statistics, domain lists, and per-client totals (Prometheus counters keep counting). |
| `GET /guide` | The setup guide's data: the status page fields, `plain` with every address DNS listens on, and `profile`, where the Apple profile can be downloaded (null when the status page is off). |

## Query log

| Method and path | Body | Result |
| --- | --- | --- |
| `POST /querylog` | `{"minutes": 15\|60\|360\|1440, "full_ip": false}` | Starts live capture: `{"state"}`. Earlier records are deleted. Client addresses are shortened unless `full_ip` is true. It stops by itself after `minutes`; its records are deleted an hour later. |
| `DELETE /querylog` | | `204`: stops live capture (if running) and deletes every captured query at once. |

In `archive`, `full_ip` is whether queries are written with whole client addresses now; turning it off does not rewrite the files written before, so `full_ip_on_disk` says whether files on disk have them, and `full_ip_until` (with `full_ip` off) the day (UTC) the last of those files is deleted; `full_ip_check` is `checking` or `failed` while that is not known yet for files written by an earlier version.

Starting and stopping are written to the service log with the user, the
length and `full_ip`. `GET /status` reports `privacy.query_log` and
`privacy.query_log_full_ip`, `privacy.archive_full_ip` (whole client
addresses in archived query records on disk) with
`privacy.archive_full_ip_until` (they are no longer written, and the last
file with them is deleted on that day) and `privacy.archive_full_ip_check`, `privacy.client_subnet`: the network sent
as EDNS Client Subnet (`ecs.address`), or `""` when off, and
`privacy.client_networks`: with `ecs.client_networks`, how many bits of a client's IPv4 and IPv6 address are sent (`[24, 56]` by default), `[]` when off; `privacy.locality`: whether private locality is on; `privacy.locality_subnets`: its hint exits' networks, sent as EDNS Client Subnet for names whose answers vary (one per place, never a client's), or `[]`; `privacy.domain_lists`: whether domains are counted for the overview's lists (`stats.domain_lists`).

## Tools

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /system/addresses` | | `{"addresses": [{"address", "interface", "public", "loopback"}]}`: the server's IP addresses, for choosing `server.listen`. |
| `POST /tools/trace` | `{"name", "type", "subnet", "exit"}` (`subnet` optional, with recursion: a network or address whose view to ask name servers for, cut to /24 or /56; `exit` optional, with private locality: an exit to ask every zone below the top-level domains through, not with `subnet`) | Resolves the name from scratch, without the cache, and returns every step: `{"name", "type", "rcode", "dnssec" (secure, insecure, bogus or unchecked), "ede", "why", "answers", "ms", "queries", "error", "subnet", "exit", "views", "steps": [{"ms", "depth", "kind" (query, cname, keys, validate), "zone", "server", "name", "type", "rtt_ms", "result", "dnssec", "why", "via"}]}`. With private locality, a name whose answers depend on where they are asked from lists what each place got in `views` (`[{"via", "rcode", "answers", "error"}]`, `via` being `server` or an exit), the steps say where they were asked from (`via`), and the answer above is the server's. With recursion off, each upstream is asked instead. One trace at a time (`429` otherwise); at most 20 seconds. |
| `GET /dnssec` | | `{"recursion", "enabled", "secure", "insecure", "bogus", "failures": [{"name", "type", "ede", "why", "count", "first", "last"}], "negative_trust_anchors"}`: answers by DNSSEC result since start, and the names whose answers failed validation (at most 200, newest first, no client data). |
| `DELETE /dnssec/failures` | | Forgets the failures listed; returns the same as `GET /dnssec`. |
| `GET /alerts` | | Notifications (docs/alerts.md): `enabled`, `role`, `destinations` (for each of `webhook`, `slack`, `discord`, `telegram`, `heartbeat`: `set` and a `hint`, never the address or token), `channels` in use, `active` (active alert conditions: `key`, `kind`, `severity`, `node`, `summary`, `details`, `since`, `firing`), `history` (the last 50 sent, newest first, each with its delivery `results` by channel), and, with alerts on, `checked` (the last evaluation; absent before the first) and `every` (seconds between evaluations). |
| `PUT /alerts/destinations/{name}` | `{"url": "...", "secret": "..."}`; Telegram `{"token": "...", "chat_id": "..."}`; `{}` removes it | Sets where notifications go, saved in `secrets/alerts.json`. Write-only: nothing gives the fields back. `400` if they are not valid (Slack and Discord need `https://`). Returns the same as `GET /alerts`. |
| `POST /alerts/test` | | Sends a test notification to every destination now and returns `{"results": {"slack": "ok", ...}}`. `409` when alerts are off, nothing is set up, or on a cluster follower. |
| `POST /tools/lookup` | `{"name", "type", "upstreams"}` | `{"results": [{"upstream", "rcode", "answers", "ms", "error"}]}`: asks each upstream directly, bypassing the cache, in parallel with a 5-second limit. `type` is a record type such as `A` or `HTTPS`; `upstreams` is optional; by default the configured ones are asked. |

## Public status page

Not part of the admin API: when `[status] enabled = true`, these are served
on the DNS-over-HTTPS addresses, without sign-in. In private mode they are
404 for clients outside `access.allow`.

| Method and path | Result |
| --- | --- |
| `GET /` | The page. |
| `GET /status.json` | `{"domain", "mode", "healthy", "encrypted", "doh", "http3", "dot", "doq", "plain", "check", "query_log", "query_log_full_ip", "query_log_kept_until", "query_log_days", "archive_full_ip", "archive_full_ip_until", "archive_full_ip_check", "query_export", "domain_lists", "recursion", "locality", "locality_hints", "client_subnet", "client_networks", "filtered"}`. `recursion`: queries are resolved from the root and authoritative name servers rather than forwarded. `query_log_full_ip` covers live capture and the archive; `query_log_kept_until`: a live capture has stopped and its queries are held in memory until then; `archive_full_ip` only what is on disk, including files written before whole addresses were turned off, which are deleted on `archive_full_ip_until`; `archive_full_ip_check` is `checking` while files written by an earlier version are read once, or `failed` when one could not be read (tried again hourly): until then nothing is claimed about them. `client_subnet`: one fixed network is sent as EDNS Client Subnet, never a client's own; `client_networks` (only when on): each visitor's own network is sent instead, this many bits of an IPv4 and an IPv6 address; `locality_hints`: private locality's hint exits send a fixed network for each place, never a client's own. `domain_lists`: domains are counted, without addresses, for the administrator's lists of most queried and nonexistent domains: every domain in private mode, those asked for by 5 networks within an hour in public mode. `plain` lists public port-53 addresses in public mode; `filtered` (only while filtering is on) holds `all` (every endpoint filters) or the filtered endpoints' `doh`, `dot`, `doq`, `plain`, and `rules`. |
| `GET /check/{token}` | `{"seen", "proto"}`: whether a query for `{token}.check.<domain>` reached this server in the last five minutes, and over `udp`, `tcp`, `dot`, `doh`, `doh3` or `doq`. Tokens are 16 to 40 letters and digits. |
| `GET /dnsnova.mobileconfig?p=doh` | An Apple configuration profile for DNS over HTTPS (`p=dot`: DNS over TLS, only when it listens on port 853; `p=doh-filtered` and `p=dot-filtered`: the filtered service, installed next to the unfiltered one). |

Queries for `{token}.check.<domain>` are answered by DNSNova itself
(NXDOMAIN, not cached) and never sent upstream.

## Configuration

The API edits the same file you would edit by hand,
`/etc/dnsnova/dnsnova.toml`. Only the lines of the settings that change are
rewritten; comments, blank lines and order stay as they are. Every write
needs the `hash` of the version it was based on, so a change made in the
meantime (by hand or in another browser tab) is never overwritten: such a
write gets `409` with the current `hash`. On a cluster follower every write
gets `409` with `"follower": true` and no `hash`: its settings are changed
on the primary.

A change is validated first, written atomically, and then applied without a
restart. If it cannot be applied (for example, a port is already in use),
the previous file is put back and the response is `422` with
`"reverted": true`. The previous ten versions of the file are kept.

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /config` | | `{"hash", "settings", "warnings"}`. Each setting: `key`, `value` (in force), `default`, `in_file`, `line`. |
| `POST /config/preview` | an edit | What the edit would do, without writing anything: `changes`, `diff`, `warnings`, `restart_required`. |
| `PATCH /config` | an edit | The same, applied. `hash` is the new version's. |
| `GET /config/file` | | `{"hash", "content"}`: the whole file. |
| `PUT /config/file` | `{"hash", "content", "preview"}` | Replaces the whole file; with `"preview": true` only checks it. |
| `GET /config/history` | | `{"versions": [{"name", "saved"}]}`, newest first. |
| `DELETE /config/history` | | Delete every saved version: `{"deleted": n}`. The current configuration is not changed; recorded in the service log. |
| `GET /config/history/{name}` | | `{"name", "content", "diff", "hash"}`: a saved version and how it differs from the current file; `hash` is that current configuration, to pass to the restore so that what is restored is what was shown (`409` if it changed since). |
| `POST /config/history/{name}/restore` | `{"hash"}` | Makes that version current. The version it replaces is saved too, so a restore can be undone. |

An edit names settings as `table.key`, the way the file groups them:

```json
{
  "hash": "9f2c…",
  "set": {
    "doq.listen": ["203.0.113.10:853"],
    "doh.http3": true,
    "limits.client_qps": 30,
    "upstream.timeout": "2s"
  },
  "unset": ["cache.size"]
}
```

Values are JSON strings, numbers, booleans or arrays of strings. Durations
are strings such as `"500ms"`, `"3s"` or `"24h"`, or a number of seconds.
`unset` removes a setting from the file, so its default applies.

The result of a preview or a change:

```json
{
  "hash": "4b1e…",
  "changes": [{"key": "doq.listen", "from": [], "to": ["203.0.113.10:853"]}],
  "diff": [
    {"op": " ", "old": 7, "new": 7, "text": "[doq]"},
    {"op": "-", "old": 8, "text": "listen = []"},
    {"op": "+", "new": 8, "text": "listen = [\"203.0.113.10:853\"]"}
  ],
  "warnings": [],
  "restart_required": []
}
```

`diff` shows changed lines with two lines of context; a jump in the line
numbers marks a gap. `restart_required` lists changes that take effect only
after a restart (`server.data_dir`).
