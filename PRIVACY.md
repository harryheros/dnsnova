# Privacy

DNSNova runs on your server. This page describes what the software does
with data. If you run DNSNova for other people, telling them how you run it
is your responsibility.

## What DNSNova never does

- By default, it never writes queries or client addresses to disk; they
  live in memory and are gone after a restart. An administrator can choose
  to keep them on disk for a number of days (`log.query_days`, see "Query
  records" below), as an office may have to; the status page then says so.
  One other exception: a public server saves its
  answer cache (names and records, never who asked or when) to survive
  restarts. With many users, a cached name reveals nothing about any one of
  them. In private mode (home or office), where it would, the cache is not
  saved. `cache.persist` overrides either default; see the table below.
- It sends no telemetry, usage statistics or crash reports.
- It never sends client addresses to upstreams or, with recursion, to name
  servers: they see only your server's address. EDNS Client Subnet is off
  by default. With `ecs.client_networks`, each client's network is sent
  instead (its address cut to /24, IPv6 /56 by default; never the whole
  address): to the upstreams, or with recursion to the name servers asked
  for the client's own names, never to those of the root or top-level
  domains. They then see it, and the public status page says so. Clients
  on private networks, and queries whose own option says /0, send none.
  With `ecs.address`, the one network you choose is sent, never a
  client's. On `ecs.client_path`, a secret DoH path for measurement tools,
  the subnet each query carries itself is passed on (cut to /24 or /56),
  never the client's address; those answers are never cached or shared.
  See [docs/client-subnet.md](./docs/client-subnet.md).
- It does not forward the EDNS options clients send, such as cookies or
  padding (with `ecs.client_networks`, a query's own client subnet is
  used, cut to the same length). It pads its own queries to encrypted upstreams (DoT, DoH, DoQ)
  to a multiple of 128 bytes (RFC 8467), so their length does not tell the
  length of the name.
- It does not answer queries that do not ask for recursion (RD clear): such
  a query would only show what others have looked up, from the cache.
- It never sends reverse lookups of private addresses (10.0.0.0/8,
  192.168.0.0/16, fd00::/8 and similar) beyond the server, except to the
  servers you list for that zone in `local.forward`.
- Names under a domain in `local.forward` go only to the servers listed for
  it, without EDNS Client Subnet.
- With private locality (`[locality]`, off by default), a client's address,
  and the country or network it is in, only pick which answer it gets
  inside the server: they are never sent, and never written to disk. Names
  whose answers depend on where they are asked from are asked from the
  server and through every exit at once, whoever needs them, so what is
  sent does not depend on who asked. Exits never see clients' addresses
  ([docs/private-locality.md](./docs/private-locality.md)).

## What is kept, where, and for how long

| Data | Where | How long |
| --- | --- | --- |
| Cached DNS answers | Memory | Their TTL, plus up to `cache.serve_stale` |
| The same answers, in public mode or with `cache.persist = "on"` (names and records; no client addresses, no times of queries) | `/var/lib/dnsnova/cache.bin`, mode 0600, saved every 10 minutes and on shutdown | Replaced at each save; answers past their TTL plus `cache.serve_stale` are left out. Deleted when saving is off (private mode, or `cache.persist = "off"`) and when the cache is cleared |
| With recursion, what was learned about name servers, saved with the answers above (their addresses, round-trip times and quirks; no names, no zones, no clients) | `/var/lib/dnsnova/servers.bin`, mode 0600, saved with `cache.bin` | Replaced at each save; only servers used in the last 15 minutes, or with a quirk still in force (an hour at most). Deleted with `cache.bin` |
| With recursion, where the top-level domains are (the name servers of `com`, `org` and so on; nothing below them, no clients), saved with the answers above | `/var/lib/dnsnova/tlds.bin`, mode 0600, saved with `cache.bin` | Replaced at each save; each for a day at most. Deleted with `cache.bin` |
| With private locality, the zones found to answer by where they are asked from, saved with the answers above (zone names; no clients, no answers) | `/var/lib/dnsnova/locality-zones.bin`, mode 0600, saved with `cache.bin` | Replaced at each save; deleted with `cache.bin` and when private locality is off |
| With private locality and an exit serving clients by country, the regional Internet registries' public address files (no client data) | `/var/lib/dnsnova/locality/` | Replaced by the daily download |
| With private locality, queries counted by the country they came from, and how many were for names whose answers vary (counts only: no names, no addresses) | Memory | Until the process stops, or private locality is turned off |
| DNS Cookie secret (makes server cookies; no client data) | `/var/lib/dnsnova/secrets/cookie-secret`, mode 0600 | Until you delete it (a new one is then made) |
| Counters and response-time histograms | Memory | Until the process stops |
| Rate-limit state (per client address or network) | Memory | About a minute after the last query |
| Configuration and its previous versions | `/etc/dnsnova/` | Until you delete them (10 versions are kept) |
| Statistics history for the admin charts (totals and response times, no addresses or names) | Memory | The configured statistics retention (`stats.retention`: 24 hours, 7 days, or 30 days); lost on restart |
| Most queried domains and domains that do not exist (domain and count only; see below), unless `stats.domain_lists` is off | Memory | The configured statistics retention; lost on restart, and when `stats.domain_lists` is turned off |
| Per-client query and blocking totals, only in private mode with `stats.per_client = true` (client address, totals, and top blocked domains) | Memory | Until the process stops, statistics are cleared, or `stats.per_client` is turned off |
| Names whose answers failed DNSSEC validation (name, type, reason, count, first and last time; no client data) | Memory | The 200 most recent; lost on restart or when cleared on the DNSSEC page |
| Networks that hit the rate limits (IPv4 /24, IPv6 /48, and a count) | Memory | 24 hours; lost on restart |
| Status page check names (random token and protocol, no address) | Memory | 5 minutes |
| Query log, only while an administrator runs it (see below) | Memory | At most 10,000 queries; deleted an hour after it stops |
| Newly seen domains, only with `[nod]` on (domain, name, type, who asked first, time) | Memory; alert destinations with `nod.alert` | The last 500; lost on restart |
| Hashes of domains looked up, only with `[nod]` on (no domain can be read back) | `/var/lib/dnsnova/nod.bin`, mode 0600 | 30 to 60 days of use; deleted when turned off |
| dnstap messages, only with `dnstap.target` set | Sent to your collector, not kept by DNSNova | – |
| Query records, only with `log.query_days` set (time, client, protocol, name, type, result, source, time taken, client group; client addresses shortened unless `log.query_full_ip`) | `/var/lib/dnsnova/querylog/`, one file per day, mode 0600 | `log.query_days`; all deleted when it is set to 0 |
| Recent log records shown in the admin interface | Memory | The last 200; lost on restart |
| Administrator name, password hash (Argon2id) and two-step verification secret | `/var/lib/dnsnova/secrets/admin.json`, mode 0600 | Until you remove them |
| One-time setup code | `/var/lib/dnsnova/secrets/setup-code`, mode 0600 | Until the administrator is created |
| Admin sessions | Memory | 12 idle hours, 7 days at most; lost on restart |
| Service log | journald | Your journald retention |

A file that could not be deleted when it should be is reported in the service
log.

The service log records startup, errors, configuration changes (with the
administrator who made them) and administrator sign-ins, including failed
ones with their address. It never records queries.

The web interface is served from the binary. It loads nothing from other
sites, which its Content Security Policy enforces. It stores the appearance
(dark, light or auto) in the browser; while the tab is open it also keeps
the chart's range and view and the upstream response times it has seen.
Nothing about clients or queries.

## Domain lists

The admin overview lists the most queried domains and the domains that do
not exist (not those blocked by filtering). Names are reduced to the domain they belong to
(`mail.example.com` counts as `example.com`), and reverse lookups are
counted together. No client addresses are kept for these lists, and they
are held in memory only.

On a public server, a domain few people visit could still identify them,
so a domain is listed only after at least five different networks (IPv4
/24, IPv6 /48) asked for it within one hour. This is counted without
storing addresses: each domain carries a 64-bit sketch in which a network
sets one bit, chosen by a hash with a random key. The key changes every
hour and is never stored, so the sketch cannot be turned back into
addresses; it is discarded with the hour.

A private server (`server.mode = "private"`, a home or an office) lists
every domain. The people who use it are the administrator's own household
or office, and the administrator can start the query log at any time, so a
threshold would hide domains from no one but the administrator; it would
only leave the lists empty on a server used by one device, or by a router
that asks for everyone. (Until 2.2.7 a domain was listed there once two
devices had asked for it.)

To keep no domain lists at all, set `stats.domain_lists = false` (Settings
› Logs & statistics). No domain is then counted, and what was counted is
cleared at once, so the lists start empty when turned back on: nothing
from the time they were off can be seen, by anyone. The public status page
shows whether domains are counted, and which.

In private mode only, `stats.per_client = true` (off by default) keeps
bounded per-client query and blocking totals in memory for
`GET /api/v1/clients`. It is never written to disk, is always disabled in
public mode, and is cleared at once when turned off or when statistics are
cleared.

## Status page check

The public status page (off by default) can tell visitors whether their
device uses this server. The browser looks up a random one-time name under
`check.<domain>`; if the query reaches DNSNova, it keeps the name and the
protocol, in memory, for five minutes, so the page can ask. The source
address is not kept. These names are answered locally, never sent on.

## Query log

For troubleshooting, an administrator can start the query log in the admin
interface:

- It runs for 15 minutes, 1 hour, 6 hours or 24 hours, then stops by itself.
  A restart stops it too.
- It records the time, client, protocol, name, type, result, whether the
  answer came from the cache, and how long it took.
- Client addresses are shortened (`203.0.113.x`, the first 48 bits of IPv6)
  unless the administrator asks for full addresses when starting it.
- It is held in memory, at most 10,000 queries, and deleted an hour after it
  stops, or at once with "Stop and delete".
- The service log records who started it, for how long and whether full
  addresses were kept. The admin status shows whether it is running.

## Query archive

Off by default. Some networks must be able to tell later which device
looked up what: an office's security team, an audit, a law. For them,
`log.query_days` (Settings › Logs & statistics › Query archive) keeps
every query on disk:

- One file per day (UTC) in `/var/lib/dnsnova/querylog/`, readable only by
  the service, gzipped once the day is over. Plain tab-separated text:
  time, client, protocol, name, type, result, source, milliseconds,
  filtered, client group.
- Files older than `log.query_days` are deleted every hour. Setting it to 0
  deletes them all.
- Client IP addresses are masked unless `log.query_full_ip` is set.
  Turning it off applies to queries written from then on: files written
  with full addresses keep them until they are deleted, and the status
  page and the admin overview say until which day.
- Only signed-in administrators can search or download archived query
  records; each download is recorded in the service log.
- The public status page shows that queries are kept, for how long, and
  whether with full addresses, and so does the admin overview.

If you run DNSNova for other people, tell them, as the law where you and
they are may require.

## Newly observed domains

Off by default. With `[nod]` on, DNSNova notes the domain of every answered
query in two Bloom filters: bits set by hashes of the domains under a
random key, from which no domain can be read back. They are saved in
`/var/lib/dnsnova/nod.bin` (mode 0600) and deleted when it is turned off.
The domains it reports as new (the domain, the name asked, its type, who
asked first, shortened unless `nod.full_ip`, and when) are kept in memory,
the last 500, and sent to the alert destinations if `nod.alert` is set.

## dnstap export

Off by default. With `dnstap.target`, every query and answer (the DNS
messages themselves, the time, the protocol and the client's network, or
its whole address with `dnstap.full_ip`) is sent as dnstap to the
collector you name, over a Unix socket or TCP. What happens there is up to
that collector. The public status page and the admin overview say that
queries are sent to a log collector.

`[log] queries` from earlier versions is still accepted in the configuration
file, but does nothing and produces a warning.

## Metrics

The `/metrics` and `/healthz` endpoints expose counts and timings only:
no client addresses and no query names. `/metrics` names the upstream
servers you configured, so keep it on a private address.

## Alerts

Alerts are off unless you turn them on, and go only to the destinations you
set up (docs/alerts.md). They describe the server (upstreams, name servers,
error rates, response times, the certificate, configuration errors) and
carry no client addresses. One alert names domains: DNSSEC failures lists
the names that failed validation, as the DNSSEC page does, without who
asked. The receiving service (Telegram, Discord, Slack, your webhook) sees
that text.
