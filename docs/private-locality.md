# Private locality

Some name servers answer by where the question comes from: a content network
gives the addresses of its servers nearest the resolver that asks. Clients
far from their resolver are then sent to servers near the resolver, and
their content comes from far away: the name resolves quickly, the page loads
slowly.

EDNS Client Subnet fixes that by telling name servers each client's network.
Private locality fixes it without telling them anything about clients:
DNSNova also asks from a few other places, called exits, and gives each
client the answer that name servers give where the client is. It is off by
default, and needs recursion (`recursion.enabled`).

## How it works

An exit is one of two kinds:

- **A tunnel exit** is a small host somewhere else, reached through a
  tunnel. It runs no DNSNova and keeps nothing: it only passes questions
  from the server to name servers and their answers back.
- **A hint exit** is no host at all: its questions leave from the server
  itself, with a network that represents its place, set in the
  configuration, as EDNS Client Subnet (see [Hint exits](#hint-exits)).

Either way, the server is still the only resolver.

```
clients ──► DNSNova ──────────────────────────────► name servers
               │  (from here: the root, top-level domains, DNSSEC keys,
               │   and every name whose answers do not vary)
               ├─► tunnel ─► exit-a ──────────────► name servers
               ├─► tunnel ─► exit-b ──────────────► name servers
               └─► from here, with hint-c's network ─► name servers
```

1. **Learning which zones vary.** Now and then, a question just answered
   from here is asked again through an exit. A zone whose addresses share
   no /24 (IPv6: /48) with the server's three times in a row is marked:
   its answers depend on where they are asked from. Below a marked zone,
   everything does too. A zone that gives a few of many addresses in turn,
   to everyone alike (round robin), is not one: an answer from an exit is
   compared with all that was seen from here lately, and one that differs
   makes the server ask from here again. If that differs too, the zone has
   to differ eight times in a row instead of three.
2. **Querying through every exit at once.** When a lookup reaches a marked zone,
   the rest of its chain is resolved from here and through every exit at
   once, whoever needs it. Each place keeps its own answers and its own
   delegations: some content networks also delegate to name servers near
   whoever asks (a delegation kept from before the zone was marked is the
   server's, and no exit uses it).
3. **Each client gets its own place's answer.** A client is placed by the
   network or country its address is in. A client no exit serves gets the
   server's own answer, as without private locality.

The root, top-level domains, DS and DNSKEY are always asked from here: they
do not depend on where they are asked from, and the chain of trust never
passes through an exit.

## What stays private

These rules decide every part of the design; nothing that breaks one is
done.

- **A client's address, and the country or network it is in, only pick an
  answer inside the server.** They are never sent, and never written to
  disk. A hint exit sends a network, but the one set for its place in the
  configuration: the same for every question and every client, never one
  taken from a client, and never one of the networks clients are placed
  by (the configuration is refused).
- **What is sent does not depend on who asked.** A name in a marked zone is
  asked from every place at once whenever any client needs it, and all of a
  name's answers expire together (with the first of them), so the next
  lookup is not set off by one place's answer running out. Name servers and
  exits see what they would without private locality: that the server
  asked for a name (and, with hint exits, every hint network for every
  such name, whoever asked). Over `fanout_qps`, names are asked from here
  alone, never through the client's exit alone, which would tell where it
  is.
- **Off, nothing changes.** No exit is used and no country table is
  downloaded or loaded.

An exit sees the questions the server sends through it, as the server's own
network sees the ones it sends; it never sees a client's address. The
country table comes from the files the regional Internet registries publish
for everyone; looking a client up in it sends nothing anywhere.

## When it helps

- A server whose clients are in several places far from it, or an
  organization whose offices use one central resolver.
- Not a home or office resolver near its clients: name servers already see
  a resolver where the clients are.
- Not content networks that choose their server when the client connects
  (anycast): they are right whatever the resolver.

Compared with [EDNS Client Subnet](./client-subnet.md): with each
client's own network (`ecs.client_networks`), name servers see it and
answer for it, closely, wherever the client is; with one network for all
(`ecs.address`), they see that network and give every client the same
answer. Either way, only name servers that honor a client subnet (some do
only from resolvers they have an agreement with). Private locality with
tunnel exits sends nothing about clients and works with every name server;
it costs one small host per place, and more questions for the names that
vary. Hint exits cost no host, and give each place its own answer, but only
from name servers that honor a client subnet. ECS and private locality
cannot be on together.

## Setting up a tunnel exit

A tunnel exit is a host in the place whose clients it serves; a small
virtual server is enough. (A hint exit needs none of this: see
[Hint exits](#hint-exits).) The example uses WireGuard; any tunnel the
system can route into works.

On the exit, forward the tunnel's DNS questions to the internet and nothing
else. `fully-random` keeps the server's random source ports random after
the address translation, which DNS needs against forged answers:

```
# /etc/nftables.conf on the exit (interface names as on your host)
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    iifname "wg0" oifname "eth0" masquerade fully-random
  }
}
table inet filter {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "eth0" meta l4proto { udp, tcp } th dport 53 accept
  }
}
```

and turn forwarding on (`net.ipv4.ip_forward = 1`). Keep no logs of the
forwarded traffic.

On the server, give the tunnel an address of its own and send everything
from that address into the tunnel:

```
# the tunnel to exit-a: the server's end is 10.66.1.2
ip rule add from 10.66.1.2 table 101
ip route add default dev wg-exit-a table 101
```

(with WireGuard's `Table = off` in the interface's `[Interface]` section,
and `AllowedIPs = 0.0.0.0/0` for the exit's peer). The MTU of a WireGuard
tunnel (1420) leaves room for DNSNova's largest UDP answers (1232 bytes).
For name servers over IPv6, give the tunnel an IPv6 address too and route
it the same way; an exit with only an IPv4 source address is asked only
for name servers' IPv4 addresses.

Then, in the configuration file:

```toml
[locality]
enabled = true
exits = [
  "exit-a 10.66.1.2 XA,XB",
  "exit-b 10.66.2.2,fd66:2::2 XC",
  "office-b 10.66.3.2 10.20.0.0/16",
]
```

(`XA`, `XB` and `XC` stand for country codes, ISO 3166 two letters.) Each
exit is a name, the source addresses that lead into its tunnel (an IPv4
address, an IPv6 address or both, separated by a comma) and the clients it
serves: country codes and networks, separated by spaces or commas. A
network wins over a country, and the narrowest network wins. Clients on
private addresses (an office) are placed by network only.

To check it, from a client:

```
dig @your-server CH TXT locality.server
```

answers which exit the client gets and why (`view=exit-a`, `by=XA`), to that
client alone. *Trace a lookup* shows, for a name whose answers vary, what
each place got, and can ask every zone below the top-level domains through
one exit (*Through an exit*). The *Private locality* page, under Status,
shows the exits, the zones found to vary and the site placement report.

## Hint exits

A hint exit needs no host and no tunnel. Its questions leave from the
server itself, carrying the network set for its place as EDNS Client
Subnet (RFC 7871); name servers that honor it answer as for that place:

```toml
[locality]
enabled = true
exits = [
  "exit-a 10.66.1.2 XA,XB",
  "hint-c ecs:192.0.2.0/24 XC",
]
```

`ecs:` and a network (an address stands for its /24, IPv6 its /56) take the
place of the source addresses; the clients it serves follow as for any
exit. (192.0.2.0/24 stands for a real network: documentation ranges like it
are refused, as are private ones.)

- **Which network.** One where most of the place's clients are: a /24
  (IPv6: /56) of addresses an access provider there gives its subscribers,
  not a data center's. It must be on the internet, no narrower than /24
  (/56), and must not overlap a network any exit serves: it represents a
  place, never clients.
- **What it sends, and when.** Only questions that would go through an
  exit carry it: names in zones found to vary, and the learning probes.
  Every hint network goes with every such name, whoever asked. Questions
  for the root, top-level domains, DS, DNSKEY, NS and SOA never carry one.
- **When it is not enough.** Name servers that ignore a client subnet, or
  honor one only from resolvers they have an agreement with, answer a hint
  exit as they answer the server: its clients get the server's own answer,
  as without private locality. Where that matters, a tunnel exit works
  with every name server. A name server that rejects the option is asked
  again without it.
- **Checking it.** The *Private locality* page shows each hint exit's
  network and how often it was honored: the share of answers whose name
  server said it used the network (a client subnet scope above 0, for the
  network asked about; in the metrics, `dnsnova_locality_hint_answers_total`).
  *Trace a lookup › Through an exit* shows what a name resolves to with it.

Tunnel and hint exits can be mixed, up to 16 in all. Zones are learned
through either kind: a zone marked through a hint exit is one whose name
servers answer differently for its network.

## Settings

All in `[locality]`. Like `[cluster]`, the table is the node's own (its
exits are its own tunnels): it is never taken from a primary, and the
exits and their limits are changed only in the file on the server. Once
exits are set, it is turned on and off in the admin interface too:
*Settings › DNS & upstreams › Answer location*, which chooses among this
server's answers, EDNS Client Subnet (each client's network, or one for
all) and private locality. The
*Private locality* page says, while it is off, what it still needs.

Other exits (added, removed, in another order), or turning it off, take
effect between lookups: the change waits for the lookups under the old
exits, at most as long as the slowest of them, so that none uses both. The
answers kept for each place are forgotten, as they belonged to the old
exits; the zones found to vary are kept. A lookup that outlasts its client
(the other places of a lookup made for every place) finishes with the old
exits and keeps nothing; a measurement through an exit being replaced
gets SERVFAIL.

| Setting | Default | What it does |
|---|---|---|
| `enabled` | `false` | Turns it on (needs recursion, not with EDNS Client Subnet) |
| `exits` | none | The exits, tunnel or hint, as above (up to 16) |
| `exit_timeout` | `800ms` | How long a client waits for its exit's answer |
| `fanout_qps` | `200` | Names asked from every place, per second at most |
| `relearn` | `168h` | How long a zone found not to vary stays so |
| `country_sources` | the 5 registries | Where the country table comes from |
| `measure_path` | none | A secret DoH path for measuring tools |

## Clients and countries

When an exit serves clients by country, the files of the five regional
Internet registries (delegated-extended) are downloaded once a day, kept in
`data_dir/locality/`, and the table is built from them; a download that
fails or does not look like a registry file keeps the copy in use. A
registry records where an address was assigned, which is where it is used
for most addresses but not all. `country_sources` replaces the five
sources (http(s) URLs or absolute paths, for a mirror or a server without
internet access to the registries).

## The site placement report

The *Private locality* page counts, in memory since start, the queries
from each country and how many were for names whose answers vary. Counts
only: no names, no addresses. Its last column, the share of all queries
that came from a country for names that vary, shows where an exit would
help most.

## When an exit fails

- A client whose exit has not answered within `exit_timeout` gets the
  server's own answer; the exit's answer, when it comes, is kept for the
  next client.
- Eight timeouts in a row through an exit, or three names that it fails to
  resolve while the server resolves them, take it out: it is not asked for
  30 seconds, then tried again (the pause doubles each time, up to 10
  minutes). Its clients get the server's answers meanwhile, and an alert
  says so (`locality_exit`).
- A flood of random names under a zone that varies would ask every place
  for each: over `fanout_qps` a second, names are asked from here alone.
  The per-client limits apply as to every query.

## Measuring through an exit

With `measure_path` set (a secret path, like `ecs.client_path`), a DoH
query to `https://your-server<measure_path>/<exit>` is resolved with every
zone below the top-level domains asked through that exit (for a hint exit:
from here, with its network). Its answers are
never cached or shared, and are neither filtered nor logged. It is for
tools that measure how names resolve in a place, which public resolvers
with a client subnet do only for name servers that honor one.

## Security

- **What a compromised exit can do:** change the answers that pass through
  it, for zones that vary, when they are not signed. A hint exit has no
  host: its questions and answers take the server's own path. Signed answers are
  validated as always, and DS and DNSKEY never pass through an exit, so an
  exit cannot change the chain of trust.
- **Between the server and an exit,** the tunnel is encrypted. On the far
  side, the questions are seen as the server's own network sees those it
  sends.
- **Forged answers:** every protection works through an exit as from here
  (random ports and IDs, DNS Cookies, TCP when an answer looks forged),
  each with what it has learned about servers seen from that exit (round
  trips, cookies), which differ from what is seen from here.
- **An exit is not an open relay:** it forwards port 53 from its tunnel
  only.

## Costs

- **Questions:** each name in a zone that varies is asked from every place,
  (exits + 1) times, hint exits included; the root, top-level domains and
  every other name as before. Learning adds at most 20 probes a second, one per zone every 20
  seconds (two questions when the answers differ).
- **Memory:** an answer per place for the names that vary, which have
  short lifetimes (often 20 seconds); a table of the zones seen, at most
  20,000.
- **Speed:** off, nothing changes (the same allocations; an answer from
  the cache took 419 ns against 418 before, the median of 12 runs each,
  alternated). On, picking the client's answer and counting it adds 60
  to 70 ns to an answer from the cache. A client of an exit waits, the first
  time a name is needed, for its exit's lookup instead of the server's.
- **Disk:** the zones found to vary are saved with the cache, when it is
  kept (`locality-zones.bin`: zone names only). Answers that vary are not
  saved.
