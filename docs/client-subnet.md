# EDNS Client Subnet

Content networks answer a name with the servers nearest to where the
question comes from. Asked by a resolver far from its clients, they choose
servers near the resolver. EDNS Client Subnet (ECS, RFC 7871) sends a
network with the question, and name servers that honor it answer for that
network instead. It is off by default; there are two ways to turn it on,
under *Settings › DNS & upstreams › Answer location*, or in `[ecs]`.

| | Each client's own network | One network for all |
|---|---|---|
| Setting | `client_networks = true` | `address = "<network>"` |
| Sent | each client's network, cut to `/24` (IPv6 `/56`) | the one network you choose |
| Each client gets | the answer for its own network | the answer for that network |
| Name servers see | clients' networks | that network only |

The two cannot be on together, nor with
[private locality](./private-locality.md), which sends nothing about
clients.

## Each client's own network

```toml
[ecs]
client_networks = true
ipv4_prefix = 24   # 8 to 24
ipv6_prefix = 56   # 16 to 56
```

- **What is sent.** The client's address cut to `ipv4_prefix` bits
  (`ipv6_prefix` for IPv6), never the whole address: the lengths RFC 7871
  recommends by default. Shorter sends less, and answers fit clients less
  closely. A query that carries its own client subnet (a forwarder in front
  of the server adds one, for instance) is taken at its word, cut to the
  same lengths, and answered with the scope (RFC 7871 7.2.2).
- **When nothing is sent.** A client on a private network, or any network
  not on the internet, says nothing of where it is: none is sent, and it
  gets the answer for this server's place. So does a query whose own option
  says `/0`, which asks for its network not to be sent (RFC 7871 7.1.2).
- **To whom.** With recursion, only the name servers asked for the client's
  own names: never the servers of the root or of top-level domains, which
  answer the same for every network, nor the questions that only find the
  way (NS, DS, DNSKEY, SOA), nor the lookups made on the way, such as a name
  server's address. Without recursion, the upstream resolvers, which must
  support ECS for it to have any effect. Names under `local.forward` never
  carry it.
- **What name servers learn.** The network of each client that asks for a
  name of theirs. The public status page says so, with the lengths.

### How answers are kept

An answer holds for the network the name server says, its scope (RFC 7871
7.3.1), and is kept for it alone:

- **Scope 0** (or no option in the reply): the same for every network,
  kept once and given to every client.
- **A scope above 0:** given only to clients within that network; a
  client of another network is asked for afresh.
- **Asked without a network** (a client on a private network): kept apart,
  and given only to other clients without one: it was made for this
  server's place.

With recursion, a client's own names are asked afresh for its network and
never go into the shared record cache; delegations, name server addresses
and DNSSEC keys are shared as usual, except a referral made for one
network. A failure is kept briefly, for the client's network only.
Answers for one network are not saved with `cache.persist`, and a cache
file saved with other settings is not loaded. Turning it on or off, or
changing a length, clears the cache.

## One network for all

```toml
[ecs]
address = "198.51.100.0/24"
```

One network you choose, such as where most clients are, goes with every
question for a name's records (an address stands for its `/24`, IPv6
`/56`). Every client gets the answer for it; clients' addresses and
networks are never sent. It must be a network on the internet: private,
documentation and other special-purpose ranges are refused, as in this
example, which stands for a real one.

## Measuring from a network

`ecs.client_path`, a secret DoH path, answers each query for the network
its own option names, straight from the recursion: nothing is cached or
shared. It is for measurement tools, not for clients; see the example
configuration.
