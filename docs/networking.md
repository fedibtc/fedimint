# Fedimint networking

Default ports:

* fedimintd p2p: 8173
* fedimint API: 8174
* ln-gateway API: 8175

To be expanded.

## Guardian Iroh P2P upgrades

In Iroh-enabled federations, guardian-to-guardian P2P uses Iroh 1.x while the
client-facing guardian API continues to use the backwards-compatible Iroh 0.35
endpoint. Iroh 0.35 and 1.x P2P transports cannot connect to each other. Upgrades
across this boundary must therefore be coordinated. Consensus can continue while
a quorum (the required threshold of guardians) runs mutually compatible
software, so guardians may be upgraded in a staggered sequence. However, the old
transport loses quorum before the new transport gains it. Upgrade the guardians
in close succession to minimize this interval, during which neither group has
quorum and consensus cannot make progress. Rolling back across the incompatible
transport boundary is unsupported.

`FM_IROH_RELAY` remains the Iroh 0.35 API relay setting.
`FM_IROH_P2P_RELAY` configures Iroh 1.x relays for guardian P2P. If the latter is
unset, guardian P2P uses the Fedimint-operated Iroh 1.x relays; an explicit list
overrides that default. `FM_IROH_RELAYS_ENABLE=0` disables relays regardless of
the list. Do not configure a 0.35-only relay as an Iroh 1.x P2P relay.

Configure relays by their origin, such as `https://relay.example`. From Iroh
1.5 on, guardians dial a configured relay URL differently than before:

- Before 1.5 a guardian dialed the relay at `/relay` and probed it at `/ping`
  whatever path the configured URL had; from 1.5 on it keeps the path and
  appends `relay` and `ping`. So `https://relay.example/relay` now dials
  `/relay/relay`, and a relay configured as `https://example.com/iroh/` is
  reached at `/iroh/relay` and `/iroh/ping` by upgraded guardians but at
  `/relay` and `/ping` by guardians that are not upgraded yet.
- From 1.5 on the URL's query is no longer sent to the relay, so a relay that
  authenticates guardians through a query parameter rejects them. Guardians
  ignore the query altogether: it is neither logged nor published, and two
  configured URLs that differ only in their query are one relay.

A relay that is the guardians' only route can stall consensus or setup if it
stops accepting them, so prepare an affected relay **before** upgrading any
guardian:

- **Origin relay configured with a path**, such as `https://relay.example/relay`:
  change the URL to the origin while the guardian still runs its current
  version, restart it, and check that a fresh connection goes through that
  relay.
- **Relay served under a prefix**, such as `https://example.com/iroh/`: keep
  serving `/relay` and `/ping` for guardians that are not upgraded yet, and
  route `/iroh/relay` and `/iroh/ping` to the same relay; the probe needs a
  successful 2xx response. Keep the old routes during the rollout. Upgrade one
  guardian first and, before upgrading the others, check that it advertises
  this relay as its home relay and that another guardian reaches it through
  the relay. An outbound connection from the upgraded guardian alone does not
  prove that.
- **Relay speaking the v3 relay protocol behind a proxy that terminates TLS**,
  with or without a prefix: the relay checks the public URL the guardian
  dialed, so add every public base URL guardians dial, including any prefix
  and non-default port such as `https://relay.example:8443/`, to the relay's
  `relay_urls` before upgrading the first guardian. Keep the old routes and
  protocol working during the rollout, and check the first upgraded guardian
  as above. Relays without v3 need no change for this.
- **Relay authenticating through a query parameter**: put an equivalent access
  restriction in place that does not depend on the query, such as an IP
  allowlist, **before** removing the token requirement. Check both that your
  guardians connect without the query and that other clients are still denied.
  If you cannot check both, postpone the upgrade. Before 1.5 the query was part
  of the relay address a guardian publishes, so treat a token in it as public.

A direct connection, an already open connection or another relay can hide a
broken setting, so check the relay itself, for example in its logs. Guardians
log a warning at startup for every relay URL with a path or a query, naming only
its host.

Guardian P2P publishes only its relay address through Pkarr when one is
available. Without a relay address, it publishes its direct IP addresses instead
so other guardians can discover it by endpoint ID. This fallback is required for
relay-disabled deployments, but discloses the guardian's direct P2P addresses to
the configured Pkarr service.

## Transitional Iroh 1.0 client API

The client-facing API keeps its original identity and Iroh 0.35 listener for
deployed clients. It also starts an Iroh 1.0 listener with a separately derived
identity by default. Set `FM_IROH_NEXT_ENABLE=false` to disable it before it is
advertised. Its bind address is configured by `FM_BIND_API_NEXT` and defaults
to the original API bind port plus 10. The Iroh 1.0 listener and capable clients
use the Fedimint-operated Iroh 1.x relay set. `FM_IROH_RELAYS_ENABLE=0` disables
relays for the listener; `FM_IROH_RELAY` remains exclusive to the Iroh 0.35 API
and `FM_IROH_P2P_RELAY` only overrides guardian P2P relays. This
migration endpoint is only supported for a federation configured with the
legacy Iroh API. Its runtime default is independent of the DKG-only
`FM_ENABLE_IROH` option. Existing federations configured without the legacy
Iroh API continue without either Iroh listener and log a warning.

The Iroh 1.x default relay set selects Fedimint-operated home relays rather than
n0's public relays. It is not an egress allowlist: clients and guardians can still
dial peers through other relay URLs advertised in those peers' address records.
The set is `eu01.iroh.fedimint.org` and `us01.iroh.fedimint.org`. It lists
each relay server under one name only: Iroh identifies a relay by its URL, so
endpoints homed on two names of the same server collide there as duplicate
endpoint ids.

Guardian metadata advertises the new identity in an optional field ignored by
older clients. Capable clients dial the advertised identity first. If it has not
connected within 5 seconds, or fails sooner, they also dial the guardian's
original identity over Iroh 0.35 and use whichever connects first. The client
keeps the original identity in the `fallback` query parameter of the in-memory
`iroh://<endpoint-id>/v1` URL; URLs are encoded without their query, so invite
codes and stored configs never carry it. A client that learns the metadata
while already running applies it when reopened.

URLs without the `/v1` marker are still dialed over both stacks at once, so a
guardian that serves Iroh 1.0 under its plain API identity is reached too.

This rollout is forward-only. Once a guardian advertises its Iroh 1.0 API
identity, that listener must remain enabled and reachable. Disabling it or
downgrading to a binary without the listener is unsupported. After
advertisement, setting `FM_IROH_NEXT_ENABLE=false` makes startup fail while the
persisted advertisement exists. Omitting the setting keeps the listener enabled.
