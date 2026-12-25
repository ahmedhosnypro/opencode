# WireGuard Routing for the Free Gateway — Design

Date: 2026-12-25
Status: Approved design, pending implementation plan
Target: `packages/core` (new `src/wireguard/` module + integration in `src/aisdk.ts`)

## Purpose

OpenCode's free-tier message limit is enforced per egress IP block (IPv4 `/32`, IPv6 `/64`), resetting at 00:00 UTC. This feature routes the free gateway provider's traffic through an in-process WireGuard tunnel so that, when a free-limit error is detected in-process, OpenCode rotates to a fresh tunnel (new egress IP) and transparently retries the same request. All other providers stay direct.

The feature lives inside OpenCode's own code. There is no log tailing, no external watcher, and no spawned VPN binary.

## Decisions (agreed during brainstorming)

| Question | Decision |
|---|---|
| Where does it live | Inside opencode (`packages/core`), not a separate project |
| Limit detection | In-process, from the provider's error response (`provider.free-limit` marker) |
| On limit | Auto-rotate tunnel + retry the same request transparently, once |
| Tunnel engine | In-process TypeScript WireGuard (no external binary, no WASM, no kernel TUN) |
| Config source | Local dir of wg-quick `.conf` files, seeded by a generator using the IronRouter `protonvpn-configs` branch data — free (Tier 0) servers only |
| Routing scope | Free gateway provider only; everything else direct |
| Egress ledger | Daily ledger of used egress blocks, resets 00:00 UTC |
| Device key | Full `.conf` files on disk (each carries the device private key) |
| TCP-inside-tunnel | Pure-TS minimal client-side userspace TCP stack (Approach A) |

## Architecture

New module `packages/core/src/wireguard/`:

| Unit | Purpose | Depends on |
|---|---|---|
| `config.ts` | Parse wg-quick `.conf` files; tolerates and ignores wireproxy `[Socks5]` sections | — |
| `crypto.ts` | X25519 + ChaCha20-Poly1305 via `node:crypto`; pure-TS BLAKE2s (Bun/BoringSSL does not expose it) | — |
| `noise.ts` | Noise-IK handshake (client/initiator only), TAI64N timestamps, replay window | `crypto` |
| `transport.ts` | UDP socket to the endpoint, transport messages, keepalives, session rekey/rotation | `noise` |
| `device.ts` | Tunnel state machine: sessions, IP-packet encrypt/decrypt, AllowedIPs routing | `transport` |
| `netstack/` | Minimal client-side TCP (handshake, retransmit, flow control, reassembly), IPv4, minimal UDP for tunneled DNS | `device` |
| `proxy.ts` | Local HTTP CONNECT listener bridging Bun fetch to netstack TCP | `netstack` |
| `runtime.ts` | Tunnel manager: lazy start, rotation, daily ledger, egress verification | all above |

### Request path (free gateway models only)

1. Chat request → AISDK `options.fetch` → runtime lazily starts a tunnel from the config dir (first use only; boot never pays tunnel bring-up).
2. Fetch is wrapped with `{proxy: "http://127.0.0.1:<port>"}` → CONNECT `api.host:443` → netstack TCP → WG-encrypted → UDP to the Proton entry IP. SSE streams flow back through the same path.
3. On a free-limit error detected in the response: mark the current egress block used in the daily ledger, pick the next server (skipping blocks used today), tear down the old tunnel, start the new one, verify egress changed, retry the request once transparently. If the retry also hits the limit, surface the original error.
4. All other providers: untouched, direct.

### Egress verification

After each tunnel start, an HTTPS probe (`https://ipwho.is/`, fallback `https://ipinfo.io/json`) through the tunnel confirms the egress IP differs from the host's direct baseline and records its block in the ledger before any real request rides the tunnel.

## WireGuard protocol layer

- Handshake: Noise-IKpsk2, initiation (148 B) / response (92 B); TAI64N timestamp; sliding-bitmap replay window (2048 entries).
- Crypto: X25519 via `node:crypto` `diffieHellman`; ChaCha20-Poly1305 via `createCipheriv("chacha20-poly1305")` with the WG 64-bit little-endian counter nonce; keyed BLAKE2s pure-TS (~200 lines) for MAC1/cookie and handshake hashing. Validated against the official WireGuard test vectors.
- Session lifecycle: rekey at `REKEY_AFTER_MESSAGES` (2^60) or 120 s; hard-expire at 180 s; `PersistentKeepalive` from the config (Proton: 25 s); cookie replies are consumed under load, never sent (client role).
- Transport: `Bun.udpSocket` to the config `Endpoint`; MTU 1420; MSS clamped to 1380.

## Userspace TCP stack

- Client-side only: full handshake, cumulative ACKs, out-of-order reassembly, advertised receive window, RFC 6298 RTO retransmission with backoff, fast retransmit on 3 dup-ACKs, FIN/RST teardown.
- Deliberately omitted: congestion control beyond a fixed small cwnd (10 MSS) — the tunnel carries 1–2 concurrent HTTPS connections to forgiving endpoints. No server-side state; we only dial.
- IPv4 only for MVP (Proton free servers are IPv4-entry; tunnel address from config `Address`). IPv6-in-tunnel is a follow-up.
- Tunneled DNS: minimal UDP path to the config `DNS` server (Proton: `10.2.0.1`) so hostnames resolve inside the tunnel — no DNS leak to the host resolver.

## OpenCode integration

- Hook point: `prepareOptions` in `packages/core/src/aisdk.ts` already wraps every SDK request's fetch. When the model's provider matches the WireGuard target provider and WireGuard mode is on, the fetch is wrapped with the tunnel's HTTP proxy. The target provider is identified by provider ID in the `wireguard` config section (default: opencode's built-in free gateway provider ID, pinned to its exact value during implementation from the provider registry).
- Limit detection: in the response/error classification path where opencode already recognizes provider errors — the `provider.free-limit` marker. Detection triggers the rotate-and-retry flow above.
- Fail-closed: with WireGuard enabled for the free gateway, a tunnel that cannot start or verify fails the request with a clear error. It never silently falls back to direct egress. Disabling the feature returns to plain direct egress.

## Configuration

- Tunnel configs: `~/.config/opencode/wireguard/*.conf` (wg-quick format).
- `opencode.json`: minimal `wireguard` section — `{ "enabled": true }` plus an optional config-dir override; everything else defaults.
- Generator: `opencode wireguard generate` — reads a bundled `free-servers.json` at `packages/core/src/wireguard/free-servers.json` (extracted from the IronRouter `protonvpn-configs` branch: 118 Tier-0 servers with entry IPs + X25519 public keys; WG ports from the branch's `clientconfig.json`, default 51820 with the config's port list as fallback), takes the device private key from an existing `.conf` (`--from <file>`), and writes one `.conf` per free server. Free servers only; works offline.

## Daily ledger

`~/.config/opencode/wireguard/ledger.json`:

```json
{ "day": "2026-12-25", "blocks": { "203.0.113.7/32": { "server": "nl-free-01", "at": "2026-12-25T13:04:05Z" } } }
```

- Reset at 00:00 UTC (checked lazily on access).
- Rotation skips blocks already recorded today.
- Per-day rotation cap: 5 (matching OpenCode-Unlimited's watcher cap) to avoid hammering.
- If every available block is spent, the original limit error surfaces with a "resets at 00:00 UTC" note.

## Error handling

- Tunnel start/verify failure with the feature enabled: request fails closed with a clear error naming the stage (config parse, handshake, egress verify).
- Rotation cap reached or all blocks spent: original limit error surfaced, no further rotation that day.
- Malformed `.conf` files: skipped at dir scan, listed in the error if no usable config remains.
- Tunnel death mid-stream (UDP path loss, rekey failure): the in-flight request fails with a provider error; the next request lazily restarts the tunnel. No automatic mid-stream reconnect in MVP.

## Testing

- Unit: WG crypto + handshake against official test vectors; config parser (including `[Socks5]` tolerance); ledger day-rollover; TCP stack against a simulated lossy/reordering link harness.
- Integration: real tunnel to a Proton free server — handshake, HTTPS fetch through the proxy path, egress probe, forced rotation via a mocked limit error, retry transparency.
- Regression: the existing opencode test suite stays green; the feature is inert unless `wireguard.enabled` is set.

## Out of scope (MVP)

- IPv6 inside the tunnel.
- ProtonVPN API integration (server fetch, device registration) — configs come from the dir + bundled free-server list.
- Routing any provider other than the free gateway through tunnels.
- Mid-stream tunnel reconnect.
- The OpenCode-Unlimited identity/session-reid machinery — this design only changes the network path.
