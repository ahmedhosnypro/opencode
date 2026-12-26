# WireGuard free-gateway routing

This branch adds a fully built-in WireGuard tunnel to opencode. It routes AI
provider requests through ProtonVPN free servers so free-tier usage limits
apply per exit IP instead of per account — and when a limit is hit, opencode
rotates to a fresh exit and retries transparently.

Everything is compiled into the single `opencode` binary: the crypto
(BLAKE2s, ChaCha20-Poly1305, Noise-IK), a userspace IP/TCP/DNS stack, and a
local HTTP CONNECT proxy. No `wg-quick`, no kernel module, no root.

## How it works

1. `wireguard.enabled: true` in opencode.json arms the runtime (a config
   observer applies it at startup and on every config change).
2. The first request from a targeted provider starts the tunnel:
   - picks the first unused config from `wireguard.configDir`
   - performs the Noise-IK handshake with the Proton server over UDP
   - derives session keys; all traffic is ChaCha20-Poly1305-encrypted
   - the userspace netstack provides TCP and DNS inside the tunnel
   - starts a localhost HTTP CONNECT proxy on a random port
   - verifies the egress IP differs from the direct one (fail-closed)
3. Targeted providers' fetches run inside a proxy scope and exit through the
   tunnel. Non-targeted and localhost providers are never tunneled.
4. On a `FreeUsageLimitError` the runtime rotates: tears down the tunnel,
   starts the next config, retries once. Capped at 5 rotations per UTC day.

## Building and releasing

`.github/workflows/release-wireguard.yml` (dispatch on the `release/wireguard`
branch) builds the Rune web bundle and the CLI for 12 targets — Linux
(x64/arm64, glibc/musl, baseline), macOS (x64/baseline/arm64), Windows
(x64/baseline/arm64) — and publishes a GitHub release. The binary version is
stamped from the latest published upstream opencode release, so free-model
gating accepts it. Builds are unsigned; expect SmartScreen/Gatekeeper
warnings on Windows/macOS.

## Installing

Download the asset for your platform from the releases page, extract, and put
`cli-<target>/bin/opencode` on PATH. On Linux glibc use `linux-x64.zip`; on
Alpine/musl use `linux-x64-musl.zip`.

## Usage

Generate one wg-quick config per free server (server list and device config
live outside this repo):

```sh
opencode wireguard generate \
  --from /path/to/protonvpn.conf \
  --servers /path/to/free-servers.json \
  --dir ~/.config/opencode/wireguard
```

Enable the tunnel in opencode.json:

```json
{
  "wireguard": {
    "enabled": true,
    "configDir": "~/.config/opencode/wireguard"
  }
}
```

`wireguard.providerId` (default `opencode`) selects which provider's requests
are tunneled. Localhost providers must not be targeted — traffic to them
would exit at the tunnel's remote end.

## Server list

The 109-server list is extracted from Proton's server list cache
(`Tier 0`, `Status true`, deduplicated) and lives next to the device configs
in the infrastructure repo — not bundled in this binary. Regenerate with
`packages/core/script/extract-free-servers.ts <output-path>` using a fresh
`serverlist.json` + `clientconfig.json`.
