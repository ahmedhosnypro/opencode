export * as Servers from "./servers.js"

import { mkdirSync, writeFileSync } from "node:fs"
import path from "node:path"

export interface FreeServer {
  name: string
  country: string
  city?: string
  entryIp: string
  publicKey: string
  port: number
}

interface RawServerEntry { EntryIP?: string; X25519PublicKey?: string; Status?: number }
interface RawLogical {
  Name?: string
  Tier?: number
  Status?: boolean
  EntryCountry?: string
  City?: string
  Servers?: RawServerEntry[]
}

export function extractFreeServers(serverlist: unknown, clientconfig: unknown): FreeServer[] {
  const logical = (serverlist as { LogicalServers?: RawLogical[] })?.LogicalServers ?? []
  const ports = (clientconfig as { DefaultPorts?: { WireGuard?: { UDP?: number[] } } })
    ?.DefaultPorts?.WireGuard?.UDP ?? []
  const port = typeof ports[0] === "number" ? ports[0] : 51820
  const servers: FreeServer[] = []
  const seen = new Set<string>()
  for (const entry of logical) {
    if (entry.Tier !== 0 || entry.Status !== true || !entry.Name) continue
    for (const physical of entry.Servers ?? []) {
      if (!physical.EntryIP || !physical.X25519PublicKey || physical.Status !== 1) continue
      // Proton lists one physical node repeatedly per Label with identical IP and key; keep the first.
      const key = `${entry.Name}|${physical.EntryIP}|${physical.X25519PublicKey}`
      if (seen.has(key)) continue
      seen.add(key)
      servers.push({
        name: entry.Name,
        country: entry.EntryCountry ?? "",
        city: entry.City,
        entryIp: physical.EntryIP,
        publicKey: physical.X25519PublicKey,
        port,
      })
    }
  }
  return servers
}

const sanitize = (name: string) => name.replace(/[^a-zA-Z0-9-]/g, "-")

export function generateConfigs(servers: FreeServer[], devicePrivateKeyB64: string, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true })
  const written: string[] = []
  for (const server of servers) {
    const filePath = path.join(outDir, `${sanitize(server.name)}-${server.entryIp}.conf`)
    const content = [
      "[Interface]",
      `PrivateKey = ${devicePrivateKeyB64}`,
      "Address = 10.2.0.2/32",
      "DNS = 10.2.0.1",
      "MTU = 1420",
      "",
      "[Peer]",
      `PublicKey = ${server.publicKey}`,
      "AllowedIPs = 0.0.0.0/0",
      `Endpoint = ${server.entryIp}:${server.port}`,
      "PersistentKeepalive = 25",
      "",
    ].join("\n")
    writeFileSync(filePath, content)
    written.push(filePath)
  }
  return written
}
