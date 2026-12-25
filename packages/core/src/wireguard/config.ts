export * as WgConfigModule from "./config.js"

export interface WgAddress { ip: string; prefix: number }
export interface WgPeer {
  publicKey: Uint8Array
  presharedKey?: Uint8Array
  allowedIps: WgAddress[]
  endpoint: { host: string; port: number }
  keepalive?: number
}
export interface WgConfig {
  privateKey: Uint8Array
  addresses: WgAddress[]
  dns: string[]
  mtu?: number
  peers: WgPeer[]
}

function base64Key(value: string): Uint8Array {
  const decoded = Buffer.from(value, "base64")
  if (decoded.length !== 32) throw new Error(`key must be 32 bytes after base64 decode, got ${decoded.length}`)
  return new Uint8Array(decoded)
}

function parseCidr(value: string): WgAddress {
  const slash = value.indexOf("/")
  if (slash < 0) throw new Error(`invalid CIDR: ${value}`)
  return { ip: value.slice(0, slash).trim(), prefix: Number(value.slice(slash + 1)) }
}

function parseEndpoint(value: string): { host: string; port: number } {
  const match = /^\[([^\]]+)\]:(\d+)$/.exec(value) ?? /^([^:\s]+):(\d+)$/.exec(value)
  if (!match) throw new Error(`invalid endpoint: ${value}`)
  return { host: match[1], port: Number(match[2]) }
}

export function parseWgConfig(text: string): WgConfig {
  let section = ""
  let privateKey: Uint8Array | undefined
  const addresses: WgAddress[] = []
  const dns: string[] = []
  let mtu: number | undefined
  let peer: {
    publicKey?: string
    presharedKey?: string
    allowedIps?: WgAddress[]
    endpoint?: { host: string; port: number }
    keepalive?: number
  } | undefined
  const peers: WgPeer[] = []
  const finishPeer = () => {
    if (!peer) return
    if (!peer.publicKey) throw new Error("peer missing PublicKey")
    if (!peer.endpoint) throw new Error("peer missing Endpoint")
    peers.push({
      publicKey: base64Key(peer.publicKey),
      presharedKey: peer.presharedKey === undefined ? undefined : base64Key(peer.presharedKey),
      allowedIps: peer.allowedIps ?? [],
      endpoint: peer.endpoint,
      keepalive: peer.keepalive,
    })
    peer = undefined
  }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue
    if (line.startsWith("[")) {
      finishPeer()
      section = line.slice(1, line.indexOf("]")).trim().toLowerCase()
      continue
    }
    if (section === "socks5") continue
    const eq = line.indexOf("=")
    if (eq < 0) continue
    const key = line.slice(0, eq).trim()
    const value = line.slice(eq + 1).trim()
    if (section === "interface") {
      if (key === "PrivateKey") privateKey = base64Key(value)
      else if (key === "Address") addresses.push(parseCidr(value))
      else if (key === "DNS") for (const entry of value.split(",")) dns.push(entry.trim())
      else if (key === "MTU") mtu = Number(value)
    } else if (section === "peer") {
      peer ??= {}
      if (key === "PublicKey") peer.publicKey = value
      else if (key === "PresharedKey") peer.presharedKey = value
      else if (key === "AllowedIPs") peer.allowedIps = value.split(",").map((entry) => parseCidr(entry.trim()))
      else if (key === "Endpoint") peer.endpoint = parseEndpoint(value)
      else if (key === "PersistentKeepalive") peer.keepalive = Number(value)
    }
  }
  if (!privateKey) throw new Error("config missing [Interface] PrivateKey")
  finishPeer()
  if (peers.length === 0) throw new Error("config has no [Peer]")
  return { privateKey, addresses, dns, mtu, peers }
}
