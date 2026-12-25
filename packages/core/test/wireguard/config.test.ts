import { describe, expect, test } from "bun:test"
import { parseWgConfig } from "../../src/wireguard/config.js"

const PRIV = Buffer.alloc(32, 1).toString("base64")
const PUB = Buffer.alloc(32, 2).toString("base64")

const PROTON_STYLE = `
[Interface]
PrivateKey = ${PRIV}
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1420

[Peer]
PublicKey = ${PUB}
AllowedIPs = 0.0.0.0/0
Endpoint = 185.156.175.10:51820
PersistentKeepalive = 25

[Socks5]
BindAddress = 127.0.0.1:1082
# wireproxy extra — must be ignored
`

describe("parseWgConfig", () => {
  test("parses a Proton-style config with a [Socks5] section", () => {
    const config = parseWgConfig(PROTON_STYLE)
    expect(Buffer.from(config.privateKey).toString("base64")).toBe(PRIV)
    expect(config.addresses).toEqual([{ ip: "10.2.0.2", prefix: 32 }])
    expect(config.dns).toEqual(["10.2.0.1"])
    expect(config.mtu).toBe(1420)
    expect(config.peers.length).toBe(1)
    const peer = config.peers[0]
    expect(Buffer.from(peer.publicKey).toString("base64")).toBe(PUB)
    expect(peer.allowedIps).toEqual([{ ip: "0.0.0.0", prefix: 0 }])
    expect(peer.endpoint).toEqual({ host: "185.156.175.10", port: 51820 })
    expect(peer.keepalive).toBe(25)
  })

  test("parses bracketed IPv6 endpoints", () => {
    const config = parseWgConfig(PROTON_STYLE.replace("185.156.175.10:51820", "[2607:f8b0:1::1]:443"))
    expect(config.peers[0].endpoint).toEqual({ host: "2607:f8b0:1::1", port: 443 })
  })

  test("throws on missing PrivateKey", () => {
    expect(() => parseWgConfig("[Peer]\nPublicKey = x\nEndpoint = 1.2.3.4:5\n")).toThrow("PrivateKey")
  })

  test("throws on missing Peer", () => {
    expect(() => parseWgConfig(`[Interface]\nPrivateKey = ${PRIV}\n`)).toThrow("Peer")
  })

  test("throws on a short key", () => {
    const short = Buffer.alloc(16, 3).toString("base64")
    expect(() => parseWgConfig(`[Interface]\nPrivateKey = ${short}\n[Peer]\nPublicKey = ${PUB}\nEndpoint = 1.2.3.4:5\n`)).toThrow("32 bytes")
  })
})
