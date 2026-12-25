import { describe, expect, test } from "bun:test"
import { extractFreeServers, generateConfigs } from "../../src/wireguard/servers.js"
import { parseWgConfig } from "../../src/wireguard/config.js"

const SERVERLIST = {
  LogicalServers: [
    {
      Name: "NL-FREE#1", Tier: 0, Status: true, EntryCountry: "NL", ExitCountry: "NL", City: "Amsterdam",
      Servers: [{ EntryIP: "185.156.175.10", Domain: "nl-01.protonvpn.net", X25519PublicKey: "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0=", Status: 1 }],
    },
    {
      Name: "US-FREE#2", Tier: 2, Status: true, EntryCountry: "US", ExitCountry: "US", City: "NYC",
      Servers: [{ EntryIP: "1.2.3.4", X25519PublicKey: "AAAA", Status: 1 }],
    },
    {
      Name: "JP-FREE#3", Tier: 0, Status: false, EntryCountry: "JP", ExitCountry: "JP", City: "Tokyo",
      Servers: [{ EntryIP: "5.6.7.8", X25519PublicKey: "BBBB", Status: 1 }],
    },
  ],
}
const CLIENTCONFIG = { DefaultPorts: { WireGuard: { UDP: [51820, 443] } } }

describe("extractFreeServers", () => {
  test("keeps only Tier 0, Status true servers", () => {
    const servers = extractFreeServers(SERVERLIST, CLIENTCONFIG)
    expect(servers.length).toBe(1)
    expect(servers[0]).toEqual({
      name: "NL-FREE#1", country: "NL", city: "Amsterdam",
      entryIp: "185.156.175.10", publicKey: "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0=", port: 51820,
    })
  })
})

describe("generateConfigs", () => {
  test("writes parseable wg-quick configs carrying the device key", async () => {
    const outDir = `${import.meta.dir}/../../../test/tmp-wg-configs-${Math.random().toString(36).slice(2)}`
    const deviceKey = Buffer.alloc(32, 7).toString("base64")
    const paths = generateConfigs(extractFreeServers(SERVERLIST, CLIENTCONFIG), deviceKey, outDir)
    expect(paths.length).toBe(1)
    const text = await Bun.file(paths[0]).text()
    const config = parseWgConfig(text)
    expect(Buffer.from(config.privateKey).toString("base64")).toBe(deviceKey)
    expect(config.peers[0].endpoint).toEqual({ host: "185.156.175.10", port: 51820 })
    expect(config.addresses).toEqual([{ ip: "10.2.0.2", prefix: 32 }])
  })
})
