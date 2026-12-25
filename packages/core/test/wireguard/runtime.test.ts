import { describe, expect, test } from "bun:test"
import { WireGuard } from "../../src/wireguard/runtime.js"

const tmpLedger = (name: string) => `${import.meta.dir}/../../../test/tmp-runtime-${name}-${Math.random().toString(36).slice(2)}.json`

// Fake tunnel: each "config" is a server name; the fake egress IP derives from it.
let nextPort = 20000
const fakeTunnels: { name: string; egressIp: string; port: number; closed: boolean }[] = []

function setupFakeFactory(configNames: string[], usedBlocks: string[] = []) {
  fakeTunnels.length = 0
  WireGuard.tunnelFactoryForTests({
    listConfigs: async () => configNames,
    start: async (name: string) => {
      const egressIp = `198.51.${name.length}.1`
      const tunnel = {
        name,
        egressIp,
        port: ++nextPort,
        closed: false,
        close() {
          this.closed = true
        },
      }
      fakeTunnels.push(tunnel)
      return tunnel
    },
    baselineIp: async () => "203.0.113.1",
    ledgerPath: tmpLedger("fake"),
  })
}

describe("WireGuard runtime", () => {
  test("disabled by default; targets() false", () => {
    WireGuard.resetForTests()
    expect(WireGuard.isEnabled()).toBe(false)
    expect(WireGuard.targets("opencode")).toBe(false)
  })

  test("ensure starts the first unused config and returns the proxy port", async () => {
    WireGuard.resetForTests()
    setupFakeFactory(["nl-free-01", "us-free-03"])
    WireGuard.configure({ enabled: true })
    const port = await WireGuard.ensure()
    expect(port).toBeGreaterThan(0)
    expect(fakeTunnels[0].name).toBe("nl-free-01")
    expect(fakeTunnels[0].closed).toBe(false)
  })

  test("rotate moves to the next config and closes the old tunnel", async () => {
    WireGuard.resetForTests()
    setupFakeFactory(["nl-free-01", "us-free-03", "jp-free-05"])
    WireGuard.configure({ enabled: true })
    await WireGuard.ensure()
    const newPort = await WireGuard.rotate()
    expect(newPort).toBeGreaterThan(0)
    expect(fakeTunnels[0].closed).toBe(true)
    expect(fakeTunnels[1].name).toBe("us-free-03")
  })

  test("rotation cap reached throws", async () => {
    WireGuard.resetForTests()
    setupFakeFactory(["nl-free-01", "us-free-03"])
    WireGuard.configure({ enabled: true })
    await WireGuard.ensure()
    for (let i = 0; i < 5; i++) await WireGuard.rotate()
    await expect(WireGuard.rotate()).rejects.toThrow("rotation cap")
  })

  test("withTunnel scopes only the target provider", async () => {
    WireGuard.resetForTests()
    setupFakeFactory(["nl-free-01"])
    WireGuard.configure({ enabled: true })
    let sawProxy = false
    await WireGuard.withTunnel("opencode", async () => {
      sawProxy = WireGuard.currentProxyUrl() !== undefined
    })
    expect(sawProxy).toBe(true)
    let sawDirect = false
    await WireGuard.withTunnel("anthropic", async () => {
      sawDirect = WireGuard.currentProxyUrl() === undefined
    })
    expect(sawDirect).toBe(true)
  })
})
