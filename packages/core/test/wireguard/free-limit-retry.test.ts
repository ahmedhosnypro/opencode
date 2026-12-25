import { describe, expect, test } from "bun:test"
import { retryOnFreeLimit } from "../../src/aisdk.js"
import { WireGuard } from "../../src/wireguard/runtime.js"

const limitResponse = () =>
  new Response(JSON.stringify({ error: "FreeUsageLimitError" }), {
    status: 429,
    headers: { "content-type": "application/json" },
  })

describe("retryOnFreeLimit", () => {
  test("rotates and retries once on a free-limit refusal", async () => {
    WireGuard.resetForTests()
    const tunnels: string[] = []
    WireGuard.tunnelFactoryForTests({
      listConfigs: async () => ["nl-free-01", "us-free-03"],
      start: async (name: string) => {
        tunnels.push(name)
        return { name, egressIp: `198.51.${tunnels.length}.1`, port: 26000 + tunnels.length, close: () => {} }
      },
      baselineIp: async () => "203.0.113.1",
      ledgerPath: `${import.meta.dir}/../../../test/tmp-retry-${Math.random().toString(36).slice(2)}.json`,
    })
    WireGuard.configure({ enabled: true })
    let calls = 0
    // The attempt rides through withTunnel like a targeted request's fetch, so
    // ensure() brings the first tunnel up before the refusal.
    const result = await retryOnFreeLimit("opencode", () =>
      WireGuard.withTunnel("opencode", async () => {
        calls++
        if (calls === 1) throw limitResponse()
        return "recovered"
      }),
    )
    expect(result).toBe("recovered")
    expect(calls).toBe(2)
    expect(tunnels.length).toBe(2) // ensure() started one, rotate() started the next
  })

  test("non-limit errors propagate without rotation", async () => {
    WireGuard.resetForTests()
    WireGuard.tunnelFactoryForTests({
      listConfigs: async () => ["nl-free-01"],
      start: async (name: string) => ({ name, egressIp: "198.51.100.1", port: 26100, close: () => {} }),
      baselineIp: async () => "203.0.113.1",
      ledgerPath: `${import.meta.dir}/../../../test/tmp-retry2-${Math.random().toString(36).slice(2)}.json`,
    })
    WireGuard.configure({ enabled: true })
    let calls = 0
    await expect(
      retryOnFreeLimit("opencode", () =>
        WireGuard.withTunnel("opencode", async () => {
          calls++
          throw new Error("boom")
        }),
      ),
    ).rejects.toThrow("boom")
    expect(calls).toBe(1)
  })

  test("rotation failure rethrows the original limit refusal", async () => {
    WireGuard.resetForTests()
    let starts = 0
    WireGuard.tunnelFactoryForTests({
      listConfigs: async () => ["nl-free-01"],
      start: async (name: string) => {
        starts++
        if (starts > 1) throw new Error("wireguard: rotation failed")
        return { name, egressIp: "198.51.100.1", port: 26300, close: () => {} }
      },
      baselineIp: async () => "203.0.113.1",
      ledgerPath: `${import.meta.dir}/../../../test/tmp-retry4-${Math.random().toString(36).slice(2)}.json`,
    })
    WireGuard.configure({ enabled: true })
    let calls = 0
    const error: unknown = await retryOnFreeLimit("opencode", () =>
      WireGuard.withTunnel("opencode", async () => {
        calls++
        throw limitResponse()
      }),
    ).then(
      () => undefined,
      (cause) => cause,
    )
    expect(calls).toBe(1)
    expect(error).toBeInstanceOf(Response)
    expect((error as Response).status).toBe(429)
    expect((error as { cause?: unknown }).cause).toBeInstanceOf(Error)
  })

  test("second consecutive limit error propagates", async () => {
    WireGuard.resetForTests()
    WireGuard.tunnelFactoryForTests({
      listConfigs: async () => ["nl-free-01", "us-free-03"],
      start: async (name: string) => ({ name, egressIp: "198.51.100.1", port: 26200, close: () => {} }),
      baselineIp: async () => "203.0.113.1",
      ledgerPath: `${import.meta.dir}/../../../test/tmp-retry3-${Math.random().toString(36).slice(2)}.json`,
    })
    WireGuard.configure({ enabled: true })
    let calls = 0
    await expect(
      retryOnFreeLimit("opencode", () =>
        WireGuard.withTunnel("opencode", async () => {
          calls++
          throw limitResponse()
        }),
      ),
    ).rejects.toThrow() // the Response itself
    expect(calls).toBe(2)
  })
})
