import { describe, expect, test } from "bun:test"
import { ConfigWireguard } from "@opencode/schema/config/wireguard"
import { Schema } from "effect"

describe("ConfigWireguard", () => {
  test("decodes a full section", () => {
    const decoded = Schema.decodeUnknownSync(ConfigWireguard.Info)({
      enabled: true,
      configDir: "/tmp/wg",
      providerId: "opencode",
    })
    expect(decoded.enabled).toBe(true)
    expect(decoded.configDir).toBe("/tmp/wg")
    expect(decoded.providerId).toBe("opencode")
  })

  test("decodes an empty section", () => {
    const decoded = Schema.decodeUnknownSync(ConfigWireguard.Info)({})
    expect(decoded.enabled).toBeUndefined()
  })
})
