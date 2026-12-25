import { describe, expect, test } from "bun:test"
import { Option } from "effect"
import { parseInline } from "../../src/config.js"
import { applyWireguard } from "../../src/config/plugin/observers.js"
import { WireGuard } from "../../src/wireguard/runtime.js"

describe("wireguard config wiring", () => {
  test("a parsed wireguard.enabled config reaches the runtime", () => {
    WireGuard.resetForTests()
    const document = Option.getOrThrow(parseInline(`{ "wireguard": { "enabled": true } }`))
    applyWireguard([document])
    expect(WireGuard.isEnabled()).toBe(true)
  })

  test("an absent section disables the runtime", () => {
    WireGuard.resetForTests()
    WireGuard.configure({ enabled: true })
    const document = Option.getOrThrow(parseInline(`{}`))
    applyWireguard([document])
    expect(WireGuard.isEnabled()).toBe(false)
  })

  test("an unknown-keys-only section stays disabled", () => {
    WireGuard.resetForTests()
    const document = Option.getOrThrow(parseInline(`{ "wireguard": { "nope": true } }`))
    applyWireguard([document])
    expect(WireGuard.isEnabled()).toBe(false)
  })
})
