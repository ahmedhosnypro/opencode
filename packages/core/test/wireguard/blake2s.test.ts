import { describe, expect, test } from "bun:test"
import { blake2s, hmacBlake2s } from "../../src/wireguard/blake2s.js"

const hex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)))
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex")

describe("blake2s", () => {
  test("RFC 7693 empty vector", () => {
    expect(toHex(blake2s(new Uint8Array(0)))).toBe(
      "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
    )
  })

  test("RFC 7693 abc vector", () => {
    expect(toHex(blake2s(new TextEncoder().encode("abc")))).toBe(
      "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    )
  })

  test("multi-block inputs (64/65/512 bytes)", () => {
    expect(toHex(blake2s(new Uint8Array(64).fill(97)))).toBe(
      "651d2f5f20952eacaea2fba2f2af2bcd633e511ea2d2e4c9ae2ac0d9ffb7b252",
    )
    expect(toHex(blake2s(new Uint8Array(65).fill(97)))).toBe(
      "045f8ae18932119bd051ac7ba5c73db59892055fad5c32f82d79a6543d92a497",
    )
    const data = Uint8Array.from({ length: 512 }, (_, i) => i % 256)
    expect(toHex(blake2s(data))).toBe(
      "aeb5499d81f14cb10c2539411cbe3e71167293458543bfa4ca1f9584625fd4c6",
    )
  })

  test("keyed mode", () => {
    const key = new Uint8Array(32)
    expect(toHex(blake2s(new TextEncoder().encode("abc"), 32, key))).toBe(
      "4a33d50f22e524b07ac2d8e29557bc11810bf0d6e9c64451bc75681a5c05f329",
    )
    const data = Uint8Array.from({ length: 512 }, (_, i) => i % 256)
    expect(toHex(blake2s(data, 32, key))).toBe(
      "a46bc2eb0509356e082eadeed657865c6b28f767faf3697f961a7178b3d667e6",
    )
  })

  test("keyed output differs from unkeyed", () => {
    const data = new TextEncoder().encode("abc")
    expect(toHex(blake2s(data, 32, new Uint8Array(32)))).not.toBe(toHex(blake2s(data)))
  })

  test("rejects oversized key and outlen", () => {
    expect(() => blake2s(new Uint8Array(0), 32, new Uint8Array(33))).toThrow()
    expect(() => blake2s(new Uint8Array(0), 33)).toThrow()
  })
})

describe("hmacBlake2s", () => {
  test("deterministic and key-sensitive", () => {
    const data = new TextEncoder().encode("WireGuard v1 zx2c4 Jason@zx2c4.com")
    const a = hmacBlake2s(hex("01".repeat(32)), data)
    const b = hmacBlake2s(hex("01".repeat(32)), data)
    const c = hmacBlake2s(hex("02".repeat(32)), data)
    expect(toHex(a)).toBe(toHex(b))
    expect(toHex(a)).not.toBe(toHex(c))
    expect(a.length).toBe(32)
  })

  test("matches HMAC construction H((k^opad) || H((k^ipad) || m))", () => {
    const key = hex("0b".repeat(32))
    const message = new TextEncoder().encode("Hi There")
    const ipad = new Uint8Array(64)
    const opad = new Uint8Array(64)
    for (let i = 0; i < 64; i++) {
      const kb = i < key.length ? key[i] : 0
      ipad[i] = 0x36 ^ kb
      opad[i] = 0x5c ^ kb
    }
    const inner = blake2s(new Uint8Array([...ipad, ...message]))
    const outer = blake2s(new Uint8Array([...opad, ...inner]))
    expect(toHex(hmacBlake2s(key, message))).toBe(toHex(outer))
  })
})
