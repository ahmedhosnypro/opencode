import { describe, expect, test } from "bun:test"
import { x25519Public, x25519Dh, kdf, tai64n, wgNonce, mac1Key, wgMac } from "../../src/wireguard/crypto.js"

const hex = (s: string) => Uint8Array.from(s.match(/../g)?.map((b) => parseInt(b, 16)) ?? [])
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex")

describe("x25519", () => {
  // RFC 7748 §6.1
  const alicePriv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  const alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
  const bobPriv = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
  const bobPub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
  const shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

  test("public key derivation", () => {
    expect(toHex(x25519Public(alicePriv))).toBe(toHex(alicePub))
    expect(toHex(x25519Public(bobPriv))).toBe(toHex(bobPub))
  })

  test("shared secret both directions", () => {
    expect(toHex(x25519Dh(alicePriv, bobPub))).toBe(toHex(shared))
    expect(toHex(x25519Dh(bobPriv, alicePub))).toBe(toHex(shared))
  })
})

describe("kdf", () => {
  test("official wireguard-go KDF vectors", () => {
    // device/kdf_test.go @ WireGuard/wireguard-go master
    const vectors = [
      {
        key: "746573742d6b6579",
        input: "746573742d696e707574",
        t0: "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
        t1: "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
        t2: "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
      },
      {
        key: "776972656775617264",
        input: "776972656775617264",
        t0: "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
        t1: "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
        t2: "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
      },
      {
        key: "",
        input: "",
        t0: "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
        t1: "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
        t2: "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
      },
    ]
    for (const v of vectors) {
      const [t0, t1, t2] = kdf(hex(v.key), hex(v.input))
      expect(toHex(t0)).toBe(v.t0)
      expect(toHex(t1)).toBe(v.t1)
      expect(toHex(t2)).toBe(v.t2)
    }
  })

  test("three outputs, deterministic, input-sensitive", () => {
    const ck = new Uint8Array(32).fill(1)
    const [a1, b1, c1] = kdf(ck, new TextEncoder().encode("data"))
    const [a2, b2, c2] = kdf(ck, new TextEncoder().encode("data"))
    const [a3] = kdf(ck, new TextEncoder().encode("other"))
    expect(toHex(a1)).toBe(toHex(a2))
    expect(toHex(b1)).toBe(toHex(b2))
    expect(toHex(c1)).toBe(toHex(c2))
    expect(toHex(a1)).not.toBe(toHex(a3))
    expect(a1.length).toBe(32)
    expect(b1.length).toBe(32)
    expect(c1.length).toBe(32)
  })
})

describe("wgMac", () => {
  test("16-byte keyed BLAKE2s digest (MAC1/MAC2 size)", () => {
    // Reference values from CPython hashlib.blake2s(digest_size=16, key=...)
    expect(toHex(wgMac(new Uint8Array(32).fill(9), new TextEncoder().encode("abc")))).toBe(
      "4638a2bde43c665f2d0bd72f33fe821d",
    )
    expect(toHex(wgMac(new Uint8Array(32), new TextEncoder().encode("abc")))).toBe(
      "25cbc82fd5b1e27b931777d77965336b",
    )
  })
})

describe("tai64n", () => {
  test("12 bytes, monotonic, TAI64 label offset", () => {
    const a = tai64n()
    expect(a.length).toBe(12)
    const seconds = ((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0
    expect(seconds).toBeGreaterThanOrEqual(0x40000000) // 2^62 offset high bits
    const b = tai64n()
    expect(Buffer.from(b).compare(Buffer.from(a))).toBeGreaterThanOrEqual(0)
  })
})

describe("wgNonce", () => {
  test("4 zero bytes then u64 LE counter", () => {
    // 0x01020304050607 is within Number.MAX_SAFE_INTEGER; larger literals
    // lose precision before BigInt() sees them.
    const n = wgNonce(0x01020304050607)
    expect(n.length).toBe(12)
    expect(n.subarray(0, 4).every((b) => b === 0)).toBe(true)
    expect(toHex(n.subarray(4))).toBe("0706050403020100")
  })
})

describe("mac1Key", () => {
  test("blake2s of label || key", () => {
    const pub = new Uint8Array(32).fill(9)
    const key = mac1Key(pub)
    expect(key.length).toBe(32)
    expect(toHex(key)).not.toBe(toHex(mac1Key(new Uint8Array(32).fill(8))))
  })
})
