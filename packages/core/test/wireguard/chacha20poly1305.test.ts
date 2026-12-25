import { describe, expect, test } from "bun:test"
import { aeadEncrypt, aeadDecrypt } from "../../src/wireguard/chacha20poly1305.js"

const hex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)))
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex")

// RFC 8439 §2.8.2
const KEY = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
const NONCE = hex("070000004041424344454647")
const AAD = hex("50515253c0c1c2c3c4c5c6c7")
const PLAINTEXT = new TextEncoder().encode(
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
)
const CIPHERTEXT = hex(
  "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
    "3ff4def08e4b7a9de576d26586cec64b6116",
)
const TAG = hex("1ae10b594f09e26a7e902ecbd0600691")

describe("chacha20poly1305", () => {
  test("RFC 8439 §2.8.2 encrypt vector", () => {
    const box = aeadEncrypt(KEY, NONCE, AAD, PLAINTEXT)
    expect(box.length).toBe(PLAINTEXT.length + 16)
    expect(toHex(box.subarray(0, PLAINTEXT.length))).toBe(toHex(CIPHERTEXT))
    expect(toHex(box.subarray(PLAINTEXT.length))).toBe(toHex(TAG))
  })

  test("RFC 8439 §2.8.2 decrypt vector", () => {
    const plain = aeadDecrypt(KEY, NONCE, AAD, new Uint8Array([...CIPHERTEXT, ...TAG]))
    expect(new TextDecoder().decode(plain)).toBe(new TextDecoder().decode(PLAINTEXT))
  })

  test("round-trip with empty plaintext and empty aad", () => {
    const key = new Uint8Array(32).fill(7)
    const nonce = new Uint8Array(12).fill(3)
    const box = aeadEncrypt(key, nonce, new Uint8Array(0), new Uint8Array(0))
    expect(box.length).toBe(16)
    expect(aeadDecrypt(key, nonce, new Uint8Array(0), box).length).toBe(0)
  })

  test("tampered tag is rejected", () => {
    const box = aeadEncrypt(KEY, NONCE, AAD, PLAINTEXT)
    box[box.length - 1] ^= 1
    expect(() => aeadDecrypt(KEY, NONCE, AAD, box)).toThrow("aead: authentication failed")
  })

  test("tampered aad is rejected", () => {
    const box = aeadEncrypt(KEY, NONCE, AAD, PLAINTEXT)
    const badAad = AAD.slice()
    badAad[0] ^= 1
    expect(() => aeadDecrypt(KEY, NONCE, badAad, box)).toThrow()
  })
})
