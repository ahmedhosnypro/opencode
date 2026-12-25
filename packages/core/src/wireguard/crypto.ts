import crypto from "node:crypto"
import { blake2s, hmacBlake2s } from "./blake2s.js"

const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex")
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex")

function importPrivate(raw: Uint8Array): crypto.KeyObject {
  if (raw.length !== 32) throw new Error("x25519 private key must be 32 bytes")
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, Buffer.from(raw)]), format: "der", type: "pkcs8" })
}

function importPublic(raw: Uint8Array): crypto.KeyObject {
  if (raw.length !== 32) throw new Error("x25519 public key must be 32 bytes")
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(raw)]), format: "der", type: "spki" })
}

export function x25519Public(privateKey: Uint8Array): Uint8Array {
  const der = crypto.createPublicKey(importPrivate(privateKey)).export({ type: "spki", format: "der" })
  return new Uint8Array(der.subarray(der.length - 32))
}

export function x25519Dh(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  return new Uint8Array(
    crypto.diffieHellman({ privateKey: importPrivate(privateKey), publicKey: importPublic(publicKey) }),
  )
}

export function wgHash(data: Uint8Array): Uint8Array {
  return blake2s(data)
}

// WG MAC (MAC1/MAC2): keyed BLAKE2s with a 16-byte digest.
export function wgMac(key: Uint8Array, data: Uint8Array): Uint8Array {
  return blake2s(data, 16, key)
}

// WG KDF (HKDF, BLAKE2s-HMAC): prk = HMAC(ck, d); t0 = HMAC(prk, 0x1);
// t1 = HMAC(prk, t0 || 0x2); t2 = HMAC(prk, t1 || 0x3)
export function kdf(chainingKey: Uint8Array, data: Uint8Array): [Uint8Array, Uint8Array, Uint8Array] {
  const prk = hmacBlake2s(chainingKey, data)
  const t0 = hmacBlake2s(prk, new Uint8Array([1]))
  const t1 = hmacBlake2s(prk, new Uint8Array([...t0, 2]))
  const t2 = hmacBlake2s(prk, new Uint8Array([...t1, 3]))
  return [t0, t1, t2]
}

// TAI64N: 8-byte big-endian (unix seconds + 2^62) then 4-byte big-endian nanoseconds.
// BigInt keeps the 2^62 offset exact — it exceeds Number.MAX_SAFE_INTEGER.
export function tai64n(): Uint8Array {
  const now = BigInt(Date.now())
  const seconds = now / 1000n + (1n << 62n)
  const nanos = (now % 1000n) * 1000000n
  const out = new Uint8Array(12)
  let s = seconds
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(s & 0xffn)
    s >>= 8n
  }
  let n = nanos
  for (let i = 11; i >= 8; i--) {
    out[i] = Number(n & 0xffn)
    n >>= 8n
  }
  return out
}

const LABEL_MAC1 = new TextEncoder().encode("mac1----")
const LABEL_COOKIE = new TextEncoder().encode("Cookie--")

export function mac1Key(remoteStaticPublic: Uint8Array): Uint8Array {
  return wgHash(new Uint8Array([...LABEL_MAC1, ...remoteStaticPublic]))
}

export function cookieKey(remoteStaticPublic: Uint8Array): Uint8Array {
  return wgHash(new Uint8Array([...LABEL_COOKIE, ...remoteStaticPublic]))
}

// WG AEAD nonce: 4 zero bytes then the 64-bit LE counter.
export function wgNonce(counter: number): Uint8Array {
  const out = new Uint8Array(12)
  let v = BigInt(counter)
  for (let i = 0; i < 8; i++) {
    out[4 + i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}
