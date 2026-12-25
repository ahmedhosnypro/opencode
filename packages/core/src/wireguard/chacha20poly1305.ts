// RFC 8439. Bun 1.5's node:crypto has no chacha20-poly1305 cipher, so this is pure TS.
// Poly1305 uses BigInt field arithmetic over 2^130-5: simple, correct, and fast enough
// for the 1-2 HTTPS connections a tunnel carries.

const rotl = (x: number, n: number) => ((x << n) | (x >>> (32 - n))) >>> 0

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number) {
  s[a] = (s[a] + s[b]) >>> 0
  s[d] = rotl(s[d] ^ s[a], 16)
  s[c] = (s[c] + s[d]) >>> 0
  s[b] = rotl(s[b] ^ s[c], 12)
  s[a] = (s[a] + s[b]) >>> 0
  s[d] = rotl(s[d] ^ s[a], 8)
  s[c] = (s[c] + s[d]) >>> 0
  s[b] = rotl(s[b] ^ s[c], 7)
}

function chachaBlock(key: Uint8Array, nonce: Uint8Array, counter: number, out: Uint8Array) {
  const state = new Uint32Array(16)
  state[0] = 0x61707865
  state[1] = 0x3320646e
  state[2] = 0x79622d32
  state[3] = 0x6b206574
  for (let i = 0; i < 8; i++)
    state[4 + i] = (key[4 * i] | (key[4 * i + 1] << 8) | (key[4 * i + 2] << 16) | (key[4 * i + 3] << 24)) >>> 0
  state[12] = counter >>> 0
  for (let i = 0; i < 3; i++)
    state[13 + i] = (nonce[4 * i] | (nonce[4 * i + 1] << 8) | (nonce[4 * i + 2] << 16) | (nonce[4 * i + 3] << 24)) >>> 0
  const working = state.slice()
  for (let i = 0; i < 10; i++) {
    quarterRound(working, 0, 4, 8, 12)
    quarterRound(working, 1, 5, 9, 13)
    quarterRound(working, 2, 6, 10, 14)
    quarterRound(working, 3, 7, 11, 15)
    quarterRound(working, 0, 5, 10, 15)
    quarterRound(working, 1, 6, 11, 12)
    quarterRound(working, 2, 7, 8, 13)
    quarterRound(working, 3, 4, 9, 14)
  }
  for (let i = 0; i < 16; i++) {
    const value = (working[i] + state[i]) >>> 0
    out[4 * i] = value & 0xff
    out[4 * i + 1] = (value >>> 8) & 0xff
    out[4 * i + 2] = (value >>> 16) & 0xff
    out[4 * i + 3] = (value >>> 24) & 0xff
  }
}

function chachaXor(key: Uint8Array, nonce: Uint8Array, counter: number, data: Uint8Array) {
  const block = new Uint8Array(64)
  let c = counter
  for (let offset = 0; offset < data.length; offset += 64, c++) {
    chachaBlock(key, nonce, c, block)
    const take = Math.min(64, data.length - offset)
    for (let i = 0; i < take; i++) data[offset + i] ^= block[i]
  }
}

const P = (1n << 130n) - 5n
// clamp mask 0x0ffffffc0ffffffc0ffffffc0fffffff
const CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn

function leInt(bytes: Uint8Array): bigint {
  let v = 0n
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i])
  return v
}

function poly1305(key: Uint8Array, message: Uint8Array): Uint8Array {
  const r = leInt(key.subarray(0, 16)) & CLAMP
  const s = leInt(key.subarray(16, 32))
  let acc = 0n
  for (let offset = 0; offset < message.length; offset += 16) {
    const take = Math.min(16, message.length - offset)
    const block = leInt(message.subarray(offset, offset + take)) | (1n << (8n * BigInt(take)))
    acc = ((acc + block) * r) % P
  }
  acc += s
  const tag = new Uint8Array(16)
  let v = acc & ((1n << 128n) - 1n)
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return tag
}

function pad16(n: number): Uint8Array {
  return n % 16 === 0 ? new Uint8Array(0) : new Uint8Array(16 - (n % 16))
}

function u64le(n: number): Uint8Array {
  const out = new Uint8Array(8)
  let v = BigInt(n)
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

function polyKey(key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  chachaBlock(key, nonce, 0, block)
  return block.subarray(0, 32)
}

function tagFor(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const padA = pad16(aad.length)
  const padC = pad16(ciphertext.length)
  const macData = new Uint8Array(aad.length + padA.length + ciphertext.length + padC.length + 16)
  let o = 0
  macData.set(aad, o)
  o += aad.length
  macData.set(padA, o)
  o += padA.length
  macData.set(ciphertext, o)
  o += ciphertext.length
  macData.set(padC, o)
  o += padC.length
  macData.set(u64le(aad.length), o)
  o += 8
  macData.set(u64le(ciphertext.length), o)
  return poly1305(polyKey(key, nonce), macData)
}

export function aeadEncrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const ciphertext = plaintext.slice()
  chachaXor(key, nonce, 1, ciphertext)
  const tag = tagFor(key, nonce, aad, ciphertext)
  const out = new Uint8Array(ciphertext.length + 16)
  out.set(ciphertext)
  out.set(tag, ciphertext.length)
  return out
}

export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, box: Uint8Array): Uint8Array {
  if (box.length < 16) throw new Error("aead: authentication failed")
  const ciphertext = box.subarray(0, box.length - 16)
  const expected = tagFor(key, nonce, aad, ciphertext)
  for (let i = 0; i < 16; i++)
    if (expected[i] !== box[box.length - 16 + i]) throw new Error("aead: authentication failed")
  const plain = ciphertext.slice()
  chachaXor(key, nonce, 1, plain)
  return plain
}
