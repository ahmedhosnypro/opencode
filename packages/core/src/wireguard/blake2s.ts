// RFC 7693 BLAKE2s. WireGuard's HASH/MAC/HMAC all reduce to this.

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
])

const SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
])

const rotr = (x: number, n: number) => ((x >>> n) | (x << (32 - n))) >>> 0

export function blake2s(data: Uint8Array, outlen = 32, key?: Uint8Array): Uint8Array {
  if (outlen < 1 || outlen > 32) throw new Error("blake2s outlen must be 1..32")
  if (key !== undefined && (key.length < 1 || key.length > 32)) throw new Error("blake2s key must be 1..32 bytes")
  const h = IV.slice()
  h[0] = (h[0] ^ 0x01010000 ^ ((key?.length ?? 0) << 8) ^ outlen) >>> 0
  const m = new Uint32Array(16)
  const v = new Uint32Array(16)
  const block = new Uint8Array(64)
  let t = 0
  const g = (a: number, b: number, c: number, d: number, x: number, y: number) => {
    v[a] = (v[a] + v[b] + x) >>> 0
    v[d] = rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) >>> 0
    v[b] = rotr(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + y) >>> 0
    v[d] = rotr(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) >>> 0
    v[b] = rotr(v[b] ^ v[c], 7)
  }
  const compress = (last: boolean) => {
    for (let j = 0; j < 16; j++)
      m[j] = (block[4 * j] | (block[4 * j + 1] << 8) | (block[4 * j + 2] << 16) | (block[4 * j + 3] << 24)) >>> 0
    v.set(h.subarray(0, 8), 0)
    v.set(IV.subarray(0, 4), 8)
    v[12] = (IV[4] ^ (t >>> 0)) >>> 0
    v[13] = (IV[5] ^ Math.floor(t / 0x100000000)) >>> 0
    v[14] = last ? (IV[6] ^ 0xffffffff) >>> 0 : IV[6]
    v[15] = IV[7]
    for (let r = 0; r < 10; r++) {
      const s = r * 16
      g(0, 4, 8, 12, m[SIGMA[s]], m[SIGMA[s + 1]])
      g(1, 5, 9, 13, m[SIGMA[s + 2]], m[SIGMA[s + 3]])
      g(2, 6, 10, 14, m[SIGMA[s + 4]], m[SIGMA[s + 5]])
      g(3, 7, 11, 15, m[SIGMA[s + 6]], m[SIGMA[s + 7]])
      g(0, 5, 10, 15, m[SIGMA[s + 8]], m[SIGMA[s + 9]])
      g(1, 6, 11, 12, m[SIGMA[s + 10]], m[SIGMA[s + 11]])
      g(2, 7, 8, 13, m[SIGMA[s + 12]], m[SIGMA[s + 13]])
      g(3, 4, 9, 14, m[SIGMA[s + 14]], m[SIGMA[s + 15]])
    }
    for (let j = 0; j < 8; j++) h[j] = (h[j] ^ v[j] ^ v[j + 8]) >>> 0
  }
  if (key !== undefined) {
    block.set(key)
    t = 64
    compress(data.length === 0)
  }
  let offset = 0
  while (offset < data.length) {
    const remaining = data.length - offset
    const take = Math.min(64, remaining)
    block.fill(0)
    block.set(data.subarray(offset, offset + take))
    t += take
    compress(take < 64 || offset + take === data.length)
    offset += take
  }
  if (data.length === 0 && key === undefined) compress(true)
  const out = new Uint8Array(outlen)
  for (let j = 0; j < outlen; j++) out[j] = (h[j >> 2] >>> (8 * (j & 3))) & 0xff
  return out
}

export function hmacBlake2s(key: Uint8Array, data: Uint8Array): Uint8Array {
  let k = key
  if (k.length > 64) k = blake2s(k)
  const ipad = new Uint8Array(64)
  const opad = new Uint8Array(64)
  for (let i = 0; i < 64; i++) {
    const kb = i < k.length ? k[i] : 0
    ipad[i] = kb ^ 0x36
    opad[i] = kb ^ 0x5c
  }
  const inner = blake2s(new Uint8Array([...ipad, ...data]))
  return blake2s(new Uint8Array([...opad, ...inner]))
}
