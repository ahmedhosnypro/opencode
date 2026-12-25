export * as Noise from "./noise.js"

import crypto from "node:crypto"
import { x25519Dh, x25519Public, wgHash, wgMac, kdf, tai64n, mac1Key, wgNonce } from "./crypto.js"
import { aeadEncrypt, aeadDecrypt } from "./chacha20poly1305.js"

const CONSTRUCTION = new TextEncoder().encode("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
const IDENTIFIER = new TextEncoder().encode("WireGuard v1 zx2c4 Jason@zx2c4.com")

const mixKey = (ck: Uint8Array, data: Uint8Array): Uint8Array => kdf(ck, data)[0]
const mixHash = (h: Uint8Array, data: Uint8Array): Uint8Array => wgHash(new Uint8Array([...h, ...data]))

export interface Initiation {
  message: Uint8Array
  chainingKey: Uint8Array
  hash: Uint8Array
  ephemeralPrivate: Uint8Array
  senderIndex: number
}

export function createInitiation(opts: {
  staticPrivate: Uint8Array
  remoteStaticPublic: Uint8Array
  presharedKey?: Uint8Array
  timestamp?: Uint8Array
}): Initiation {
  const staticPublic = x25519Public(opts.staticPrivate)
  const ephemeralPrivate = new Uint8Array(crypto.getRandomValues(new Uint8Array(32)))
  const ephemeralPublic = x25519Public(ephemeralPrivate)
  const senderIndex = crypto.getRandomValues(new Uint32Array(1))[0] >>> 0

  let ck = wgHash(CONSTRUCTION)
  let h = mixHash(ck, IDENTIFIER)
  h = mixHash(h, opts.remoteStaticPublic)
  ck = mixKey(ck, ephemeralPublic)
  h = mixHash(h, ephemeralPublic)
  const es = x25519Dh(ephemeralPrivate, opts.remoteStaticPublic)
  let key: Uint8Array
  ;[ck, key] = [kdf(ck, es)[0], kdf(ck, es)[1]]
  const encryptedStatic = aeadEncrypt(key, wgNonce(0), h, staticPublic)
  h = mixHash(h, encryptedStatic)
  const ss = x25519Dh(opts.staticPrivate, opts.remoteStaticPublic)
  ;[ck, key] = [kdf(ck, ss)[0], kdf(ck, ss)[1]]
  const timestamp = opts.timestamp ?? tai64n()
  const encryptedTimestamp = aeadEncrypt(key, wgNonce(0), h, timestamp)
  h = mixHash(h, encryptedTimestamp)

  const message = new Uint8Array(148)
  const view = new DataView(message.buffer)
  message[0] = 1
  view.setUint32(4, senderIndex, true)
  message.set(ephemeralPublic, 8)
  message.set(encryptedStatic, 40)
  message.set(encryptedTimestamp, 88)
  message.set(wgMac(mac1Key(opts.remoteStaticPublic), message.subarray(0, 116)), 116)
  return { message, chainingKey: ck, hash: h, ephemeralPrivate, senderIndex }
}

export interface TransportKeys {
  sendKey: Uint8Array
  recvKey: Uint8Array
  remoteIndex: number
}

export function consumeResponse(
  initiation: Initiation,
  response: Uint8Array,
  opts: { staticPrivate: Uint8Array; presharedKey?: Uint8Array },
): TransportKeys {
  if (response.length !== 92) throw new Error(`handshake response must be 92 bytes, got ${response.length}`)
  if (response[0] !== 2) throw new Error("not a handshake response")
  const view = new DataView(response.buffer, response.byteOffset, response.byteLength)
  const remoteIndex = view.getUint32(4, true)
  if (view.getUint32(8, true) !== initiation.senderIndex) throw new Error("response receiver index mismatch")
  const respEphemeral = response.subarray(12, 44)
  const encryptedEmpty = response.subarray(44, 60)

  let h = mixHash(initiation.hash, respEphemeral)
  let ck = mixKey(initiation.chainingKey, respEphemeral)
  ck = mixKey(ck, x25519Dh(initiation.ephemeralPrivate, respEphemeral))
  ck = mixKey(ck, x25519Dh(opts.staticPrivate, respEphemeral))
  const psk = opts.presharedKey ?? new Uint8Array(32)
  const triple = kdf(ck, psk)
  ck = triple[0]
  const tau = triple[1]
  const key = triple[2]
  h = mixHash(h, tau)
  aeadDecrypt(key, wgNonce(0), h, encryptedEmpty)
  h = mixHash(h, encryptedEmpty)
  const pair = kdf(ck, new Uint8Array(0))
  return { sendKey: pair[0], recvKey: pair[1], remoteIndex }
}
