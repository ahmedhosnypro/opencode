import { describe, expect, test } from "bun:test"
import { createInitiation, consumeResponse } from "../../src/wireguard/noise.js"
import { x25519Dh, x25519Public, wgHash, wgMac, kdf, mac1Key, wgNonce } from "../../src/wireguard/crypto.js"
import { aeadEncrypt, aeadDecrypt } from "../../src/wireguard/chacha20poly1305.js"

const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex")
const random32 = () => new Uint8Array(crypto.getRandomValues(new Uint8Array(32)))

// Test-only responder: the mirror of createInitiation/consumeResponse, per
// wireguard-go ConsumeMessageInitiation + CreateMessageResponse.
function responderConsumeInitiation(responderStaticPrivate: Uint8Array, initiation: Uint8Array) {
  const view = new DataView(initiation.buffer, initiation.byteOffset, initiation.byteLength)
  if (initiation.length !== 148 || initiation[0] !== 1) throw new Error("bad initiation")
  const senderIndex = view.getUint32(4, true)
  const eph = initiation.subarray(8, 40)
  const encStatic = initiation.subarray(40, 88)
  const encTimestamp = initiation.subarray(88, 116)
  const responderStaticPublic = x25519Public(responderStaticPrivate)
  const ck0 = wgHash(new TextEncoder().encode("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
  const initialHash = wgHash(
    new Uint8Array([...ck0, ...new TextEncoder().encode("WireGuard v1 zx2c4 Jason@zx2c4.com")]),
  )
  let h = wgHash(new Uint8Array([...initialHash, ...responderStaticPublic]))
  h = wgHash(new Uint8Array([...h, ...eph]))
  let ck = kdf(ck0, eph)[0]
  const es = x25519Dh(responderStaticPrivate, eph)
  let key: Uint8Array
  ;[ck, key] = [kdf(ck, es)[0], kdf(ck, es)[1]]
  const initiatorStatic = aeadDecrypt(key, wgNonce(0), h, encStatic)
  h = wgHash(new Uint8Array([...h, ...encStatic]))
  const ss = x25519Dh(responderStaticPrivate, initiatorStatic)
  ;[ck, key] = [kdf(ck, ss)[0], kdf(ck, ss)[1]]
  aeadDecrypt(key, wgNonce(0), h, encTimestamp) // timestamp authenticates
  h = wgHash(new Uint8Array([...h, ...encTimestamp]))
  return { senderIndex, initiatorStatic, initiatorEphemeral: eph, chainingKey: ck, hash: h }
}

function responderCreateResponse(
  responderStaticPrivate: Uint8Array,
  state: ReturnType<typeof responderConsumeInitiation>,
  presharedKey: Uint8Array,
): { message: Uint8Array; chainingKey: Uint8Array } {
  const respEphPrivate = random32()
  const respEph = x25519Public(respEphPrivate)
  const responderIndex = 0x11223344
  let h = wgHash(new Uint8Array([...state.hash, ...respEph]))
  let ck = kdf(state.chainingKey, respEph)[0]
  ck = kdf(ck, x25519Dh(respEphPrivate, state.initiatorEphemeral))[0] // ee
  ck = kdf(ck, x25519Dh(respEphPrivate, state.initiatorStatic))[0] // se
  const triple = kdf(ck, presharedKey)
  ck = triple[0]
  const tau = triple[1]
  const key = triple[2]
  h = wgHash(new Uint8Array([...h, ...tau]))
  const empty = aeadEncrypt(key, wgNonce(0), h, new Uint8Array(0))
  h = wgHash(new Uint8Array([...h, ...empty]))
  const message = new Uint8Array(92)
  const view = new DataView(message.buffer)
  message[0] = 2
  view.setUint32(4, responderIndex, true)
  view.setUint32(8, state.senderIndex, true)
  message.set(respEph, 12)
  message.set(empty, 44)
  message.set(wgMac(mac1Key(x25519Public(responderStaticPrivate)), message.subarray(0, 60)), 60)
  return { message, chainingKey: ck }
}

describe("noise handshake", () => {
  test("initiation structure: type, sender, lengths, mac1 verifies", () => {
    const staticPrivate = random32()
    const remoteStaticPublic = x25519Public(random32())
    const init = createInitiation({ staticPrivate, remoteStaticPublic })
    expect(init.message.length).toBe(148)
    expect(init.message[0]).toBe(1)
    const view = new DataView(init.message.buffer)
    expect(view.getUint32(4, true)).toBe(init.senderIndex)
    const mac1 = wgMac(mac1Key(remoteStaticPublic), init.message.subarray(0, 116))
    expect(toHex(init.message.subarray(116, 132))).toBe(toHex(mac1))
    expect(toHex(init.message.subarray(132))).toBe("00".repeat(16))
  })

  test("full handshake round-trip derives matching transport keys", () => {
    const initiatorStaticPrivate = random32()
    const responderStaticPrivate = random32()
    const responderStaticPublic = x25519Public(responderStaticPrivate)
    const psk = new Uint8Array(32) // zero preshared key
    const init = createInitiation({ staticPrivate: initiatorStaticPrivate, remoteStaticPublic: responderStaticPublic })
    const state = responderConsumeInitiation(responderStaticPrivate, init.message)
    expect(toHex(state.initiatorStatic)).toBe(toHex(x25519Public(initiatorStaticPrivate)))
    const response = responderCreateResponse(responderStaticPrivate, state, psk)
    expect(response.message.length).toBe(92)
    expect(response.message[0]).toBe(2)
    const keys = consumeResponse(init, response.message, { staticPrivate: initiatorStaticPrivate })
    // The responder's send key is the initiator's recv key and vice versa:
    // KDF2(ck, "") = [t0, t1]; initiator send = t0, initiator recv = t1.
    const [t0, t1] = kdf(response.chainingKey, new Uint8Array(0))
    expect(toHex(keys.sendKey)).toBe(toHex(t0))
    expect(toHex(keys.recvKey)).toBe(toHex(t1))
    expect(keys.remoteIndex).toBe(0x11223344)
  })

  test("response from a different handshake is rejected", () => {
    const initiatorStaticPrivate = random32()
    const responderStaticPrivate = random32()
    const responderStaticPublic = x25519Public(responderStaticPrivate)
    const init = createInitiation({ staticPrivate: initiatorStaticPrivate, remoteStaticPublic: responderStaticPublic })
    // A response derived from another initiation must not authenticate against
    // this one; patch the receiver index so the crypto is what fails.
    const otherInit = createInitiation({ staticPrivate: initiatorStaticPrivate, remoteStaticPublic: responderStaticPublic })
    const otherState = responderConsumeInitiation(responderStaticPrivate, otherInit.message)
    const response = responderCreateResponse(responderStaticPrivate, otherState, new Uint8Array(32))
    new DataView(response.message.buffer).setUint32(8, init.senderIndex, true)
    expect(() => consumeResponse(init, response.message, { staticPrivate: initiatorStaticPrivate })).toThrow()
  })
})
