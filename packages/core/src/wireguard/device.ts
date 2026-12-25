export * as Device from "./device.js"

import crypto from "node:crypto"
import { type WgConfig } from "./config.js"
import { createInitiation, consumeResponse } from "./noise.js"
import { WgSession } from "./transport.js"
import { kdf, mac1Key, wgHash, wgMac, wgNonce, x25519Dh, x25519Public } from "./crypto.js"
import { aeadDecrypt, aeadEncrypt } from "./chacha20poly1305.js"

const HANDSHAKE_ATTEMPTS = 3
const HANDSHAKE_TIMEOUT_MS = 5_000

const CONSTRUCTION = new TextEncoder().encode("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
const IDENTIFIER = new TextEncoder().encode("WireGuard v1 zx2c4 Jason@zx2c4.com")

// Resolved into a pending handshake wait when the responder path established a
// session from the peer's own initiation, so the waiting initiator loop stops
// instead of sending another initiation.
const SESSION_ESTABLISHED = new Uint8Array(0)

export interface DeviceOpts {
  config: WgConfig
  onPacket: (packet: Uint8Array) => void
  manualTick?: boolean
  socketFactory?: (onData: (data: Uint8Array) => void) => Promise<{
    send: (data: Uint8Array, host: string, port: number) => void
    close: () => void
  }>
}

interface UdpLike {
  send: (data: Uint8Array, host: string, port: number) => void
  close: () => void
}

const mixKey = (ck: Uint8Array, data: Uint8Array): Uint8Array => kdf(ck, data)[0]
const mixHash = (h: Uint8Array, data: Uint8Array): Uint8Array => wgHash(new Uint8Array([...h, ...data]))

export class WgDevice {
  private session: WgSession | undefined
  private pending: ((response: Uint8Array) => void) | undefined
  private packetHandler: (packet: Uint8Array) => void
  private rekeying = false
  private timer: ReturnType<typeof setInterval> | undefined

  private constructor(
    private readonly opts: DeviceOpts,
    private readonly socket: UdpLike,
    private readonly endpoint: { host: string; port: number },
  ) {
    this.packetHandler = opts.onPacket
  }

  static async open(opts: DeviceOpts): Promise<WgDevice> {
    let instance: WgDevice | undefined
    const socket = await (opts.socketFactory
      ? opts.socketFactory((data) => instance?.onDatagram(data))
      : defaultSocket((data) => instance?.onDatagram(data)))
    instance = new WgDevice(opts, socket, opts.config.peers[0].endpoint)
    try {
      await instance.handshake()
    } catch (error) {
      socket.close()
      throw error
    }
    if (!opts.manualTick) instance.timer = setInterval(() => instance?.tick(), 1_000)
    return instance
  }

  private onDatagram(data: Uint8Array): void {
    if (data.length < 4) return
    if (data[0] === 1) {
      this.respond(data)
      return
    }
    if (data[0] === 2) {
      const pending = this.pending
      this.pending = undefined
      pending?.(data)
      return
    }
    if (data[0] === 4) this.session?.handleDatagram(data)
  }

  private async handshake(): Promise<void> {
    const peer = this.opts.config.peers[0]
    for (let attempt = 1; attempt <= HANDSHAKE_ATTEMPTS; attempt++) {
      const initiation = createInitiation({
        staticPrivate: this.opts.config.privateKey,
        remoteStaticPublic: peer.publicKey,
        presharedKey: peer.presharedKey,
      })
      const response = await new Promise<Uint8Array | undefined>((resolve) => {
        const timeout = setTimeout(() => {
          this.pending = undefined
          resolve(undefined)
        }, HANDSHAKE_TIMEOUT_MS)
        this.pending = (data) => {
          clearTimeout(timeout)
          resolve(data)
        }
        this.socket.send(initiation.message, this.endpoint.host, this.endpoint.port)
      })
      if (response === SESSION_ESTABLISHED) {
        this.rekeying = false
        return
      }
      if (response === undefined) continue
      try {
        const keys = consumeResponse(initiation, response, {
          staticPrivate: this.opts.config.privateKey,
          presharedKey: peer.presharedKey,
        })
        this.adoptSession(initiation.senderIndex, keys)
        this.rekeying = false
        return
      } catch {
        continue
      }
    }
    throw new Error(
      `wireguard handshake failed after ${HANDSHAKE_ATTEMPTS} attempts to ${this.endpoint.host}:${this.endpoint.port}`,
    )
  }

  // Answers the peer's initiation and adopts the responder-side session, so a
  // peer-driven handshake makes the device ready just like its own.
  private respond(initiation: Uint8Array): void {
    const peer = this.opts.config.peers[0]
    try {
      const state = consumeInitiation(this.opts.config.privateKey, initiation)
      if (!sameBytes(state.initiatorStatic, peer.publicKey)) return
      // Simultaneous initiation: the lower static public key wins, so both
      // sides converge on one handshake instead of each keeping the responder
      // half of a different one.
      if (this.pending && !bytesLess(state.initiatorStatic, x25519Public(this.opts.config.privateKey))) return
      const response = createResponse(this.opts.config.privateKey, state, peer.presharedKey)
      this.adoptSession(response.senderIndex, {
        remoteIndex: state.senderIndex,
        sendKey: response.sendKey,
        recvKey: response.recvKey,
      })
      this.socket.send(response.message, this.endpoint.host, this.endpoint.port)
      const pending = this.pending
      this.pending = undefined
      pending?.(SESSION_ESTABLISHED)
    } catch {
      // Not a valid initiation for this peer; ignore.
    }
  }

  private adoptSession(localIndex: number, keys: { remoteIndex: number; sendKey: Uint8Array; recvKey: Uint8Array }): void {
    const peer = this.opts.config.peers[0]
    this.session?.close()
    this.session = new WgSession({
      send: (data) => this.socket.send(data, this.endpoint.host, this.endpoint.port),
      localIndex,
      remoteIndex: keys.remoteIndex,
      sendKey: keys.sendKey,
      recvKey: keys.recvKey,
      keepaliveMs: peer.keepalive ? peer.keepalive * 1000 : undefined,
      onPacket: (packet) => this.packetHandler(packet),
      onRekey: () => void this.rehandshake(),
    })
  }

  private async rehandshake(): Promise<void> {
    if (this.rekeying) return
    this.rekeying = true
    try {
      await this.handshake()
    } catch {
      this.rekeying = false
    }
  }

  sendIp(packet: Uint8Array): void {
    if (!this.session) throw new Error("tunnel not ready")
    this.session.send(packet)
  }

  get localIp(): string {
    return this.opts.config.addresses[0].ip
  }

  get ready(): boolean {
    return this.session !== undefined && !this.session.expired
  }

  setPacketHandler(handler: (packet: Uint8Array) => void): void {
    this.packetHandler = handler
  }

  dnsServer(): string {
    return this.opts.config.dns[0] ?? "10.2.0.1"
  }

  tick(): void {
    if (!this.session) return
    this.session.tick(Date.now())
    if (this.session.expired) void this.rehandshake()
  }

  close(): void {
    if (this.timer) clearInterval(this.timer)
    this.session?.close()
    this.socket.close()
  }
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((value, index) => value === b[index])

const bytesLess = (a: Uint8Array, b: Uint8Array): boolean => {
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] < b[i]
  }
  return false
}

// Responder half of the Noise-IK handshake, mirroring noise.ts's initiator side
// (wireguard-go ConsumeMessageInitiation + CreateMessageResponse).
function consumeInitiation(staticPrivate: Uint8Array, message: Uint8Array) {
  if (message.length !== 148 || message[0] !== 1) throw new Error("not a handshake initiation")
  const view = new DataView(message.buffer, message.byteOffset, message.byteLength)
  const senderIndex = view.getUint32(4, true)
  const ephemeral = message.subarray(8, 40)
  const encryptedStatic = message.subarray(40, 88)
  const encryptedTimestamp = message.subarray(88, 116)
  let ck = wgHash(CONSTRUCTION)
  let h = mixHash(ck, IDENTIFIER)
  h = mixHash(h, x25519Public(staticPrivate))
  ck = mixKey(ck, ephemeral)
  h = mixHash(h, ephemeral)
  const es = x25519Dh(staticPrivate, ephemeral)
  let key: Uint8Array
  ;[ck, key] = [kdf(ck, es)[0], kdf(ck, es)[1]]
  const initiatorStatic = aeadDecrypt(key, wgNonce(0), h, encryptedStatic)
  h = mixHash(h, encryptedStatic)
  const ss = x25519Dh(staticPrivate, initiatorStatic)
  ;[ck, key] = [kdf(ck, ss)[0], kdf(ck, ss)[1]]
  aeadDecrypt(key, wgNonce(0), h, encryptedTimestamp)
  h = mixHash(h, encryptedTimestamp)
  return { senderIndex, initiatorStatic, initiatorEphemeral: ephemeral, chainingKey: ck, hash: h }
}

function createResponse(staticPrivate: Uint8Array, state: ReturnType<typeof consumeInitiation>, presharedKey?: Uint8Array) {
  const ephemeralPrivate = new Uint8Array(crypto.getRandomValues(new Uint8Array(32)))
  const ephemeralPublic = x25519Public(ephemeralPrivate)
  const senderIndex = crypto.getRandomValues(new Uint32Array(1))[0] >>> 0
  let ck = mixKey(state.chainingKey, ephemeralPublic)
  let h = mixHash(state.hash, ephemeralPublic)
  ck = mixKey(ck, x25519Dh(ephemeralPrivate, state.initiatorEphemeral))
  ck = mixKey(ck, x25519Dh(ephemeralPrivate, state.initiatorStatic))
  const psk = presharedKey ?? new Uint8Array(32)
  const triple = kdf(ck, psk)
  ck = triple[0]
  const tau = triple[1]
  const key = triple[2]
  h = mixHash(h, tau)
  const encryptedEmpty = aeadEncrypt(key, wgNonce(0), h, new Uint8Array(0))
  h = mixHash(h, encryptedEmpty)
  const message = new Uint8Array(92)
  const view = new DataView(message.buffer)
  message[0] = 2
  view.setUint32(4, senderIndex, true)
  view.setUint32(8, state.senderIndex, true)
  message.set(ephemeralPublic, 12)
  message.set(encryptedEmpty, 44)
  message.set(wgMac(mac1Key(x25519Public(staticPrivate)), message.subarray(0, 60)), 60)
  const pair = kdf(ck, new Uint8Array(0))
  // The responder's send key is the initiator's recv key and vice versa.
  return { message, senderIndex, sendKey: pair[1], recvKey: pair[0] }
}

async function defaultSocket(onData: (data: Uint8Array) => void): Promise<UdpLike> {
  const socket = await Bun.udpSocket({
    socket: {
      data: (_socket, data) => onData(new Uint8Array(data)),
    },
  })
  return {
    send: (data, host, port) => socket.send(data, port, host),
    close: () => socket.close(),
  }
}
