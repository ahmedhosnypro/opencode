export * as Transport from "./transport.js"

import { aeadEncrypt, aeadDecrypt } from "./chacha20poly1305.js"
import { wgNonce } from "./crypto.js"

export const REKEY_AFTER_TIME_MS = 120_000
export const REJECT_AFTER_TIME_MS = 180_000
export const REPLAY_WINDOW = 2048

export interface SessionOpts {
  send: (data: Uint8Array) => void
  localIndex: number
  remoteIndex: number
  sendKey: Uint8Array
  recvKey: Uint8Array
  keepaliveMs?: number
  onPacket: (packet: Uint8Array) => void
  onRekey: () => void
  now?: () => number
}

export class WgSession {
  private counter = 0
  private highestSeen = -1
  private seen = new Set<number>()
  private readonly createdAt: number
  private lastActivity: number
  private readonly now: () => number

  constructor(private opts: SessionOpts) {
    this.now = opts.now ?? Date.now
    this.createdAt = this.now()
    this.lastActivity = this.createdAt
  }

  send(packet: Uint8Array): void {
    const counter = this.counter++
    const header = new Uint8Array(16)
    const view = new DataView(header.buffer)
    header[0] = 4
    view.setUint32(4, this.opts.remoteIndex, true)
    view.setBigUint64(8, BigInt(counter), true)
    const box = aeadEncrypt(this.opts.sendKey, wgNonce(counter), new Uint8Array(0), packet)
    const datagram = new Uint8Array(16 + box.length)
    datagram.set(header)
    datagram.set(box, 16)
    this.lastActivity = this.now()
    this.opts.send(datagram)
  }

  handleDatagram(data: Uint8Array): void {
    if (data.length < 16 || data[0] !== 4) return
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
    if (view.getUint32(4, true) !== this.opts.localIndex) return
    const counter = Number(view.getBigUint64(8, true))
    if (!this.canAccept(counter)) return
    let plain: Uint8Array
    try {
      plain = aeadDecrypt(this.opts.recvKey, wgNonce(counter), new Uint8Array(0), data.subarray(16))
    } catch {
      return
    }
    this.commitCounter(counter)
    this.lastActivity = this.now()
    if (plain.length > 0) this.opts.onPacket(plain)
  }

  // Sliding window of REPLAY_WINDOW behind the highest seen counter, each
  // counter accepted once. canAccept is pure: replay state commits only after
  // the AEAD opens, so a forged datagram can neither burn a counter nor jump
  // the window.
  private canAccept(counter: number): boolean {
    if (counter > this.highestSeen) return true
    return counter >= this.highestSeen - REPLAY_WINDOW + 1 && !this.seen.has(counter)
  }

  private commitCounter(counter: number): void {
    if (counter > this.highestSeen) {
      this.highestSeen = counter
      const floor = this.highestSeen - REPLAY_WINDOW
      for (const value of this.seen) if (value < floor) this.seen.delete(value)
    }
    this.seen.add(counter)
  }

  tick(now: number): void {
    if (this.expired) return
    if (this.opts.keepaliveMs !== undefined && now - this.lastActivity >= this.opts.keepaliveMs) {
      this.send(new Uint8Array(0))
      this.lastActivity = now
    }
    if (this.shouldRekey) this.opts.onRekey()
  }

  get shouldRekey(): boolean {
    return this.now() - this.createdAt >= REKEY_AFTER_TIME_MS
  }

  get expired(): boolean {
    return this.now() - this.createdAt >= REJECT_AFTER_TIME_MS
  }

  close(): void {
    this.seen.clear()
  }
}
