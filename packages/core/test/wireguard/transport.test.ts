import { describe, expect, test } from "bun:test"
import { WgSession, REPLAY_WINDOW } from "../../src/wireguard/transport.js"

const key32 = (n: number) => new Uint8Array(32).fill(n)
const packet = (n: number) => new Uint8Array([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 2, 0, 2, 10, 2, 0, n])
const toBytesEqual = (a: Uint8Array, b: Uint8Array) => Buffer.from(a).equals(Buffer.from(b))
// Type-4 header addressed to b (localIndex 2) with garbage that fails AEAD.
const forge = (counter: number, garbage: Uint8Array) => {
  const d = new Uint8Array(16 + garbage.length)
  const view = new DataView(d.buffer)
  d[0] = 4
  view.setUint32(4, 2, true)
  view.setBigUint64(8, BigInt(counter), true)
  d.set(garbage, 16)
  return d
}

function pair() {
  const wire: { aToB: Uint8Array[]; bToA: Uint8Array[] } = { aToB: [], bToA: [] }
  const receivedByB: Uint8Array[] = []
  const receivedByA: Uint8Array[] = []
  let clock = 1_000_000
  const now = () => clock
  const a = new WgSession({
    send: (d) => wire.aToB.push(d),
    localIndex: 1, remoteIndex: 2,
    sendKey: key32(0xaa), recvKey: key32(0xbb),
    keepaliveMs: 25_000,
    onPacket: (p) => receivedByA.push(p),
    onRekey: () => {},
    now,
  })
  const b = new WgSession({
    send: (d) => wire.bToA.push(d),
    localIndex: 2, remoteIndex: 1,
    sendKey: key32(0xbb), recvKey: key32(0xaa),
    keepaliveMs: 25_000,
    onPacket: (p) => receivedByB.push(p),
    onRekey: () => {},
    now,
  })
  return { a, b, wire, receivedByA, receivedByB, clock: () => clock, advance: (ms: number) => { clock += ms } }
}

describe("WgSession", () => {
  test("send → handleDatagram round-trips an IP packet", () => {
    const { a, b, wire, receivedByB } = pair()
    a.send(packet(1))
    expect(wire.aToB.length).toBe(1)
    expect(wire.aToB[0][0]).toBe(4)
    expect(wire.aToB[0].length).toBe(16 + 20 + 16)
    b.handleDatagram(wire.aToB[0])
    expect(receivedByB.length).toBe(1)
    expect(toBytesEqual(receivedByB[0], packet(1))).toBe(true)
  })

  test("empty send is a keepalive and delivers nothing", () => {
    const { a, b, wire, receivedByB } = pair()
    a.send(new Uint8Array(0))
    expect(wire.aToB[0].length).toBe(16 + 16)
    b.handleDatagram(wire.aToB[0])
    expect(receivedByB.length).toBe(0)
  })

  test("replayed datagram is rejected", () => {
    const { a, b, wire, receivedByB } = pair()
    a.send(packet(1))
    b.handleDatagram(wire.aToB[0])
    b.handleDatagram(wire.aToB[0]) // same counter again
    expect(receivedByB.length).toBe(1)
  })

  test("old counter beyond the window is rejected", () => {
    const { a, b, wire, receivedByB } = pair()
    for (let i = 0; i < REPLAY_WINDOW + 10; i++) a.send(packet(i % 256))
    for (const d of wire.aToB) b.handleDatagram(d)
    const delivered = receivedByB.length
    b.handleDatagram(wire.aToB[0]) // counter 0, far behind
    expect(receivedByB.length).toBe(delivered)
  })

  test("forged huge-counter datagram that fails to decrypt does not advance the window", () => {
    const { a, b, wire, receivedByB } = pair()
    b.handleDatagram(forge(2 ** 62, new Uint8Array(36).fill(0x99)))
    expect(receivedByB.length).toBe(0)
    a.send(packet(1))
    b.handleDatagram(wire.aToB[0])
    expect(receivedByB.length).toBe(1)
    expect(toBytesEqual(receivedByB[0], packet(1))).toBe(true)
  })

  test("forged datagram with a fresh counter does not burn it", () => {
    const { a, b, wire, receivedByB } = pair()
    b.handleDatagram(forge(0, new Uint8Array(36).fill(0x99))) // counter 0, which a's first send uses
    expect(receivedByB.length).toBe(0)
    a.send(packet(1))
    b.handleDatagram(wire.aToB[0])
    expect(receivedByB.length).toBe(1)
  })

  test("keepalive fires after keepaliveMs of silence", () => {
    const { a, wire, advance } = pair()
    a.tick(1_000_000)
    expect(wire.aToB.length).toBe(0)
    advance(26_000)
    a.tick(1_026_000)
    expect(wire.aToB.length).toBe(1)
    expect(wire.aToB[0].length).toBe(32) // header + empty-payload tag
  })

  test("shouldRekey after REKEY_AFTER_TIME, expired after REJECT_AFTER_TIME", () => {
    const { a, advance } = pair()
    expect(a.shouldRekey).toBe(false)
    advance(121_000)
    expect(a.shouldRekey).toBe(true)
    advance(60_000)
    expect(a.expired).toBe(true)
  })
})
