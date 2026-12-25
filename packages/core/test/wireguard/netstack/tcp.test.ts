// packages/core/test/wireguard/netstack/tcp.test.ts
import { describe, expect, test } from "bun:test"
import { TcpDialer, type TcpStream } from "../../../src/wireguard/netstack/tcp.js"
import { buildIpv4, parseIpv4, PROTO_TCP } from "../../../src/wireguard/netstack/ip.js"

const LOCAL = "10.2.0.2"
const REMOTE = "93.184.216.34"
const PORT = 443

// Scripted peer: receives our IPv4/TCP packets, answers per scenario.
class ScriptedPeer {
  toLocal: Uint8Array[] = []          // packets delivered to the dialer
  private seq = 1000
  private theirSeq = 0
  dropNext = 0                        // drop this many incoming data segments
  reorder: Uint8Array[] = []          // hold-back buffer
  advertiseWindow = 65535             // receive window advertised in outgoing segments
  resetOnSyn = false                  // answer the SYN with RST instead of SYN+ACK
  silentClose = false                 // ignore FIN instead of answering it
  dataSegments = 0                    // data segments received from the client
  private localPort = 0               // the client's port, learned from incoming segments
  constructor(private dialer: TcpDialer) {}

  private send(flags: number, seq: number, ack: number, payload: Uint8Array = new Uint8Array(0)) {
    const seg = this.buildSeg(flags, seq, ack, payload)
    this.toLocal.push(buildIpv4(REMOTE, LOCAL, PROTO_TCP, seg))
  }

  private buildSeg(flags: number, seq: number, ack: number, payload: Uint8Array): Uint8Array {
    const header = new Uint8Array(20 + payload.length)
    const view = new DataView(header.buffer)
    view.setUint16(0, PORT)
    view.setUint16(2, this.localPort)
    view.setUint32(4, seq)
    view.setUint32(8, ack)
    header[12] = 5 << 4
    header[13] = flags
    view.setUint16(14, this.advertiseWindow)
    header.set(payload, 20)
    return header
  }

  // Feed one packet from the local stack; respond per the scenario.
  receive(packet: Uint8Array) {
    const parsed = parseIpv4(packet)
    const seg = this.parseSeg(parsed.payload)
    this.localPort = seg.sport
    if (seg.payload.length > 0) this.dataSegments++
    if (seg.flags & 0x02 && !(seg.flags & 0x10)) {
      if (this.resetOnSyn) {
        this.send(0x04, this.seq, seg.seq + 1)
        return
      }
      // SYN → SYN+ACK
      this.theirSeq = seg.seq + 1
      this.send(0x12, this.seq, this.theirSeq)
      this.seq += 1
      return
    }
    if (seg.flags & 0x01) {
      if (this.silentClose) return
      // FIN → ACK + FIN
      this.send(0x10, this.seq, seg.seq + 1)
      this.send(0x11, this.seq, seg.seq + 1)
      this.seq += 1
      return
    }
    if (seg.payload.length > 0) {
      if (this.dropNext > 0) { this.dropNext--; return }
      // echo the payload back, in order
      this.send(0x18, this.seq, seg.seq + seg.payload.length, seg.payload)
      this.seq += seg.payload.length
    }
  }

  private parseSeg(payload: Uint8Array) {
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
    const dataOffset = (payload[12] >> 4) * 4
    return {
      sport: view.getUint16(0),
      seq: view.getUint32(4),
      ack: view.getUint32(8),
      flags: payload[13],
      payload: payload.subarray(dataOffset),
    }
  }

  flush() {
    for (const packet of this.toLocal) this.dialer.handlePacket(parseIpv4(packet))
    this.toLocal = []
  }

  // Push a bare ACK advertising the current window (window reopen scenario).
  windowUpdate() {
    this.send(0x10, this.seq, this.theirSeq)
  }
}

const drain = async (stream: TcpStream, count: number): Promise<Uint8Array[]> => {
  const chunks: Uint8Array[] = []
  for await (const chunk of stream.read()) {
    chunks.push(chunk)
    if (chunks.length >= count) break
  }
  return chunks
}

describe("TcpDialer", () => {
  test("handshake, echo round-trip, FIN close", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    const peer = new ScriptedPeer(dialer)
    sendPacket = (p) => peer.receive(p)

    const connecting = dialer.connect(REMOTE, PORT)
    peer.flush() // deliver the SYN+ACK so the handshake can complete
    const stream = await connecting
    const message = new TextEncoder().encode("hello tunnel")
    const writeDone = stream.write(message)
    peer.flush()
    await writeDone
    peer.flush()
    const chunks = await drain(stream, 1)
    expect(new TextDecoder().decode(chunks[0])).toBe("hello tunnel")
    const closing = stream.close()
    peer.flush() // deliver the peer's ACK + FIN so the close handshake can complete
    await closing
  })

  test("lost segment is retransmitted and delivered", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    const peer = new ScriptedPeer(dialer)
    sendPacket = (p) => peer.receive(p)
    peer.dropNext = 1

    const connecting = dialer.connect(REMOTE, PORT)
    peer.flush() // deliver the SYN+ACK so the handshake can complete
    const stream = await connecting
    const writeDone = stream.write(new TextEncoder().encode("retry me"))
    peer.flush()          // first attempt dropped by the peer
    dialer.poll(Date.now() + 2_000)  // RTO fires
    peer.flush()          // retransmission answered
    await writeDone
    peer.flush()
    const chunks = await drain(stream, 1)
    expect(new TextDecoder().decode(chunks[0])).toBe("retry me")
    const closing = stream.close()
    peer.flush() // deliver the peer's ACK + FIN so the close handshake can complete
    await closing
  })

  test("connect fails after repeated SYN loss", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    sendPacket = () => {} // black hole
    const attempt = dialer.connect(REMOTE, PORT)
    let settled = false
    attempt.catch(() => { settled = true })
    for (let i = 0; i < 40; i++) dialer.poll(Date.now() + i * 1_000)
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(settled).toBe(true)
    await attempt.catch(() => {})
  })

  test("close times out against a silent peer", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    const peer = new ScriptedPeer(dialer)
    sendPacket = (p) => peer.receive(p)
    peer.silentClose = true

    const connecting = dialer.connect(REMOTE, PORT)
    peer.flush()
    const stream = await connecting
    const writeDone = stream.write(new TextEncoder().encode("bye"))
    peer.flush()
    await writeDone
    peer.flush()
    const chunks = await drain(stream, 1)
    expect(new TextDecoder().decode(chunks[0])).toBe("bye")

    const closing = stream.close()
    let settled = false
    let message: string | undefined
    closing.then(() => {}, (error: Error) => { settled = true; message = error.message })
    // The peer never answers the FIN; poll sweeps must leave close pending before the deadline...
    for (let i = 1; i <= 9; i++) {
      dialer.poll(Date.now() + i * 1_000)
      await new Promise((resolve) => setTimeout(resolve, 0))
    }
    expect(settled).toBe(false)
    // ...and settle with a timeout error once the 10s deadline passes.
    dialer.poll(Date.now() + 10_000)
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(settled).toBe(true)
    expect(message).toContain("close timeout")
    await closing.catch(() => {})
  })

  test("zero-window peer gates writes until the window reopens", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    const peer = new ScriptedPeer(dialer)
    sendPacket = (p) => peer.receive(p)
    peer.advertiseWindow = 0

    const connecting = dialer.connect(REMOTE, PORT)
    peer.flush()
    const stream = await connecting

    const writeDone = stream.write(new TextEncoder().encode("gated"))
    let writeSettled = false
    writeDone.then(() => { writeSettled = true }, () => { writeSettled = true })
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(writeSettled).toBe(false)
    expect(peer.dataSegments).toBe(0) // nothing emitted while the window is zero

    peer.advertiseWindow = 65535
    peer.windowUpdate()
    peer.flush() // the window update wakes the gated writer, which emits
    await new Promise((resolve) => setTimeout(resolve, 0)) // let the emit reach the peer
    peer.flush() // deliver the echo so the write can complete
    await writeDone
    expect(peer.dataSegments).toBe(1)
    peer.flush()
    const chunks = await drain(stream, 1)
    expect(new TextDecoder().decode(chunks[0])).toBe("gated")
    const closing = stream.close()
    peer.flush()
    await closing
  })

  test("dialer.close() settles a pending dial", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    sendPacket = () => {} // silent peer: the SYN is never answered
    const attempt = dialer.connect(REMOTE, PORT)
    let settled = false
    let message: string | undefined
    attempt.then(() => {}, (error: Error) => { settled = true; message = error.message })
    dialer.close()
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(settled).toBe(true)
    expect(message).toBe("tcp: dialer closed")
    await attempt.catch(() => {})
  })

  test("RST during connect fails fast", async () => {
    let sendPacket: (p: Uint8Array) => void = () => {}
    const dialer = new TcpDialer({ localIp: LOCAL, sendPacket: (p) => sendPacket(p), manualTick: true })
    const peer = new ScriptedPeer(dialer)
    sendPacket = (p) => peer.receive(p)
    peer.resetOnSyn = true

    const attempt = dialer.connect(REMOTE, PORT)
    peer.flush() // deliver the RST
    let settled = false
    let message: string | undefined
    attempt.then(() => {}, (error: Error) => { settled = true; message = error.message })
    // Well under the 5×1s SYN retry budget.
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(settled).toBe(true)
    expect(message).toContain("connection refused")
    await attempt.catch(() => {})
  })
})
