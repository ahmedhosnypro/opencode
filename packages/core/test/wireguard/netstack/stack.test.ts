// packages/core/test/wireguard/netstack/stack.test.ts
import { describe, expect, test } from "bun:test"
import { parseWgConfig } from "../../../src/wireguard/config.js"
import { WgDevice } from "../../../src/wireguard/device.js"
import { x25519Public } from "../../../src/wireguard/crypto.js"
import { Stack } from "../../../src/wireguard/netstack/stack.js"
import { buildUdp, parseUdp } from "../../../src/wireguard/netstack/dns.js"
import { buildIpv4, parseIpv4, PROTO_TCP, PROTO_UDP } from "../../../src/wireguard/netstack/ip.js"

const LOCAL = "10.2.0.2" // device A, where the Stack runs
const REMOTE = "10.2.0.3" // device B, with the DNS responder and TCP echo behind it
const PORT = 443

const random32 = () => new Uint8Array(crypto.getRandomValues(new Uint8Array(32)))
const b64 = (k: Uint8Array) => Buffer.from(k).toString("base64")

// Memory bus from the device test, duplicated for isolation.
function bus() {
  const subscribers = new Map<string, (data: Uint8Array) => void>()
  return {
    subscribe(name: string, onData: (data: Uint8Array) => void) {
      subscribers.set(name, onData)
      return {
        send: (data: Uint8Array, _host: string, _port: number) => {
          for (const [other, handler] of subscribers) if (other !== name) queueMicrotask(() => handler(data))
        },
        close: () => subscribers.delete(name),
      }
    },
  }
}

function configFor(privateKey: Uint8Array, peerPublic: Uint8Array, tunnelIp: string) {
  return parseWgConfig(`
[Interface]
PrivateKey = ${b64(privateKey)}
Address = ${tunnelIp}/32
DNS = 10.2.0.1

[Peer]
PublicKey = ${b64(peerPublic)}
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:51820
PersistentKeepalive = 25
`)
}

// Scripted TCP echo peer behind device B (Task 9's pattern); responses flow
// straight back through the tunnel since the bus delivers asynchronously.
class ScriptedPeer {
  private seq = 1000
  private theirSeq = 0
  private localPort = 0 // the client's port, learned from incoming segments
  constructor(private readonly send: (packet: Uint8Array) => void) {}

  receive(packet: Uint8Array) {
    const parsed = parseIpv4(packet)
    const view = new DataView(parsed.payload.buffer, parsed.payload.byteOffset, parsed.payload.byteLength)
    const dataOffset = (parsed.payload[12] >> 4) * 4
    const seg = {
      sport: view.getUint16(0),
      seq: view.getUint32(4),
      ack: view.getUint32(8),
      flags: parsed.payload[13],
      payload: parsed.payload.subarray(dataOffset),
    }
    this.localPort = seg.sport
    if (seg.flags & 0x02 && !(seg.flags & 0x10)) {
      // SYN → SYN+ACK
      this.theirSeq = seg.seq + 1
      this.emit(0x12, this.seq, this.theirSeq)
      this.seq += 1
      return
    }
    if (seg.flags & 0x01) {
      // FIN → ACK + FIN
      this.emit(0x10, this.seq, seg.seq + 1)
      this.emit(0x11, this.seq, seg.seq + 1)
      this.seq += 1
      return
    }
    if (seg.payload.length > 0) this.emit(0x18, this.seq, seg.seq + seg.payload.length, seg.payload)
  }

  private emit(flags: number, seq: number, ack: number, payload: Uint8Array = new Uint8Array(0)) {
    const header = new Uint8Array(20 + payload.length)
    const view = new DataView(header.buffer)
    view.setUint16(0, PORT)
    view.setUint16(2, this.localPort)
    view.setUint32(4, seq)
    view.setUint32(8, ack)
    header[12] = 5 << 4
    header[13] = flags
    view.setUint16(14, 65535)
    header.set(payload, 20)
    this.send(buildIpv4(REMOTE, LOCAL, PROTO_TCP, header))
  }
}

// Minimal NOERROR A response for the query's name → 10.2.0.3: the query's id
// and question echoed, then the answer record (name pointer, type A, class IN,
// TTL 60, RDLENGTH 4, IP).
function dnsResponse(query: Uint8Array): Uint8Array {
  return new Uint8Array([
    query[0], query[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    ...query.subarray(12),
    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 2, 0, 3,
  ])
}

function queryName(query: Uint8Array): string {
  const labels: string[] = []
  let offset = 12
  while (query[offset] !== 0) {
    const length = query[offset++]
    labels.push(Buffer.from(query.subarray(offset, offset + length)).toString())
    offset += length
  }
  return labels.join(".")
}

// Device pair over the memory bus: A (10.2.0.2) ↔ B (10.2.0.3). Behind B, a
// scripted TCP echo peer and a DNS responder answering any A query with
// 10.2.0.3. dnsQueries records every name that reached B through the tunnel.
async function setupPair() {
  const network = bus()
  const dnsQueries: string[] = []
  let sendFromB: (packet: Uint8Array) => void = () => {}
  const peer = new ScriptedPeer((packet) => sendFromB(packet))

  const behindB = (packet: Uint8Array) => {
    const parsed = parseIpv4(packet)
    if (parsed.protocol === PROTO_UDP) {
      const udp = parseUdp(parsed.payload)
      if (udp.dstPort !== 53) return
      dnsQueries.push(queryName(udp.data))
      sendFromB(buildUdp("10.2.0.1", LOCAL, 53, udp.srcPort, dnsResponse(udp.data)))
      return
    }
    if (parsed.protocol === PROTO_TCP) peer.receive(packet)
  }

  const make = (name: string, privateKey: Uint8Array, peerPublic: Uint8Array, ip: string, onPacket: (p: Uint8Array) => void) =>
    WgDevice.open({
      config: configFor(privateKey, peerPublic, ip),
      onPacket,
      manualTick: true,
      socketFactory: (onData) => Promise.resolve(network.subscribe(name, onData)),
    })

  // Both devices must exist before either handshake completes: open blocks on
  // the handshake, and each device answers the other's initiation.
  const aPriv = random32()
  const bPriv = random32()
  const [a, b] = await Promise.all([
    make("a", aPriv, x25519Public(bPriv), LOCAL, () => {}),
    make("b", bPriv, x25519Public(aPriv), REMOTE, behindB),
  ])
  sendFromB = (packet) => b.sendIp(packet)
  return { a, b, dnsQueries }
}

describe("Stack", () => {
  test("dial by hostname resolves DNS through the tunnel and connects TCP", async () => {
    const { a, b, dnsQueries } = await setupPair()
    const stack = new Stack(a)
    const stream = await stack.dial("echo.test", PORT)
    expect(stream.remoteIp).toBe("10.2.0.3")
    expect(dnsQueries).toEqual(["echo.test"])
    await stream.write(new TextEncoder().encode("via dns"))
    const chunks: Uint8Array[] = []
    for await (const chunk of stream.read()) {
      chunks.push(chunk)
      break
    }
    expect(new TextDecoder().decode(chunks[0])).toBe("via dns")
    await stream.close()
    stack.close()
    b.close()
  })

  test("dial by IP literal skips DNS", async () => {
    const { a, b, dnsQueries } = await setupPair()
    const stack = new Stack(a)
    const stream = await stack.dial(REMOTE, PORT)
    expect(stream.remoteIp).toBe(REMOTE)
    expect(dnsQueries).toEqual([])
    await stream.close()
    stack.close()
    b.close()
  })
})
