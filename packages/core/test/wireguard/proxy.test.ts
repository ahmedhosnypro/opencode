// packages/core/test/wireguard/proxy.test.ts
import { describe, expect, test } from "bun:test"
import { parseWgConfig } from "../../src/wireguard/config.js"
import { WgDevice } from "../../src/wireguard/device.js"
import { x25519Public } from "../../src/wireguard/crypto.js"
import { startProxy } from "../../src/wireguard/proxy.js"
import { Stack } from "../../src/wireguard/netstack/stack.js"
import { buildIpv4, parseIpv4, PROTO_TCP } from "../../src/wireguard/netstack/ip.js"

const LOCAL = "10.2.0.2" // device A, where the Stack and proxy run
const REMOTE = "10.2.0.3" // device B, with the TCP echo behind it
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

// Scripted TCP echo peer behind device B (stack.test.ts's pattern); responses
// flow straight back through the tunnel since the bus delivers asynchronously.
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

// Device pair over the memory bus: A (10.2.0.2) ↔ B (10.2.0.3). Behind B, a
// scripted TCP echo peer. The proxy dials the tunnel IP directly, so no DNS
// responder is needed.
async function setupPair() {
  const network = bus()
  let sendFromB: (packet: Uint8Array) => void = () => {}
  const peer = new ScriptedPeer((packet) => sendFromB(packet))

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
    make("b", bPriv, x25519Public(aPriv), REMOTE, (packet) => {
      if (parseIpv4(packet).protocol === PROTO_TCP) peer.receive(packet)
    }),
  ])
  sendFromB = (packet) => b.sendIp(packet)
  return { a, b }
}

describe("startProxy", () => {
  test("CONNECT bridges to the stack and pipes both ways", async () => {
    const { a, b } = await setupPair()
    const stack = new Stack(a)
    const proxy = await startProxy(stack)
    const queue: Uint8Array[] = []
    let waiter: (() => void) | undefined
    const nextData = () => new Promise<void>((resolve) => { waiter = resolve })
    const client = await Bun.connect({
      hostname: "127.0.0.1",
      port: proxy.port,
      socket: {
        data(socket, data) {
          queue.push(new Uint8Array(data))
          waiter?.()
        },
      },
    })
    client.write("CONNECT 10.2.0.3:443 HTTP/1.1\r\n\r\n")
    await nextData()
    const head = new TextDecoder().decode(queue[0])
    expect(head).toContain("200")
    client.write("ping-through-tunnel")
    await nextData()
    const echoed = new TextDecoder().decode(Buffer.concat(queue.slice(1)))
    expect(echoed).toBe("ping-through-tunnel")
    client.end()
    proxy.stop()
    stack.close()
    b.close()
  })

  test("non-CONNECT gets 405", async () => {
    const { a, b } = await setupPair()
    const stack = new Stack(a)
    const proxy = await startProxy(stack)
    const queue: Uint8Array[] = []
    let waiter: (() => void) | undefined
    const nextData = () => new Promise<void>((resolve) => { waiter = resolve })
    const client = await Bun.connect({
      hostname: "127.0.0.1",
      port: proxy.port,
      socket: {
        data(socket, data) {
          queue.push(new Uint8Array(data))
          waiter?.()
        },
      },
    })
    client.write("GET / HTTP/1.1\r\n\r\n")
    await nextData()
    expect(new TextDecoder().decode(queue[0])).toContain("405")
    proxy.stop()
    stack.close()
    b.close()
  })
})
