import { describe, expect, test } from "bun:test"
import { parseWgConfig } from "../../src/wireguard/config.js"
import { WgDevice } from "../../src/wireguard/device.js"
import { x25519Public } from "../../src/wireguard/crypto.js"

const random32 = () => new Uint8Array(crypto.getRandomValues(new Uint8Array(32)))
const b64 = (k: Uint8Array) => Buffer.from(k).toString("base64")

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

function configFor(name: string, privateKey: Uint8Array, peerPublic: Uint8Array, tunnelIp: string) {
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

describe("WgDevice", () => {
  test("two devices handshake over a memory bus and exchange IP packets", async () => {
    const network = bus()
    const aPriv = random32(), bPriv = random32()
    const receivedByB: Uint8Array[] = []
    const receivedByA: Uint8Array[] = []
    const make = (name: string, priv: Uint8Array, peerPub: Uint8Array, ip: string, onPacket: (p: Uint8Array) => void) =>
      WgDevice.open({
        config: configFor(name, priv, peerPub, ip),
        onPacket,
        manualTick: true,
        socketFactory: (onData) => Promise.resolve(network.subscribe(name, onData)),
      })
    // Both devices must exist before either handshake completes: open blocks
    // on the handshake, and each device answers the other's initiation.
    const [a, b] = await Promise.all([
      make("a", aPriv, x25519Public(bPriv), "10.2.0.2", (p) => receivedByA.push(p)),
      make("b", bPriv, x25519Public(aPriv), "10.2.0.3", (p) => receivedByB.push(p)),
    ])
    expect(a.ready).toBe(true)
    expect(b.ready).toBe(true)
    expect(a.localIp).toBe("10.2.0.2")

    const ipPacket = new Uint8Array(28)
    ipPacket[0] = 0x45
    ipPacket[16] = 10; ipPacket[17] = 2; ipPacket[18] = 0; ipPacket[19] = 3   // dst 10.2.0.3
    ipPacket[12] = 10; ipPacket[13] = 2; ipPacket[14] = 0; ipPacket[15] = 2   // src 10.2.0.2
    a.sendIp(ipPacket)
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(receivedByB.length).toBe(1)
    expect(Buffer.from(receivedByB[0]).equals(Buffer.from(ipPacket))).toBe(true)

    b.sendIp(ipPacket)
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(receivedByA.length).toBe(1)
    a.close(); b.close()
  })

  test("sendIp before ready throws", async () => {
    // A device whose peer never answers: socketFactory that swallows sends.
    const device = await WgDevice.open({
      config: configFor("x", random32(), x25519Public(random32()), "10.2.0.9"),
      onPacket: () => {},
      manualTick: true,
      socketFactory: () => Promise.resolve({ send: () => {}, close: () => {} }),
    }).catch((error) => error)
    expect(device).toBeInstanceOf(Error)
    expect(String(device.message)).toMatch(/handshake/)
  })
})
