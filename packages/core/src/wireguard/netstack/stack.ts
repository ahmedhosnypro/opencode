// packages/core/src/wireguard/netstack/stack.ts
export * as StackModule from "./stack.js"

import type { WgDevice } from "../device.js"
import { TcpDialer, type TcpStream } from "./tcp.js"
import { buildDnsQuery, parseDnsA, buildUdp, parseUdp } from "./dns.js"
import { parseIpv4, PROTO_UDP } from "./ip.js"

const DNS_TIMEOUT_MS = 5_000
const DNS_RETRIES = 2

export interface StackOpts { dns?: string }

export class Stack {
  private dialer: TcpDialer
  private dnsServer: string
  private dnsWaiters = new Map<number, (data: Uint8Array) => void>()
  private dnsPort = 40000

  constructor(private device: WgDevice, opts?: StackOpts) {
    this.dnsServer = opts?.dns ?? device.dnsServer()
    this.dialer = new TcpDialer({ localIp: device.localIp, sendPacket: (packet) => device.sendIp(packet) })
    device.setPacketHandler(this.handlePacket.bind(this))
  }

  private handlePacket(packet: Uint8Array): void {
    if (packet.length < 20) return
    const parsed = parseIpv4(packet)
    if (parsed.protocol === PROTO_UDP) {
      if (parsed.payload.length < 8) return
      const udp = parseUdp(parsed.payload)
      // The reply's destination port is the query's source port, under which
      // the waiter is registered.
      const waiter = this.dnsWaiters.get(udp.dstPort)
      if (!waiter) return
      this.dnsWaiters.delete(udp.dstPort)
      waiter(udp.data)
      return
    }
    this.dialer.handlePacket(parsed)
  }

  private async resolveDns(name: string): Promise<string> {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(name)) return name
    for (let attempt = 0; attempt < DNS_RETRIES; attempt++) {
      const id = Math.floor(Math.random() * 65536)
      const srcPort = this.dnsPort = ((this.dnsPort + 1) & 0xffff) || 40000
      const response = await new Promise<Uint8Array | undefined>((resolve) => {
        const timeout = setTimeout(() => {
          this.dnsWaiters.delete(srcPort)
          resolve(undefined)
        }, DNS_TIMEOUT_MS)
        this.dnsWaiters.set(srcPort, (data) => {
          clearTimeout(timeout)
          resolve(data)
        })
        this.device.sendIp(buildUdp(this.device.localIp, this.dnsServer, srcPort, 53, buildDnsQuery(id, name)))
      })
      if (response === undefined) continue
      try {
        const [address] = parseDnsA(response)
        if (address) return address
      } catch {
        continue
      }
    }
    throw new Error(`dns: cannot resolve ${name} through the tunnel`)
  }

  async dial(host: string, port: number): Promise<TcpStream> {
    const ip = await this.resolveDns(host)
    return this.dialer.connect(ip, port)
  }

  close(): void {
    this.dialer.close()
    this.dnsWaiters.clear()
  }
}
