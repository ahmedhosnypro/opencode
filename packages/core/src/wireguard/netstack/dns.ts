export * as Dns from "./dns.js"

import { buildIpv4, PROTO_UDP } from "./ip.js"

export function buildDnsQuery(id: number, name: string): Uint8Array {
  const labels = name.split(".").filter(Boolean)
  const questionLength = labels.reduce((sum, label) => sum + 1 + label.length, 1) + 4
  const out = new Uint8Array(12 + questionLength)
  const view = new DataView(out.buffer)
  view.setUint16(0, id)
  out[2] = 0x01 // RD
  view.setUint16(4, 1) // QDCOUNT
  let offset = 12
  for (const label of labels) {
    out[offset++] = label.length
    for (let i = 0; i < label.length; i++) out[offset++] = label.charCodeAt(i)
  }
  out[offset++] = 0
  view.setUint16(offset, 1); offset += 2 // QTYPE = A
  view.setUint16(offset, 1) // QCLASS = IN
  return out
}

function skipName(data: Uint8Array, offset: number): number {
  while (true) {
    if (offset >= data.length) throw new Error("dns: truncated name")
    const length = data[offset]
    if (length === 0) return offset + 1
    if (length & 0xc0) return offset + 2 // compression pointer
    offset += 1 + length
  }
}

export function parseDnsA(data: Uint8Array): string[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const rcode = data[3] & 0x0f
  if (rcode !== 0) throw new Error(`dns: rcode ${rcode}`)
  if (data[2] & 0x02) throw new Error("dns: truncated response")
  const answers = view.getUint16(6)
  let offset = 12
  const questions = view.getUint16(4)
  for (let i = 0; i < questions; i++) {
    offset = skipName(data, offset)
    offset += 4
  }
  const results: string[] = []
  for (let i = 0; i < answers; i++) {
    offset = skipName(data, offset)
    const type = view.getUint16(offset)
    const rdLength = view.getUint16(offset + 8)
    offset += 10
    if (type === 1 && rdLength === 4) {
      if (offset + 4 > data.length) throw new Error("dns: truncated A record")
      results.push(`${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}`)
    }
    offset += rdLength
  }
  return results
}

export function buildUdp(srcIp: string, dstIp: string, srcPort: number, dstPort: number, payload: Uint8Array): Uint8Array {
  const header = new Uint8Array(8 + payload.length)
  const view = new DataView(header.buffer)
  view.setUint16(0, srcPort)
  view.setUint16(2, dstPort)
  view.setUint16(4, header.length)
  header.set(payload, 8)
  return buildIpv4(srcIp, dstIp, PROTO_UDP, header)
}

export function parseUdp(payload: Uint8Array): { srcPort: number; dstPort: number; data: Uint8Array } {
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
  return {
    srcPort: view.getUint16(0),
    dstPort: view.getUint16(2),
    data: payload.subarray(8),
  }
}
