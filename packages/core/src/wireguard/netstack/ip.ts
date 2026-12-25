export * as Ip from "./ip.js"

export const PROTO_TCP = 6
export const PROTO_UDP = 17

export function onesComplementSum(data: Uint8Array): number {
  let sum = 0
  for (let i = 0; i < data.length; i += 2) {
    sum += (data[i] << 8) | (i + 1 < data.length ? data[i + 1] : 0)
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16)
  }
  sum %= 0xffff // 0xffff is negative zero in ones' complement
  return (~sum) & 0xffff
}

export function ipv4ToBytes(ip: string): Uint8Array {
  const parts = ip.split(".")
  if (parts.length !== 4) throw new Error(`invalid IPv4: ${ip}`)
  const out = new Uint8Array(4)
  for (let i = 0; i < 4; i++) {
    const value = Number(parts[i])
    if (!Number.isInteger(value) || value < 0 || value > 255) throw new Error(`invalid IPv4: ${ip}`)
    out[i] = value
  }
  return out
}

export function bytesToIpv4(bytes: Uint8Array): string {
  return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`
}

export function buildIpv4(src: string, dst: string, protocol: number, payload: Uint8Array, id = 0): Uint8Array {
  const packet = new Uint8Array(20 + payload.length)
  const view = new DataView(packet.buffer)
  packet[0] = 0x45
  view.setUint16(2, packet.length)
  view.setUint16(4, id)
  packet[6] = 0x40 // Don't Fragment
  packet[8] = 64   // TTL
  packet[9] = protocol
  packet.set(ipv4ToBytes(src), 12)
  packet.set(ipv4ToBytes(dst), 16)
  packet.set(payload, 20)
  const sum = onesComplementSum(packet.subarray(0, 20))
  packet[10] = sum >> 8
  packet[11] = sum & 0xff
  return packet
}

export function parseIpv4(packet: Uint8Array): { src: string; dst: string; protocol: number; payload: Uint8Array } {
  if (packet.length < 20) throw new Error("ipv4 packet too short")
  const ihl = (packet[0] & 0x0f) * 4
  const protocol = packet[9]
  const src = bytesToIpv4(packet.subarray(12, 16))
  const dst = bytesToIpv4(packet.subarray(16, 20))
  // WireGuard peers pad decrypted packets to a 16-byte multiple; the IP
  // total-length field is the only trustworthy payload boundary.
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength)
  const totalLength = view.getUint16(2)
  const end = totalLength >= ihl && totalLength <= packet.length ? totalLength : packet.length
  return { src, dst, protocol, payload: packet.subarray(ihl, end) }
}
