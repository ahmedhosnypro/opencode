import { describe, expect, test } from "bun:test"
import { onesComplementSum, buildIpv4, parseIpv4, ipv4ToBytes, bytesToIpv4, PROTO_TCP } from "../../../src/wireguard/netstack/ip.js"

describe("onesComplementSum", () => {
  // RFC 1071 example: the checksum of the example header bytes plus its checksum is 0xffff.
  test("self-verification property", () => {
    const header = new Uint8Array(20)
    header[0] = 0x45
    header[2] = 0x00; header[3] = 0x14
    header[8] = 64; header[9] = 6
    header[12] = 10; header[13] = 2; header[14] = 0; header[15] = 2
    header[16] = 10; header[17] = 2; header[18] = 0; header[19] = 3
    const sum = onesComplementSum(header)
    header[10] = sum >> 8; header[11] = sum & 0xff
    expect(onesComplementSum(header)).toBe(0xffff)
  })
})

describe("ipv4 round-trip", () => {
  test("build then parse preserves fields", () => {
    const payload = new Uint8Array([1, 2, 3, 4, 5])
    const packet = buildIpv4("10.2.0.2", "93.184.216.34", PROTO_TCP, payload, 7)
    expect(packet.length).toBe(20 + 5)
    const parsed = parseIpv4(packet)
    expect(parsed.src).toBe("10.2.0.2")
    expect(parsed.dst).toBe("93.184.216.34")
    expect(parsed.protocol).toBe(PROTO_TCP)
    expect(Buffer.from(parsed.payload).equals(Buffer.from(payload))).toBe(true)
  })

  test("checksum verifies on the built header", () => {
    const packet = buildIpv4("10.2.0.2", "1.2.3.4", 6, new Uint8Array(3))
    expect(onesComplementSum(packet.subarray(0, 20))).toBe(0xffff)
  })

  test("address conversion", () => {
    expect(bytesToIpv4(ipv4ToBytes("255.255.255.255"))).toBe("255.255.255.255")
    expect(bytesToIpv4(ipv4ToBytes("10.2.0.2"))).toBe("10.2.0.2")
  })
})

describe("parseIpv4 padding truncation", () => {
  test("truncates payload to the IP total-length field (WireGuard zero padding)", () => {
    const payload = new TextEncoder().encode("HTTP/1.1 404 Not Found")
    const packet = buildIpv4("10.2.0.1", "10.2.0.2", PROTO_TCP, payload)
    const padded = new Uint8Array(packet.length + 10) // peer pads to 16-byte multiple
    padded.set(packet)
    const parsed = parseIpv4(padded)
    expect(new TextDecoder().decode(parsed.payload)).toBe("HTTP/1.1 404 Not Found")
  })
  test("falls back to wire length when total-length is out of range", () => {
    const payload = new TextEncoder().encode("hello")
    const packet = buildIpv4("10.2.0.1", "10.2.0.2", PROTO_TCP, payload)
    const view = new DataView(packet.buffer)
    view.setUint16(2, 0) // bogus total length
    const parsed = parseIpv4(packet)
    expect(new TextDecoder().decode(parsed.payload)).toBe("hello")
  })
})
