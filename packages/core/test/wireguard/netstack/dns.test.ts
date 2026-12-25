import { describe, expect, test } from "bun:test"
import { buildDnsQuery, parseDnsA, buildUdp, parseUdp } from "../../../src/wireguard/netstack/dns.js"
import { parseIpv4, PROTO_UDP } from "../../../src/wireguard/netstack/ip.js"

// Hand-built NOERROR response: header, question (api.example.com A), one A answer 1.2.3.4.
function aResponse() {
  const name = [3, ...Buffer.from("api"), 7, ...Buffer.from("example"), 3, ...Buffer.from("com"), 0]
  const question = new Uint8Array(name.length + 4)
  question.set(name)
  question[name.length] = 0; question[name.length + 1] = 1 // QTYPE A
  question[name.length + 2] = 0; question[name.length + 3] = 1 // QCLASS IN
  const answer = new Uint8Array([
    0xc0, 0x0c,             // name pointer
    0, 1,                   // type A
    0, 1,                   // class IN
    0, 0, 0, 60,            // TTL
    0, 4,                   // RDLENGTH
    1, 2, 3, 4,             // RDATA
  ])
  const header = new Uint8Array([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
  return new Uint8Array([...header, ...question, ...answer])
}

describe("dns", () => {
  test("query has RD flag and one question", () => {
    const query = buildDnsQuery(0x1234, "api.example.com")
    expect(query[2] & 0x01).toBe(1)          // RD
    expect((query[2] >> 3) & 0x0f).toBe(0)   // opcode 0
    expect((query[0] << 8) | query[1]).toBe(0x1234)
    expect(query[5]).toBe(1)                 // QDCOUNT = 1
  })

  test("parse A response", () => {
    expect(parseDnsA(aResponse())).toEqual(["1.2.3.4"])
  })

  test("throws on truncated A record", () => {
    // RDLENGTH claims 4 but the cut leaves only 2 RDATA bytes.
    const response = aResponse()
    expect(() => parseDnsA(response.subarray(0, response.length - 2))).toThrow("dns: truncated A record")
  })

  test("throws on truncated question name", () => {
    // Header claims one question; the cut lands before the QNAME terminator.
    expect(() => parseDnsA(aResponse().subarray(0, 16))).toThrow("dns: truncated name")
  })

  test("udp round-trip through ipv4", () => {
    const payload = new Uint8Array([9, 8, 7])
    const packet = buildUdp("10.2.0.2", "10.2.0.1", 54321, 53, payload)
    const parsed = parseIpv4(packet)
    expect(parsed.protocol).toBe(PROTO_UDP)
    const udp = parseUdp(parsed.payload)
    expect(udp.srcPort).toBe(54321)
    expect(udp.dstPort).toBe(53)
    expect(Buffer.from(udp.data).equals(Buffer.from(payload))).toBe(true)
  })
})
