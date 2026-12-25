// packages/core/src/wireguard/netstack/tcp.ts
export * as Tcp from "./tcp.js"

import { buildIpv4, PROTO_TCP } from "./ip.js"

const FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10
const RTO_INITIAL_MS = 1_000
const RTO_MAX_MS = 30_000
const MAX_ATTEMPTS = 5
const RECV_WINDOW = 65_535
const CLOSE_TIMEOUT_MS = 10_000

export interface TcpStream {
  readonly remoteIp: string
  readonly remotePort: number
  read(): AsyncGenerator<Uint8Array>
  write(data: Uint8Array): Promise<void>
  close(): Promise<void>
}

export interface TcpDialerOpts {
  localIp: string
  sendPacket: (packet: Uint8Array) => void
  mss?: number
  manualTick?: boolean
}

interface OutSegment { seq: number; data: Uint8Array; sentAt: number; rto: number; attempts: number }

class Connection {
  state: "syn_sent" | "established" | "fin_wait" | "closed" = "syn_sent"
  sndUna: number          // oldest unacked seq
  sndNext: number         // next seq to send
  rcvNext = 0
  peerWindow = RECV_WINDOW
  outbox: OutSegment[] = []
  reassembly: { seq: number; data: Uint8Array }[] = []
  inbox: Uint8Array[] = []
  dupAcks = 0
  error: Error | undefined
  closed = false
  onConnected?: () => void
  onFailed?: (error: Error) => void
  private waiters = new Set<() => void>()
  private synAttempts = 0
  private synSentAt = 0
  private finSentAt = 0

  constructor(
    readonly remoteIp: string,
    readonly remotePort: number,
    readonly localPort: number,
    private readonly dialer: TcpDialer,
  ) {
    this.sndNext = initialSequence()
    this.sndUna = this.sndNext
  }

  // A waiter set instead of a single slot: read() and write() can be pending at
  // the same time, and a single slot would drop one side's wakeup.
  private wake() {
    for (const waiter of this.waiters) waiter()
    this.waiters.clear()
  }

  private waitForData(): Promise<void> {
    return new Promise((resolve) => { this.waiters.add(resolve) })
  }

  wakePublic(): void {
    this.wake()
  }

  seg(flags: number, payload: Uint8Array, withMss = false): Uint8Array {
    const headerLength = withMss ? 24 : 20
    const out = new Uint8Array(headerLength + payload.length)
    const view = new DataView(out.buffer)
    view.setUint16(0, this.localPort)
    view.setUint16(2, this.remotePort)
    view.setUint32(4, this.sndNext)
    view.setUint32(8, this.rcvNext)
    out[12] = (headerLength / 4) << 4
    out[13] = flags
    view.setUint16(14, RECV_WINDOW)
    if (withMss) {
      out[20] = 2; out[21] = 4
      view.setUint16(22, this.dialer.mss)
    }
    out.set(payload, headerLength)
    return out
  }

  private emit(flags: number, payload: Uint8Array, withMss = false) {
    this.dialer.sendPacket(buildIpv4(this.dialer.localIp, this.remoteIp, PROTO_TCP, this.seg(flags, payload, withMss)))
  }

  private emitAt(seq: number, flags: number, payload: Uint8Array) {
    const saved = this.sndNext
    this.sndNext = seq
    this.emit(flags, payload)
    this.sndNext = saved
  }

  startConnect(now: number) {
    this.synSentAt = now
    this.emit(SYN, new Uint8Array(0), true)
  }

  handleSegment(flags: number, seq: number, ack: number, peerWindow: number, payload: Uint8Array, now: number) {
    if (peerWindow > this.peerWindow) this.wake() // a window update can release gated writers
    this.peerWindow = peerWindow
    if (this.state === "syn_sent") {
      if (flags & RST) {
        this.error = new Error(`tcp: connection refused by ${this.remoteIp}:${this.remotePort}`)
        this.state = "closed"
        this.closed = true
        this.dialer.connectFailed(this)
        return
      }
      if (!(flags & SYN) || !(flags & ACK)) return
      if (ack !== this.sndNext + 1) return
      this.sndNext += 1
      this.sndUna = ack
      this.rcvNext = seq + (flags & SYN ? 1 : 0)
      this.state = "established"
      this.emit(ACK, new Uint8Array(0))
      this.dialer.connected(this)
      return
    }
    if (this.state === "closed") return
    if (flags & RST) {
      this.error = new Error(`tcp: connection reset by ${this.remoteIp}:${this.remotePort}`)
      this.state = "closed"
      this.closed = true
      this.wake()
      this.dialer.forget(this)
      return
    }
    if (this.state === "established" || this.state === "fin_wait") {
      // Process ACK: retire outbox, detect dup-acks.
      if (flags & ACK) {
        if (ack > this.sndUna) {
          this.sndUna = ack
          this.outbox = this.outbox.filter((segment) => segment.seq + segment.data.length > ack)
          this.dupAcks = 0
          this.wake()
        } else if (payload.length === 0 && this.outbox.length > 0) {
          this.dupAcks++
          if (this.dupAcks === 3) {
            const lost = this.outbox[0]
            lost.sentAt = now
            lost.attempts++
            this.emitAt(lost.seq, flags & PSH ? PSH | ACK : ACK, lost.data)
          }
        }
      }
      // Process data: in-order or reassembly.
      if (payload.length > 0) {
        if (seq === this.rcvNext) {
          this.inbox.push(payload)
          this.rcvNext = seq + payload.length
          this.absorbReassembly()
          this.emit(ACK, new Uint8Array(0))
          this.wake()
        } else if (seq > this.rcvNext) {
          this.reassembly.push({ seq, data: payload })
          this.emit(ACK, new Uint8Array(0)) // dup-ack prompting the missing segment
        } // seq < rcvNext: old retransmission, already delivered — the ACK we sent covers it
      }
      if (flags & FIN && seq + payload.length === this.rcvNext) {
        this.rcvNext = seq + payload.length + 1
        this.emit(ACK, new Uint8Array(0))
        this.closed = true
        this.wake()
      }
    }
    if (this.state === "fin_wait" && flags & ACK && ack === this.sndNext) {
      this.state = "closed"
      this.closed = true
      this.wake()
      this.dialer.forget(this)
    }
  }

  private absorbReassembly() {
    let progressed = true
    while (progressed) {
      progressed = false
      const index = this.reassembly.findIndex((entry) => entry.seq === this.rcvNext)
      if (index >= 0) {
        const entry = this.reassembly.splice(index, 1)[0]
        this.inbox.push(entry.data)
        this.rcvNext = entry.seq + entry.data.length
        progressed = true
      }
    }
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.state !== "established") throw this.error ?? new Error("tcp: not established")
    for (let offset = 0; offset < data.length; offset += this.dialer.mss) {
      const chunk = data.subarray(offset, Math.min(offset + this.dialer.mss, data.length))
      // Wait for room in the peer's advertised receive window before emitting.
      while (this.state === "established" && this.sndNext + chunk.length - this.sndUna > this.peerWindow) {
        await this.waitForData()
        if (this.error) throw this.error
      }
      if (this.state !== "established") throw this.error ?? new Error("tcp: not established")
      // Stamped at emission: a chunk gated by the zero-window loop would else
      // carry the call-time clock and look retransmit-due on the next poll.
      const segment: OutSegment = {
        seq: this.sndNext,
        data: chunk.slice(),
        sentAt: Date.now(),
        rto: RTO_INITIAL_MS,
        attempts: 0,
      }
      this.outbox.push(segment)
      this.emit(PSH | ACK, chunk)
      this.sndNext += chunk.length
    }
    // Wait until everything is acked (or the connection dies).
    const target = this.sndNext
    while (this.sndUna < target && this.state === "established") {
      await this.waitForData()
      if (this.error) throw this.error
    }
  }

  poll(now: number): void {
    if (this.state === "syn_sent") {
      if (now - this.synSentAt >= RTO_INITIAL_MS) {
        this.synAttempts++
        this.synSentAt = now
        if (this.synAttempts >= MAX_ATTEMPTS) {
          this.error = new Error(`tcp: connect timeout to ${this.remoteIp}:${this.remotePort}`)
          this.state = "closed"
          this.dialer.connectFailed(this)
          return
        }
        this.emit(SYN, new Uint8Array(0), true)
      }
      return
    }
    if (this.state === "fin_wait" && now - this.finSentAt >= CLOSE_TIMEOUT_MS) {
      this.error = new Error(`tcp: close timeout to ${this.remoteIp}:${this.remotePort}`)
      this.state = "closed"
      this.closed = true
      this.wake()
      this.dialer.forget(this)
      return
    }
    for (const segment of this.outbox) {
      if (now - segment.sentAt >= segment.rto) {
        segment.attempts++
        if (segment.attempts > MAX_ATTEMPTS) {
          this.error = new Error(`tcp: retransmit limit to ${this.remoteIp}:${this.remotePort}`)
          this.state = "closed"
          this.closed = true
          this.wake()
          this.dialer.forget(this)
          return
        }
        segment.sentAt = now
        segment.rto = Math.min(segment.rto * 2, RTO_MAX_MS)
        this.emitAt(segment.seq, PSH | ACK, segment.data)
      }
    }
  }

  async *read(): AsyncGenerator<Uint8Array> {
    while (true) {
      if (this.inbox.length > 0) {
        const chunk = this.inbox.shift()!
        yield chunk
        continue
      }
      if (this.closed || this.error) {
        if (this.error) throw this.error
        return
      }
      await this.waitForData()
    }
  }

  async close(now: number): Promise<void> {
    if (this.state !== "established") return
    this.state = "fin_wait"
    this.finSentAt = now
    this.outbox.push({ seq: this.sndNext, data: new Uint8Array(0), sentAt: now, rto: RTO_INITIAL_MS, attempts: 0 })
    this.emit(FIN | ACK, new Uint8Array(0))
    this.sndNext += 1
    // poll() enforces the deadline and wakes us; every other exit also wakes.
    while (this.state === "fin_wait") {
      await this.waitForData()
    }
    if (this.error) throw this.error
  }
}

let sequenceCounter = 0
function initialSequence(): number {
  sequenceCounter = (sequenceCounter + 64000) >>> 0
  return sequenceCounter
}

export class TcpDialer {
  readonly mss: number
  readonly localIp: string
  readonly sendPacket: (packet: Uint8Array) => void
  private connections = new Map<string, Connection>()
  private nextPort = 32768
  private timer: ReturnType<typeof setInterval> | undefined

  constructor(opts: TcpDialerOpts) {
    this.mss = opts.mss ?? 1380
    this.localIp = opts.localIp
    this.sendPacket = opts.sendPacket
    if (!opts.manualTick) this.timer = setInterval(() => this.poll(Date.now()), 200)
  }

  private key(src: string, sport: number, dst: string, dport: number) {
    return `${src}:${sport}->${dst}:${dport}`
  }

  handlePacket(parsed: { src: string; dst: string; protocol: number; payload: Uint8Array }): void {
    if (parsed.protocol !== PROTO_TCP) return
    const view = new DataView(parsed.payload.buffer, parsed.payload.byteOffset, parsed.payload.byteLength)
    if (parsed.payload.length < 20) return
    const srcPort = view.getUint16(0)
    const dstPort = view.getUint16(2)
    const seq = view.getUint32(4)
    const ack = view.getUint32(8)
    const dataOffset = (parsed.payload[12] >> 4) * 4
    const flags = parsed.payload[13]
    const window = view.getUint16(14)
    const payload = parsed.payload.subarray(dataOffset)
    const connection = this.connections.get(this.key(parsed.dst, dstPort, parsed.src, srcPort))
    if (connection) connection.handleSegment(flags, seq, ack, window, payload, Date.now())
  }

  connect(dstIp: string, dstPort: number): Promise<TcpStream> {
    const localPort = this.nextPort = ((this.nextPort + 1) & 0xffff) || 32768
    const connection = new Connection(dstIp, dstPort, localPort, this)
    this.connections.set(this.key(this.localIp, localPort, dstIp, dstPort), connection)
    connection.startConnect(Date.now())
    return new Promise((resolve, reject) => {
      connection.onConnected = () => resolve(this.streamFor(connection))
      connection.onFailed = (error) => reject(error)
      if (connection.error) reject(connection.error)
    })
  }

  // Connection callbacks (assigned by connect(), invoked by the state machine).
  // Declared on the class to keep the state machine decoupled from promise plumbing.
  connected(connection: Connection) { connection.onConnected?.() }
  connectFailed(connection: Connection) { connection.onFailed?.(connection.error ?? new Error("tcp: connect failed")); this.forget(connection) }
  forget(connection: Connection) { this.connections.delete(this.key(this.localIp, connection.localPort, connection.remoteIp, connection.remotePort)) }

  private streamFor(connection: Connection): TcpStream {
    return {
      remoteIp: connection.remoteIp,
      remotePort: connection.remotePort,
      read: () => connection.read(),
      write: async (data: Uint8Array) => connection.write(data),
      close: async () => {
        await connection.close(Date.now())
        this.forget(connection)
      },
    }
  }

  poll(now: number): void {
    for (const connection of this.connections.values()) connection.poll(now)
  }

  close(): void {
    if (this.timer) clearInterval(this.timer)
    for (const connection of [...this.connections.values()]) {
      connection.error ??= new Error("tcp: dialer closed")
      connection.state = "closed"
      connection.closed = true
      connection.wakePublic()
      this.connectFailed(connection)
    }
    this.connections.clear()
  }
}
