// packages/core/src/wireguard/ledger.ts
export * as LedgerModule from "./ledger.js"

import fs from "node:fs/promises"
import path from "node:path"

export const ROTATION_CAP = 5

export interface LedgerState {
  day: string
  blocks: Record<string, { server: string; at: string }>
  rotations: number
}

const emptyState = (day: string): LedgerState => ({ day, blocks: {}, rotations: 0 })

const utcDay = (date: Date): string => date.toISOString().slice(0, 10)

export class Ledger {
  private state: LedgerState
  private readonly cap: number

  constructor(
    private readonly filePath: string,
    opts?: { now?: () => Date; cap?: number },
  ) {
    this.now = opts?.now ?? (() => new Date())
    this.cap = opts?.cap ?? ROTATION_CAP
    this.state = emptyState(utcDay(this.now()))
  }

  private readonly now: () => Date

  private async load(): Promise<void> {
    try {
      const raw = await fs.readFile(this.filePath, "utf8")
      const parsed = JSON.parse(raw) as Partial<LedgerState>
      if (typeof parsed.day === "string" && parsed.blocks && typeof parsed.rotations === "number") {
        this.state = { day: parsed.day, blocks: parsed.blocks, rotations: parsed.rotations }
      }
    } catch {
      // missing or corrupt file: start fresh
    }
  }

  private async persist(): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true })
    await fs.writeFile(this.filePath, JSON.stringify(this.state, null, 2))
  }

  private async ensureLoaded(): Promise<void> {
    if (!this.loaded) {
      this.loaded = true
      await this.load()
    }
    this.resetIfNeeded()
  }

  private loaded = false

  resetIfNeeded(): void {
    const day = utcDay(this.now())
    if (this.state.day !== day) this.state = emptyState(day)
  }

  async isUsed(block: string): Promise<boolean> {
    await this.ensureLoaded()
    return this.state.blocks[block] !== undefined
  }

  async record(block: string, server: string): Promise<void> {
    await this.ensureLoaded()
    this.state.blocks[block] = { server, at: this.now().toISOString() }
    await this.persist()
  }

  async rotations(): Promise<number> {
    await this.ensureLoaded()
    return this.state.rotations
  }

  async recordRotation(): Promise<void> {
    await this.ensureLoaded()
    this.state.rotations++
    await this.persist()
  }

  async capReached(): Promise<boolean> {
    return (await this.rotations()) >= this.cap
  }
}
