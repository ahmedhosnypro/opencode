// packages/core/test/wireguard/ledger.test.ts
import { describe, expect, test } from "bun:test"
import { Ledger, ROTATION_CAP } from "../../src/wireguard/ledger.js"

const tmp = (name: string) => `${import.meta.dir}/../../../test/tmp-ledger-${name}-${Math.random().toString(36).slice(2)}.json`

describe("Ledger", () => {
  test("records blocks and reports used", async () => {
    const ledger = new Ledger(tmp("basic"), { now: () => new Date("2026-12-25T10:00:00Z") })
    expect(await ledger.isUsed("203.0.113.7/32")).toBe(false)
    await ledger.record("203.0.113.7/32", "nl-free-01")
    expect(await ledger.isUsed("203.0.113.7/32")).toBe(true)
    expect(await ledger.rotations()).toBe(0)
  })

  test("day rollover at 00:00 UTC clears state", async () => {
    let now = new Date("2026-12-25T23:59:00Z")
    const ledger = new Ledger(tmp("rollover"), { now: () => now })
    await ledger.record("203.0.113.7/32", "nl-free-01")
    await ledger.recordRotation()
    expect(await ledger.capReached()).toBe(false)
    now = new Date("2026-12-26T00:00:00Z")
    ledger.resetIfNeeded()
    expect(await ledger.isUsed("203.0.113.7/32")).toBe(false)
    expect(await ledger.rotations()).toBe(0)
  })

  test("rotation cap", async () => {
    const ledger = new Ledger(tmp("cap"), { now: () => new Date("2026-12-25T10:00:00Z") })
    for (let i = 0; i < ROTATION_CAP; i++) await ledger.recordRotation()
    expect(await ledger.capReached()).toBe(true)
  })

  test("persists across instances", async () => {
    const path = tmp("persist")
    const first = new Ledger(path, { now: () => new Date("2026-12-25T10:00:00Z") })
    await first.record("198.51.100.1/32", "us-free-03")
    const second = new Ledger(path, { now: () => new Date("2026-12-25T11:00:00Z") })
    expect(await second.isUsed("198.51.100.1/32")).toBe(true)
  })
})
