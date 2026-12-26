// packages/core/src/wireguard/runtime.ts
export * as WireGuardRuntime from "./runtime.js"

import os from "node:os"
import path from "node:path"
import { AsyncLocalStorage } from "node:async_hooks"
import { parseWgConfig } from "./config.js"
import { WgDevice } from "./device.js"
import { Stack } from "./netstack/stack.js"
import { startProxy, type ProxyHandle } from "./proxy.js"
import { Ledger } from "./ledger.js"

export interface WireguardSettings {
  enabled?: boolean
  configDir?: string
  providerId?: string
}

const DEFAULT_PROVIDER_ID = "opencode"
const EGRESS_PROBE_URLS = ["https://ipwho.is/", "https://ipinfo.io/json"]

interface Tunnel {
  name: string
  egressIp: string
  port: number
  close(): void
}

// Test seam: when set, the runtime uses these instead of real devices/proxies.
export interface TunnelFactory {
  listConfigs: () => Promise<string[]>
  start: (name: string) => Promise<Tunnel>
  baselineIp: () => Promise<string>
  ledgerPath: string
}

let factory: TunnelFactory | undefined
let settings: WireguardSettings = {}
let ledger: Ledger | undefined
let current: Tunnel | undefined
let currentIndex = -1
let globalFetchInstalled = false

const proxyScope = new AsyncLocalStorage<string>()

function configDir(): string {
  return settings.configDir ?? path.join(os.homedir(), ".config", "opencode", "wireguard")
}

function ledgerFor(): Ledger {
  ledger ??= new Ledger(factory ? factory.ledgerPath : path.join(configDir(), "ledger.json"))
  return ledger
}

async function probeEgressIp(proxyUrl: string | undefined): Promise<string | undefined> {
  for (const url of EGRESS_PROBE_URLS) {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const init: RequestInit & { proxy?: string; timeout?: number | false } = {
          signal: AbortSignal.timeout(5_000),
        }
        if (proxyUrl) {
          init.proxy = proxyUrl
          init.timeout = false
        }
        const response = await (proxyUrl ? Bun.fetch(url, init) : fetch(url, init))
        const body = (await response.json()) as { ip?: string }
        if (body.ip) return body.ip
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 2_000))
      }
    }
  }
  return undefined
}

async function startTunnel(name: string): Promise<Tunnel> {
  if (factory) return factory.start(name)
  const filePath = path.join(configDir(), `${name}.conf`)
  const config = parseWgConfig(await Bun.file(filePath).text())
  const device = await WgDevice.open({ config, onPacket: () => {} })
  const stack = new Stack(device)
  const proxy: ProxyHandle = await startProxy(stack)
  const proxyUrl = `http://127.0.0.1:${proxy.port}`
  const egressIp = await probeEgressIp(proxyUrl)
  const baseline = await probeEgressIp(undefined)
  if (!egressIp || !baseline || egressIp === baseline) {
    proxy.stop()
    stack.close()
    device.close()
    throw new Error(`wireguard: egress verification failed for ${name}`)
  }
  await ledgerFor().record(`${egressIp}/32`, name)
  return {
    name,
    egressIp,
    port: proxy.port,
    close: () => {
      proxy.stop()
      stack.close()
      device.close()
    },
  }
}

async function listConfigs(): Promise<string[]> {
  if (factory) return factory.listConfigs()
  try {
    const files = await Array.fromAsync(new Bun.Glob("*.conf").scan({ cwd: configDir() }))
    return files.sort().map((file) => file.replace(/\.conf$/, ""))
  } catch {
    return []
  }
}

async function startNext(startIndex: number): Promise<Tunnel> {
  const names = await listConfigs()
  if (names.length === 0) throw new Error(`wireguard: no .conf files in ${configDir()}`)
  const usedLedger = ledgerFor()
  for (let step = 0; step < names.length; step++) {
    const index = (startIndex + step) % names.length
    const name = names[index]
    // The egress block is only known after connecting; skip configs whose last
    // known block (from a previous day's ledger entry naming this server) is used.
    const block = await blockForServer(name)
    if (block && (await usedLedger.isUsed(block))) continue
    try {
      const tunnel = await startTunnel(name)
      currentIndex = index
      return tunnel
    } catch (error) {
      if (step === names.length - 1) throw error
    }
  }
  throw new Error("wireguard: every available egress block was used today; the limit resets at 00:00 UTC")
}

async function blockForServer(name: string): Promise<string | undefined> {
  // The ledger records blocks by egress IP; a server's block from today is
  // discoverable only after connecting. For skip-ahead we re-derive nothing —
  // the ledger's record() at connect time is the source of truth, and rotate()
  // marks the current block used before moving on. First-time connects always try.
  return undefined
}

export const WireGuard = {
  configure(next: WireguardSettings): void {
    settings = { ...settings, ...next }
  },

  isEnabled(): boolean {
    return settings.enabled === true
  },

  targets(providerId: string): boolean {
    return this.isEnabled() && providerId === (settings.providerId ?? DEFAULT_PROVIDER_ID)
  },

  async ensure(): Promise<number> {
    if (!this.isEnabled()) throw new Error("wireguard: runtime is disabled")
    if (current) return current.port
    current = await startNext(0)
    return current.port
  },

  async rotate(): Promise<number> {
    if (!this.isEnabled()) throw new Error("wireguard: runtime is disabled")
    if (await ledgerFor().capReached()) throw new Error("wireguard: rotation cap reached for today")
    if (current) {
      await ledgerFor().record(`${current.egressIp}/32`, current.name)
      await ledgerFor().recordRotation()
      current.close()
      current = undefined
    }
    current = await startNext(currentIndex + 1)
    return current.port
  },

  /** The active tunnel's proxy URL once the provider is targeted, starting the tunnel if needed. */
  async proxyFor(providerId: string): Promise<string | undefined> {
    if (!this.targets(providerId)) return undefined
    const port = await this.ensure()
    return `http://127.0.0.1:${port}`
  },

  async withTunnel<T>(providerId: string, fn: () => Promise<T>): Promise<T> {
    if (!this.targets(providerId)) return fn()
    const port = await this.ensure()
    return proxyScope.run(`http://127.0.0.1:${port}`, fn)
  },

  currentProxyUrl(): string | undefined {
    return proxyScope.getStore()
  },

  installGlobalFetch(): void {
    if (globalFetchInstalled) return
    globalFetchInstalled = true
    const original = globalThis.fetch
    globalThis.fetch = ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      const proxyUrl = proxyScope.getStore()
      if (proxyUrl === undefined) return original(input, init)
      return Bun.fetch(input, { ...init, proxy: proxyUrl, timeout: false } as Parameters<typeof Bun.fetch>[1])
    }) as typeof fetch
  },

  tunnelFactoryForTests(next: TunnelFactory): void {
    factory = next
  },

  resetForTests(): void {
    settings = {}
    factory = undefined
    ledger = undefined
    current?.close()
    current = undefined
    currentIndex = -1
  },
}
