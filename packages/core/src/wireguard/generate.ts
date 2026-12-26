export * as Generate from "./generate.js"

import os from "node:os"
import path from "node:path"
import { parseWgConfig } from "./config.js"
import { generateConfigs, type FreeServer } from "./servers.js"

export interface GenerateSummary {
  count: number
  dir: string
}

export async function runGenerate(opts: { from: string; servers: string; dir?: string }): Promise<GenerateSummary> {
  const text = await Bun.file(opts.from).text()
  const config = parseWgConfig(text)
  const deviceKey = Buffer.from(config.privateKey).toString("base64")
  const dir = opts.dir ?? path.join(os.homedir(), ".config", "opencode", "wireguard")
  const freeServers = JSON.parse(await Bun.file(opts.servers).text()) as { servers: FreeServer[] }
  const paths = generateConfigs(freeServers.servers, deviceKey, dir)
  return { count: paths.length, dir }
}
