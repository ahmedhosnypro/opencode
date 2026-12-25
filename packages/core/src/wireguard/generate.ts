export * as Generate from "./generate.js"

import os from "node:os"
import path from "node:path"
import { parseWgConfig } from "./config.js"
import { generateConfigs } from "./servers.js"
import freeServers from "./free-servers.json" with { type: "json" }

export interface GenerateSummary {
  count: number
  dir: string
}

export async function runGenerate(opts: { from: string; dir?: string }): Promise<GenerateSummary> {
  const text = await Bun.file(opts.from).text()
  const config = parseWgConfig(text)
  const deviceKey = Buffer.from(config.privateKey).toString("base64")
  const dir = opts.dir ?? path.join(os.homedir(), ".config", "opencode", "wireguard")
  const servers = (freeServers as { servers: Parameters<typeof generateConfigs>[0] }).servers
  const paths = generateConfigs(servers, deviceKey, dir)
  return { count: paths.length, dir }
}
