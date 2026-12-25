import fs from "node:fs/promises"
import { extractFreeServers } from "../src/wireguard/servers.js"

const serverlist = JSON.parse(await fs.readFile("/tmp/serverlist.json", "utf8"))
const clientconfig = JSON.parse(await fs.readFile("/tmp/clientconfig.json", "utf8"))
const servers = extractFreeServers(serverlist, clientconfig)
const out = new URL("../src/wireguard/free-servers.json", import.meta.url)
await fs.writeFile(out, JSON.stringify({ extractedAt: new Date().toISOString(), servers }, null, 2))
console.log(`wrote ${servers.length} free servers to ${out.pathname}`)
