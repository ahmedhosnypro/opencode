import { writeFileSync } from "node:fs"
import { describe, expect, test } from "bun:test"
import { runGenerate } from "../../src/wireguard/generate.js"

const PRIV = Buffer.alloc(32, 9).toString("base64")
const fromConf = () => {
  const path = `${import.meta.dir}/../../../test/tmp-from-${Math.random().toString(36).slice(2)}.conf`
  writeFileSync(
    path,
    `[Interface]\nPrivateKey = ${PRIV}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = ${Buffer.alloc(32, 3).toString("base64")}\nEndpoint = 1.2.3.4:51820\n`,
  )
  return path
}

const serversFile = () => {
  const path = `${import.meta.dir}/../../../test/tmp-servers-${Math.random().toString(36).slice(2)}.json`
  writeFileSync(
    path,
    JSON.stringify({
      extractedAt: "2026-12-26T00:00:00.000Z",
      servers: [
        {
          name: "NL-FREE#1",
          country: "NL",
          city: "Amsterdam",
          entryIp: "185.156.175.10",
          publicKey: "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0=",
          port: 443,
        },
      ],
    }),
  )
  return path
}

describe("runGenerate", () => {
  test("extracts the device key and writes configs into the target dir", async () => {
    const outDir = `${import.meta.dir}/../../../test/tmp-cli-gen-${Math.random().toString(36).slice(2)}`
    const summary = await runGenerate({ from: fromConf(), servers: serversFile(), dir: outDir })
    expect(summary.count).toBe(1)
    expect(summary.dir).toBe(outDir)
    const files = await Array.fromAsync(new Bun.Glob("*.conf").scan({ cwd: outDir }))
    expect(files.length).toBe(summary.count)
  })

  test("missing --from file errors clearly", async () => {
    await expect(
      runGenerate({ from: "/nonexistent.conf", servers: serversFile(), dir: "/tmp/wg-cli-test" }),
    ).rejects.toThrow("ENOENT")
  })

  test("missing --servers file errors clearly", async () => {
    await expect(
      runGenerate({ from: fromConf(), servers: "/nonexistent-free-servers.json", dir: "/tmp/wg-cli-test" }),
    ).rejects.toThrow("ENOENT")
  })
})
