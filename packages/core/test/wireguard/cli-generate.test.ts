import { describe, expect, test } from "bun:test"
import { runGenerate } from "../../src/wireguard/generate.js"

const PRIV = Buffer.alloc(32, 9).toString("base64")
const fromConf = async () => {
  const path = `${import.meta.dir}/../../../test/tmp-from-${Math.random().toString(36).slice(2)}.conf`
  await Bun.write(
    path,
    `[Interface]\nPrivateKey = ${PRIV}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = ${Buffer.alloc(32, 3).toString("base64")}\nEndpoint = 1.2.3.4:51820\n`,
  )
  return path
}

describe("runGenerate", () => {
  test("extracts the device key and writes configs into the target dir", async () => {
    const outDir = `${import.meta.dir}/../../../test/tmp-cli-gen-${Math.random().toString(36).slice(2)}`
    const summary = await runGenerate({ from: await fromConf(), dir: outDir })
    expect(summary.count).toBeGreaterThan(50) // the bundled list has 109 free servers
    expect(summary.dir).toBe(outDir)
    const files = await Array.fromAsync(new Bun.Glob("*.conf").scan({ cwd: outDir }))
    expect(files.length).toBe(summary.count)
  })

  test("missing --from file errors clearly", async () => {
    await expect(runGenerate({ from: "/nonexistent.conf", dir: "/tmp/wg-cli-test" })).rejects.toThrow("ENOENT")
  })
})
