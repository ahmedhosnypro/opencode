import { EOL } from "node:os"
import { Effect, Option } from "effect"
import { Commands } from "../commands"
import { Runtime } from "../../framework/runtime"
import { runGenerate } from "../../../../core/src/wireguard/generate.js"

export default Runtime.handler(
  Commands.commands.wireguard.commands.generate,
  Effect.fn("cli.wireguard.generate")(function* (input) {
    const from = Option.getOrUndefined(input.from)
    if (!from) return yield* Effect.fail(new Error("--from <path-to-existing.conf> is required"))
    const servers = Option.getOrUndefined(input.servers)
    if (!servers) return yield* Effect.fail(new Error("--servers <path-to-free-servers.json> is required"))
    const summary = yield* Effect.promise(() => runGenerate({ from, servers, dir: Option.getOrUndefined(input.dir) }))
    process.stdout.write(`wrote ${summary.count} configs to ${summary.dir}${EOL}`)
  }),
)
