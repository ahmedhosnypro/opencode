export * as ConfigWireguard from "./wireguard.js"

import { Schema } from "effect"
import { optional } from "../schema.js"

export class Info extends Schema.Class<Info>("Config.Wireguard")({
  enabled: Schema.Boolean.pipe(optional),
  configDir: Schema.String.pipe(optional),
  providerId: Schema.String.pipe(optional),
}) {}
