// packages/core/src/wireguard/proxy.ts
export * as Proxy from "./proxy.js"

import type { Stack } from "./netstack/stack.js"

export interface ProxyHandle {
  port: number
  stop(): void
}

const CRLF = "\r\n"

// Per-socket state on Bun's free-form Socket.data storage: the request head
// while parsing, then the sink for client bytes once bridged.
interface ProxySocketState {
  buffer: string
  bridged: boolean
  pipe?: (data: Uint8Array) => void
}

export async function startProxy(stack: Stack): Promise<ProxyHandle> {
  const server = Bun.listen<ProxySocketState>({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(client) {
        client.data = { buffer: "", bridged: false }
      },
      data(client, raw) {
        const state = client.data
        if (state.bridged) {
          state.pipe?.(raw)
          return
        }
        state.buffer += new TextDecoder().decode(raw)
        const end = state.buffer.indexOf(CRLF + CRLF)
        if (end < 0) return
        const [requestLine] = state.buffer.slice(0, end).split(CRLF)
        const [method, target] = requestLine.split(" ")
        if (method !== "CONNECT") {
          client.write(`HTTP/1.1 405 Method Not Allowed${CRLF}Connection: close${CRLF}${CRLF}`)
          client.end()
          return
        }
        const separator = target.lastIndexOf(":")
        const host = target.slice(0, separator).replace(/^\[|\]$/g, "")
        const port = Number(target.slice(separator + 1))
        void (async () => {
          try {
            const stream = await stack.dial(host, port)
            state.bridged = true
            client.write(`HTTP/1.1 200 Connection established${CRLF}${CRLF}`)
            void (async () => {
              try {
                for await (const chunk of stream.read()) client.write(chunk)
                client.end()
              } catch {
                client.end()
              }
            })()
            // A zero-length write is the close signal from the close handler.
            state.pipe = (data: Uint8Array) => {
              if (data.length === 0) {
                void stream.close().catch(() => {})
                return
              }
              void stream.write(new Uint8Array(data)).catch(() => client.end())
            }
          } catch {
            client.write(`HTTP/1.1 502 Bad Gateway${CRLF}Connection: close${CRLF}${CRLF}`)
            client.end()
          }
        })()
      },
      close(client) {
        client.data.pipe?.(new Uint8Array(0))
      },
    },
  })
  return {
    port: server.port,
    stop: () => server.stop(true),
  }
}
