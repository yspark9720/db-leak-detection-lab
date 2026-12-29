"""The agent's only way out: relays encrypted connections to the Claude API and refuses everything else.

It speaks just enough of the HTTP proxy protocol (CONNECT) for that. The TLS session is between the
agent and the API, so this program sees neither the API key nor the report.
"""
import asyncio

ALLOWED = "api.anthropic.com:443"
PORT = 8443


async def copy(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def serve(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        method, target, _ = head.split(b"\r\n", 1)[0].decode("ascii").split(" ")
        if method != "CONNECT" or target != ALLOWED:
            print(f"refused {method} {target[:80]!r}", flush=True)
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        host, port = ALLOWED.split(":")
        up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 10)
        print(f"open {target}", flush=True)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await asyncio.gather(copy(reader, up_writer), copy(up_reader, writer))
    except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as e:
        print(f"closed: {type(e).__name__}: {e}", flush=True)
    finally:
        writer.close()


async def main():
    server = await asyncio.start_server(serve, "0.0.0.0", PORT)
    print(f"door open to {ALLOWED} only", flush=True)
    await server.serve_forever()


asyncio.run(main())
