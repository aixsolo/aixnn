"""Run with Python 3.11+, websockets 16, OpenSSL 1.1.1+ and cargo build in relay/."""
import asyncio
import base64
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import uuid

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import InvalidStatus, ConnectionClosed

BIN = Path(__file__).resolve().parents[1] / "target/debug/aixnn-opaque-relay"


async def echo(ws):
    try:
        async for msg in ws:
            await ws.send(msg)
    except ConnectionClosed:
        pass


async def main(directory):
    host = f"urelay-{uuid.uuid4()}.tun.aixnn.com"
    cert = directory / "relay.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                    "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-keyout",
                    directory / "relay.key", "-out", cert], check=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    addr = f"127.0.0.1:{port}"
    env = dict(AIXNN_OPAQUE_RELAY_BIND=addr, AIXNN_OPAQUE_RELAY_WS_BIND=addr,
               AIXNN_OPAQUE_RELAY_REGISTRATION_KEY=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),
               AIXNN_RELAY_TLS_DIR=str(directory), AIXNN_ORCA_ROUTE=str(directory / "absent"))
    ctx = ssl.create_default_context(cafile=str(cert))

    def link():
        token = subprocess.check_output([BIN, "--orca-token"], env=env, text=True).strip()
        return f"wss://{host}:{port}/ws/orca?token={token}"

    def dial(url):
        return connect(url, host="127.0.0.1", port=port, server_hostname=host,
                       ssl=ctx, proxy=None, close_timeout=.3, max_size=8 * 1024 * 1024 + 64)

    async def pair(i, url):
        async with dial(url) as a:
            await a.send(f"hello {i}")
            async with dial(url) as b:
                assert await b.recv() == f"hello {i}"
                await b.send(bytes([i]))
                assert await a.recv() == bytes([i])

    relay = await asyncio.create_subprocess_exec(BIN, env=env)
    try:
        for _ in range(50):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                break
            except OSError:
                await asyncio.sleep(.05)
        url = link()
        try:
            await dial(url[:-2]+"!!")
            raise AssertionError("accepted invalid token")
        except InvalidStatus as e:
            assert e.response.status_code == 401
        await asyncio.gather(*(pair(i, link()) for i in range(16)))
        async with dial(url) as a, dial(url) as b:
            await a.send("first")
            assert await b.recv() == "first"
            await pair(17, url)
            await b.send("still isolated")
            assert await a.recv() == "still isolated"
        async with serve(echo, "127.0.0.1", 0, close_timeout=.3, max_size=8 * 1024 * 1024 + 64) as local:
            upstream = local.sockets[0].getsockname()[1]
            bridge = await asyncio.create_subprocess_exec(
                BIN, "--orca-host", str(upstream), stdin=asyncio.subprocess.PIPE,
                env={"AIXNN_ORCA_CERT":str(cert), "AIXNN_ORCA_RELAY_IP":"127.0.0.1"})
            try:
                bridge.stdin.write((url+"\n").encode())
                await bridge.stdin.drain()
                async with dial(url) as a:
                    await a.send("hello")
                    assert await a.recv() == "hello"
                    async with dial(url) as b:
                        await b.send(b"two")
                        assert await b.recv() == b"two"
                        await a.send("three")
                        assert await a.recv() == "three"
                        large_frame = b"x" * (8 * 1024 * 1024)
                        await b.send(large_frame)
                        assert await b.recv() == large_frame

                        async def burst(i):
                            async with dial(url) as phone:
                                payload = f"burst-{i}".encode()
                                await phone.send(payload)
                                assert await phone.recv() == payload

                        await asyncio.gather(*(burst(i) for i in range(6)))
            finally:
                bridge.terminate()
                await bridge.wait()
    finally:
        relay.terminate()
        await relay.wait()
    print("Orca TLS pairing, invalid token, concurrency, isolation and outbound host bridge passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        async def run():
            await asyncio.wait_for(main(Path(tmp)), timeout=30)
        asyncio.run(run())
