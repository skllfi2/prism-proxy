import asyncio
import struct
import logging
import os
import sys

logging.basicConfig(level=logging.INFO, format='%(levelname)s:%(name)s:%(message)s', stream=sys.stdout)
logger = logging.getLogger(__name__)

SOCKS_PORT = int(os.environ.get('PORT', os.environ.get('RAILWAY_TCP_APPLICATION_PORT', 1080)))
HTTP_PORT = int(os.environ.get('HTTP_PORT', 8080))
AUTH_USER = os.environ.get('PROXY_USER', 'prism')
AUTH_PASS = os.environ.get('PROXY_PASS', 'prism2026')

logger.info(f"SOCKS5 port={SOCKS_PORT} HTTP health port={HTTP_PORT}")


async def pipe(reader, writer):
    try:
        while not reader.at_eof():
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def http_health_handler(reader, writer):
    """Simple HTTP handler for Railway health checks."""
    try:
        await asyncio.wait_for(reader.read(1024), timeout=5)
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def socks5_handler(reader, writer):
    addr = writer.get_extra_info('peername')
    logger.info(f"New SOCKS5 connection from {addr}")
    try:
        header = await asyncio.wait_for(reader.readexactly(2), timeout=30)
        if header[0] != 5:
            logger.warning(f"Not SOCKS5 from {addr}: {header.hex()}")
            writer.close()
            return

        nmethods = header[1]
        methods = list(await asyncio.wait_for(reader.readexactly(nmethods), timeout=10))

        if 2 in methods:
            writer.write(b'\x05\x02')
            await writer.drain()
            await asyncio.wait_for(reader.readexactly(1), timeout=10)  # ver
            ulen = (await asyncio.wait_for(reader.readexactly(1), timeout=10))[0]
            user = (await asyncio.wait_for(reader.readexactly(ulen), timeout=10)).decode()
            plen = (await asyncio.wait_for(reader.readexactly(1), timeout=10))[0]
            pwd = (await asyncio.wait_for(reader.readexactly(plen), timeout=10)).decode()
            if user == AUTH_USER and pwd == AUTH_PASS:
                writer.write(b'\x01\x00')
                logger.info(f"Auth OK for {addr}")
            else:
                writer.write(b'\x01\x01')
                await writer.drain()
                writer.close()
                return
            await writer.drain()
        elif 0 in methods:
            writer.write(b'\x05\x00')
            await writer.drain()
        else:
            writer.write(b'\x05\xFF')
            await writer.drain()
            writer.close()
            return

        ver, cmd, rsv, atype = await asyncio.wait_for(reader.readexactly(4), timeout=10)
        if cmd != 1:
            writer.write(b'\x05\x07\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        if atype == 1:
            host = '.'.join(str(b) for b in await asyncio.wait_for(reader.readexactly(4), timeout=10))
        elif atype == 3:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=10))[0]
            host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=10)).decode()
        elif atype == 4:
            import ipaddress
            host = str(ipaddress.IPv6Address(await asyncio.wait_for(reader.readexactly(16), timeout=10)))
        else:
            writer.write(b'\x05\x08\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        port = struct.unpack('!H', await asyncio.wait_for(reader.readexactly(2), timeout=10))[0]
        logger.info(f"Connecting to {host}:{port}")

        try:
            sr, sw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=30)
        except Exception as e:
            logger.warning(f"Failed {host}:{port}: {e}")
            writer.write(b'\x05\x05\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        writer.write(b'\x05\x00\x00\x01' + b'\x00' * 6)
        await writer.drain()
        logger.info(f"Tunnel: {addr} <-> {host}:{port}")

        await asyncio.gather(pipe(reader, sw), pipe(sr, writer), return_exceptions=True)
        sw.close()

    except asyncio.TimeoutError:
        logger.warning(f"Timeout {addr}")
    except asyncio.IncompleteReadError:
        pass
    except Exception as e:
        logger.error(f"Error {addr}: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    # SOCKS5 server
    socks_server = await asyncio.start_server(socks5_handler, '0.0.0.0', SOCKS_PORT)
    # HTTP health check server on separate port
    try:
        http_server = await asyncio.start_server(http_health_handler, '0.0.0.0', HTTP_PORT)
        logger.info(f"HTTP health on port {HTTP_PORT}")
    except Exception as e:
        logger.warning(f"HTTP health failed: {e}")
        http_server = None

    logger.info(f"SOCKS5 listening on 0.0.0.0:{SOCKS_PORT}")
    
    servers = [socks_server]
    if http_server:
        servers.append(http_server)
    
    async with asyncio.TaskGroup() as tg:
        for srv in servers:
            tg.create_task(srv.serve_forever())


if __name__ == '__main__':
    asyncio.run(main())
