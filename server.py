import asyncio
import struct
import logging
import os
import sys

logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s:%(name)s:%(message)s',
    stream=sys.stdout
)
logger = logging.getLogger(__name__)

PORT = int(os.environ.get('PORT', os.environ.get('RAILWAY_TCP_APPLICATION_PORT', 1080)))
AUTH_USER = os.environ.get('PROXY_USER', 'prism')
AUTH_PASS = os.environ.get('PROXY_PASS', 'prism2026')

logger.info(f"Config: port={PORT} user={AUTH_USER}")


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
            await writer.wait_closed()
        except Exception:
            pass


async def handle(reader, writer):
    addr = writer.get_extra_info('peername')
    logger.info(f"New connection from {addr}")
    try:
        # Read greeting
        header = await asyncio.wait_for(reader.readexactly(2), timeout=30)
        if header[0] != 5:
            logger.warning(f"Not SOCKS5: {header.hex()}")
            writer.close()
            return

        nmethods = header[1]
        methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=10)
        methods = list(methods)
        logger.info(f"Methods: {methods}")

        if 2 in methods:
            # Username/password auth
            writer.write(b'\x05\x02')
            await writer.drain()

            auth_ver = await asyncio.wait_for(reader.readexactly(1), timeout=10)
            ulen_b = await asyncio.wait_for(reader.readexactly(1), timeout=10)
            ulen = ulen_b[0]
            user = (await asyncio.wait_for(reader.readexactly(ulen), timeout=10)).decode()
            plen_b = await asyncio.wait_for(reader.readexactly(1), timeout=10)
            plen = plen_b[0]
            pwd = (await asyncio.wait_for(reader.readexactly(plen), timeout=10)).decode()

            logger.info(f"Auth attempt: user={user}")
            if user == AUTH_USER and pwd == AUTH_PASS:
                writer.write(b'\x01\x00')
                logger.info("Auth success")
            else:
                writer.write(b'\x01\x01')
                await writer.drain()
                logger.warning("Auth failed")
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

        # Read request
        req_header = await asyncio.wait_for(reader.readexactly(4), timeout=10)
        ver, cmd, rsv, atype = req_header

        if cmd != 1:
            writer.write(b'\x05\x07\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        if atype == 1:  # IPv4
            addr_b = await asyncio.wait_for(reader.readexactly(4), timeout=10)
            host = '.'.join(str(b) for b in addr_b)
        elif atype == 3:  # Domain
            dlen_b = await asyncio.wait_for(reader.readexactly(1), timeout=10)
            dlen = dlen_b[0]
            host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=10)).decode()
        elif atype == 4:  # IPv6
            import ipaddress
            addr_b = await asyncio.wait_for(reader.readexactly(16), timeout=10)
            host = str(ipaddress.IPv6Address(addr_b))
        else:
            writer.write(b'\x05\x08\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        port_b = await asyncio.wait_for(reader.readexactly(2), timeout=10)
        port = struct.unpack('!H', port_b)[0]

        logger.info(f"Connecting to {host}:{port}")

        try:
            sr, sw = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=30
            )
        except Exception as e:
            logger.warning(f"Failed to connect {host}:{port}: {e}")
            writer.write(b'\x05\x05\x00\x01' + b'\x00' * 6)
            await writer.drain()
            writer.close()
            return

        writer.write(b'\x05\x00\x00\x01' + b'\x00' * 6)
        await writer.drain()
        logger.info(f"Tunnel established: {addr} <-> {host}:{port}")

        await asyncio.gather(
            pipe(reader, sw),
            pipe(sr, writer),
            return_exceptions=True
        )
        sw.close()

    except asyncio.TimeoutError:
        logger.warning(f"Timeout from {addr}")
    except asyncio.IncompleteReadError:
        logger.debug(f"Connection closed by {addr}")
    except Exception as e:
        logger.error(f"Error handling {addr}: {e}", exc_info=True)
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, '0.0.0.0', PORT)
    addrs = [str(s.getsockname()) for s in server.sockets]
    logger.info(f"SOCKS5 proxy listening on {addrs}")
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
