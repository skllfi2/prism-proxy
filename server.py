import asyncio
import struct
import logging
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PORT = int(os.environ.get('PORT', 1080))
AUTH_USER = os.environ.get('PROXY_USER', 'prism')
AUTH_PASS = os.environ.get('PROXY_PASS', 'prism2026')


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(4096)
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


async def handle(reader, writer):
    try:
        # SOCKS5 greeting
        data = await asyncio.wait_for(reader.read(262), timeout=10)
        if not data or data[0] != 5:
            return

        methods = list(data[2:2+data[1]])

        if 2 in methods:  # Username/password auth
            writer.write(b'\x05\x02')
            await writer.drain()

            auth = await asyncio.wait_for(reader.read(513), timeout=10)
            ulen = auth[1]
            user = auth[2:2+ulen].decode()
            plen = auth[2+ulen]
            pwd = auth[3+ulen:3+ulen+plen].decode()

            if user == AUTH_USER and pwd == AUTH_PASS:
                writer.write(b'\x01\x00')  # success
            else:
                writer.write(b'\x01\x01')  # failure
                return
            await writer.drain()

        elif 0 in methods:  # No auth
            writer.write(b'\x05\x00')
            await writer.drain()
        else:
            writer.write(b'\x05\xFF')
            return

        # SOCKS5 request
        req = await asyncio.wait_for(reader.read(262), timeout=10)
        if not req or req[1] != 1:  # Only CONNECT
            writer.write(b'\x05\x07\x00\x01' + b'\x00'*6)
            return

        atype = req[3]
        if atype == 1:  # IPv4
            host = '.'.join(str(b) for b in req[4:8])
            port = struct.unpack('!H', req[8:10])[0]
        elif atype == 3:  # Domain
            dlen = req[4]
            host = req[5:5+dlen].decode()
            port = struct.unpack('!H', req[5+dlen:7+dlen])[0]
        elif atype == 4:  # IPv6
            import ipaddress
            host = str(ipaddress.IPv6Address(req[4:20]))
            port = struct.unpack('!H', req[20:22])[0]
        else:
            writer.write(b'\x05\x08\x00\x01' + b'\x00'*6)
            return

        try:
            sr, sw = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=15
            )
        except Exception as e:
            logger.debug(f"Connect failed {host}:{port}: {e}")
            writer.write(b'\x05\x05\x00\x01' + b'\x00'*6)
            await writer.drain()
            return

        writer.write(b'\x05\x00\x00\x01' + b'\x00'*6)
        await writer.drain()

        await asyncio.gather(
            pipe(reader, sw),
            pipe(sr, writer),
            return_exceptions=True
        )
        sw.close()

    except Exception as e:
        logger.debug(f"Handler error: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, '0.0.0.0', PORT)
    logger.info(f"SOCKS5 proxy listening on 0.0.0.0:{PORT}")
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
