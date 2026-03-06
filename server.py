import asyncio
import logging
import os
import sys
import base64

logging.basicConfig(level=logging.INFO, format='%(levelname)s:%(name)s:%(message)s', stream=sys.stdout)
logger = logging.getLogger(__name__)

PORT = int(os.environ.get('PORT', 8080))
AUTH_USER = os.environ.get('PROXY_USER', 'prism')
AUTH_PASS = os.environ.get('PROXY_PASS', 'prism2026')

logger.info(f"HTTP CONNECT proxy port={PORT} user={AUTH_USER}")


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


async def handle(reader, writer):
    addr = writer.get_extra_info('peername')
    try:
        # Read HTTP request
        request = b''
        while b'\r\n\r\n' not in request:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=30)
            if not chunk:
                return
            request += chunk

        first_line = request.split(b'\r\n')[0].decode('utf-8', errors='replace')
        headers = {}
        for line in request.split(b'\r\n')[1:]:
            if b':' in line:
                k, v = line.split(b':', 1)
                headers[k.strip().lower().decode()] = v.strip().decode()

        # Check auth
        auth_header = headers.get('proxy-authorization', '')
        if auth_header.startswith('Basic '):
            try:
                decoded = base64.b64decode(auth_header[6:]).decode()
                u, p = decoded.split(':', 1)
                if u != AUTH_USER or p != AUTH_PASS:
                    writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="proxy"\r\n\r\n')
                    await writer.drain()
                    return
            except Exception:
                writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="proxy"\r\n\r\n')
                await writer.drain()
                return
        else:
            writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="proxy"\r\n\r\n')
            await writer.drain()
            return

        # Parse CONNECT request
        parts = first_line.split()
        if len(parts) < 2:
            writer.write(b'HTTP/1.1 400 Bad Request\r\n\r\n')
            await writer.drain()
            return

        method = parts[0]
        target = parts[1]

        if method == 'CONNECT':
            host, port_str = target.rsplit(':', 1)
            port = int(port_str)
            logger.info(f"CONNECT {host}:{port} from {addr}")

            try:
                sr, sw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=30)
            except Exception as e:
                logger.warning(f"Failed {host}:{port}: {e}")
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                await writer.drain()
                return

            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()
            logger.info(f"Tunnel: {addr} <-> {host}:{port}")

            await asyncio.gather(pipe(reader, sw), pipe(sr, writer), return_exceptions=True)
            sw.close()

        elif method in ('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'):
            # Plain HTTP proxy
            from urllib.parse import urlparse
            parsed = urlparse(target if target.startswith('http') else f'http://{target}')
            host = parsed.hostname
            port = parsed.port or 80
            path = parsed.path or '/'
            if parsed.query:
                path += '?' + parsed.query

            try:
                sr, sw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=30)
            except Exception as e:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                await writer.drain()
                return

            # Forward request
            new_req = f'{method} {path} HTTP/1.1\r\n'.encode()
            for line in request.split(b'\r\n')[1:]:
                if line.lower().startswith(b'proxy-'):
                    continue
                new_req += line + b'\r\n'
            sw.write(new_req)
            await sw.drain()

            await asyncio.gather(pipe(sr, writer), return_exceptions=True)
            sw.close()
        else:
            writer.write(b'HTTP/1.1 405 Method Not Allowed\r\n\r\n')
            await writer.drain()

    except asyncio.TimeoutError:
        logger.warning(f"Timeout {addr}")
    except Exception as e:
        logger.error(f"Error {addr}: {e}")
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, '0.0.0.0', PORT)
    logger.info(f"HTTP CONNECT proxy listening on 0.0.0.0:{PORT}")
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
