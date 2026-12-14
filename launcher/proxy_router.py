"""Local proxy forwarder that injects upstream credentials silently.

Firefox shows a username/password dialog for authenticated proxies. This
forwarder listens on 127.0.0.1:<port> with NO auth; the browser points at
it, and it forwards to the real upstream adding credentials:

* upstream HTTP proxy  -> Proxy-Authorization: Basic ... on every request
  (including CONNECT).
* upstream SOCKS5 proxy -> RFC 1928 username/password auth during the
  SOCKS handshake; plain-HTTP requests are then sent to the origin in
  origin-form, CONNECT becomes a SOCKS CONNECT to the target.

Limitations: HTTP/1.1 only, no header rewriting beyond auth + hop-by-hop
cleanup, no caching, one thread per connection. This is a local
convenience forwarder, not a hardened proxy server. It binds loopback
only; do not expose it.
"""
from __future__ import annotations

import base64
import socket
import struct
import threading
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

_HOP = {"proxy-connection", "connection", "keep-alive", "proxy-authorization"}


@dataclass
class Upstream:
    scheme: str  # "http" or "socks5"
    host: str
    port: int
    username: str = ""
    password: str = ""

    @classmethod
    def parse(cls, url: str) -> "Upstream":
        parts = urlsplit(url if "://" in url else f"http://{url}")
        scheme = parts.scheme.lower()
        if scheme not in ("http", "socks5", "socks5h"):
            raise ValueError(f"unsupported upstream scheme: {scheme!r} (http or socks5)")
        if not parts.hostname or not parts.port:
            raise ValueError("upstream must look like http://user:pass@host:port")
        return cls("socks5" if scheme.startswith("socks") else "http",
                   parts.hostname, parts.port,
                   unquote(parts.username or ""), unquote(parts.password or ""))

    def auth_header(self) -> str:
        token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
        return f"Proxy-Authorization: Basic {token}\r\n"


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 65536) -> bytes:
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _relay(a: socket.socket, b: socket.socket) -> None:
    def pump(src, dst):
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    threads = [threading.Thread(target=pump, args=(a, b), daemon=True),
               threading.Thread(target=pump, args=(b, a), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("SOCKS5 upstream closed during handshake")
        data += chunk
    return data


def _socks5_connect(up: Upstream, host: str, port: int) -> socket.socket:
    sock = socket.create_connection((up.host, up.port), timeout=30)
    try:
        methods = b"\x00\x02" if up.username else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise ConnectionError("SOCKS5 upstream rejected auth methods")
        if method == 0x02:
            user, pw = up.username.encode(), up.password.encode()
            if len(user) > 255 or len(pw) > 255:
                raise ConnectionError("SOCKS5 credentials too long")
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
            if _recv_exact(sock, 2)[1] != 0:
                raise ConnectionError("SOCKS5 upstream auth failed")
        host_b = host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", port))
        reply = _recv_exact(sock, 4)
        if reply[1] != 0:
            raise ConnectionError(f"SOCKS5 connect failed (code {reply[1]})")
        atyp = reply[3]
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)
        else:
            raise ConnectionError(f"SOCKS5 connect failed (bad address type {atyp})")
    except BaseException:
        sock.close()
        raise
    # Handshake done: relay must not inherit the 30s handshake timeout,
    # or idle CONNECT tunnels (WebSockets/SSE) get dropped.
    sock.settimeout(None)
    return sock


class ProxyForwarder:
    def __init__(self, upstream: Upstream, listen_port: int = 0):
        self.upstream = upstream
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", listen_port))
        self.port = self._server.getsockname()[1]
        self._running = False

    def start(self) -> None:
        self._server.listen(64)
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self) -> None:
        self._running = False
        try:
            self._server.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while self._running:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            head = _recv_until(client, b"\r\n\r\n")
            if not head:
                client.close()
                return
            header, _, rest = head.partition(b"\r\n\r\n")
            lines = header.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
            headers = [ln for ln in lines[1:]
                       if ln.split(":", 1)[0].strip().lower() not in _HOP]
            if method.upper() == "CONNECT":
                self._handle_connect(client, target, version, headers)
            else:
                self._handle_http(client, method, target, version, headers, rest)
        except (OSError, ValueError, ConnectionError):
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            client.close()

    def _handle_connect(self, client, target, version, headers) -> None:
        host, _, port = target.rpartition(":")
        if self.upstream.scheme == "socks5":
            remote = _socks5_connect(self.upstream, host, int(port))
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            remote = socket.create_connection((self.upstream.host, self.upstream.port), timeout=30)
            request = (f"CONNECT {target} {version}\r\n"
                       + "".join(h + "\r\n" for h in headers)
                       + (self.upstream.auth_header() if self.upstream.username else "")
                       + "Connection: close\r\n\r\n")
            remote.sendall(request.encode("iso-8859-1"))
            response = _recv_until(remote, b"\r\n\r\n")
            client.sendall(response)
            if b" 200" not in response.split(b"\r\n", 1)[0]:
                remote.close(); client.close(); return
            remote.settimeout(None)
        _relay(client, remote)

    def _handle_http(self, client, method, target, version, headers, rest) -> None:
        if self.upstream.scheme == "socks5":
            parts = urlsplit(target)
            host = parts.hostname or ""
            port = parts.port or 80
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            remote = _socks5_connect(self.upstream, host, port)
            request_line = f"{method} {path} {version}\r\n"
            extra = ""
        else:
            remote = socket.create_connection((self.upstream.host, self.upstream.port), timeout=30)
            request_line = f"{method} {target} {version}\r\n"
            extra = self.upstream.auth_header() if self.upstream.username else ""
        # One request per connection: we strip hop-by-hop headers and then
        # relay raw bytes, so keep-alive reuse would bypass auth injection
        # and can hang waiting for EOF. Force close on both hops.
        request = (request_line + "".join(h + "\r\n" for h in headers) + extra
                   + "Connection: close\r\n\r\n")
        remote.sendall(request.encode("iso-8859-1") + rest)
        remote.settimeout(None)
        _relay(client, remote)
