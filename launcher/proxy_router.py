"""Local proxy forwarder that injects upstream credentials silently.

Firefox shows a username/password dialog for authenticated proxies. This
forwarder listens on 127.0.0.1:<port> with NO auth; the browser points at
it, and it forwards to the real upstream adding credentials:

* upstream HTTP proxy  -> Proxy-Authorization: Basic ... on every request
  (including CONNECT).
* upstream SOCKS5 proxy -> RFC 1928 username/password auth during the
  SOCKS handshake; plain-HTTP requests are then sent to the origin in
  origin-form, CONNECT becomes a SOCKS CONNECT to the target.

HTTP/1.1 keep-alive: requests are parsed/framed one by one on a
persistent connection (Content-Length + chunked bodies), auth is
re-injected on every request, Connection: close from either side is
honoured, and ambiguous framing falls back to close-relay. A tunnel is
never reused raw without re-auth.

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
from urllib.parse import quote, unquote, urlsplit

_HOP = {"proxy-connection", "connection", "keep-alive", "proxy-authorization",
        "te", "trailer", "transfer-encoding", "upgrade"}
_MAX_HEAD = 65536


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

    def to_url(self, include_credentials: bool = True) -> str:
        auth = ""
        if include_credentials and self.username:
            auth = f"{quote(self.username, safe='')}:{quote(self.password, safe='')}@"
        host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{self.scheme}://{auth}{host}:{self.port}"


def parse_proxy_input(text: str, default_scheme: str = "http") -> Upstream:
    """Parse the proxy formats users actually paste (shared CLI + GUI):
    scheme://user:pass@host:port, host:port:user:pass (password may
    contain ':'), user:pass@host:port, host:port."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("empty proxy")
    if "://" in raw:
        return Upstream.parse(raw)
    parts = raw.split(":")
    # host:port:user:pass wins over user:pass@host detection when the
    # second field is a port (passwords may contain "@").
    if "@" in raw and not (len(parts) >= 4 and parts[1].isdigit()):
        return Upstream.parse(f"{default_scheme}://{raw}")
    if len(parts) == 2:
        host, port = parts
        user = password = ""
    elif len(parts) >= 4:
        host, port, user = parts[0], parts[1], parts[2]
        password = ":".join(parts[3:])
    else:
        raise ValueError("proxy must be host:port, host:port:user:pass, "
                         "user:pass@host:port, or scheme://user:pass@host:port")
    try:
        port_i = int(port)
    except ValueError:
        raise ValueError(f"proxy port is not a number: {port!r}") from None
    if not host or not (0 < port_i < 65536):
        raise ValueError("proxy host/port invalid")
    return Upstream(default_scheme, host, port_i, user, password)


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 65536) -> bytes:
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _relay(a: socket.socket, b: socket.socket,
           initial_a: bytes = b"", initial_b: bytes = b"") -> None:
    if initial_a:
        b.sendall(initial_a)
    if initial_b:
        a.sendall(initial_b)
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


class _Buffered:
    """Socket wrapper with a read buffer so head/body framing never loses
    bytes that arrived in the same TCP segment."""

    def __init__(self, sock: socket.socket, initial: bytes = b""):
        self.sock = sock
        self.buf = bytearray(initial)

    def read_until(self, marker: bytes, limit: int = _MAX_HEAD) -> bytes:
        while marker not in self.buf:
            if len(self.buf) > limit:
                raise ConnectionError("header block too large")
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        idx = self.buf.find(marker)
        if idx == -1:
            out = bytes(self.buf)
            self.buf.clear()
            return out
        end = idx + len(marker)
        out = bytes(self.buf[:end])
        del self.buf[:end]
        return out

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(min(65536, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("connection closed mid-body")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_line(self, limit: int = 8192) -> bytes:
        return self.read_until(b"\r\n", limit)

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _parse_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = head.decode("iso-8859-1").split("\r\n")
    headers = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ":" not in ln:
            raise ConnectionError(f"malformed header line: {ln!r}")
        name, value = ln.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return lines[0], headers


def _header_values(headers, name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name]


def _wants_close(headers, version: str) -> bool:
    tokens = ",".join(_header_values(headers, "connection")).lower()
    if "close" in tokens:
        return True
    return version.upper() == "HTTP/1.0" and "keep-alive" not in tokens


def _framing(headers) -> tuple[str, int]:
    """Return (kind, length): kind in none|length|chunked|ambiguous."""
    te = ",".join(_header_values(headers, "transfer-encoding")).lower()
    lengths = _header_values(headers, "content-length")
    if te and lengths:
        return "ambiguous", 0
    if "chunked" in te:
        return "chunked", 0
    if lengths:
        values = {v.strip() for v in lengths}
        if len(values) != 1:
            return "ambiguous", 0
        try:
            n = int(values.pop())
        except ValueError:
            return "ambiguous", 0
        return ("length", n) if n >= 0 else ("ambiguous", 0)
    return "none", 0


def _forward_body(src: _Buffered, dst: _Buffered, kind: str, length: int) -> None:
    if kind == "length":
        remaining = length
        while remaining:
            chunk = src.read_exact(min(65536, remaining))
            dst.sendall(chunk)
            remaining -= len(chunk)
    elif kind == "chunked":
        while True:
            line = src.read_line()
            dst.sendall(line)
            try:
                size = int(line.strip().split(b";", 1)[0], 16)
            except ValueError:
                raise ConnectionError("bad chunk size") from None
            if size == 0:
                while True:  # trailers until blank line
                    trailer = src.read_line()
                    dst.sendall(trailer)
                    if trailer == b"\r\n":
                        return
            dst.sendall(src.read_exact(size + 2))  # data + CRLF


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

    def _handle(self, client_sock: socket.socket) -> None:
        client = _Buffered(client_sock)
        remote: _Buffered | None = None  # reused upstream (HTTP proxy only)
        try:
            while True:
                head = client.read_until(b"\r\n\r\n")
                if not head:
                    return
                if b"\r\n\r\n" not in head:
                    raise ConnectionError("incomplete request head")
                request_line, headers = _parse_head(head[:-4])
                parts = request_line.split(" ", 2)
                if len(parts) != 3:
                    raise ConnectionError("malformed request line")
                method, target, version = parts
                if method.upper() == "CONNECT":
                    self._handle_connect(client, target, version, headers)
                    return
                keep, remote = self._handle_http(
                    client, remote, method, target, version, headers)
                if not keep:
                    return
        except (OSError, ValueError, ConnectionError):
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                               b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            client.close()
            if remote is not None:
                remote.close()

    def _open_upstream(self) -> _Buffered:
        sock = socket.create_connection(
            (self.upstream.host, self.upstream.port), timeout=30)
        sock.settimeout(None)
        return _Buffered(sock)

    def _handle_connect(self, client: _Buffered, target, version, headers) -> None:
        host, _, port = target.rpartition(":")
        if self.upstream.scheme == "socks5":
            remote_sock = _socks5_connect(self.upstream, host, int(port))
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _relay(client.sock, remote_sock, initial_a=bytes(client.buf))
        else:
            remote_sock = socket.create_connection(
                (self.upstream.host, self.upstream.port), timeout=30)
            kept = [(k, v) for k, v in headers if k.lower() not in _HOP]
            request = (f"CONNECT {target} {version}\r\n"
                       + "".join(f"{k}: {v}\r\n" for k, v in kept)
                       + (self.upstream.auth_header() if self.upstream.username else "")
                       + "Connection: close\r\n\r\n")
            remote_sock.sendall(request.encode("iso-8859-1"))
            remote = _Buffered(remote_sock)
            response = remote.read_until(b"\r\n\r\n")
            client.sendall(response)
            if b" 200" not in response.split(b"\r\n", 1)[0]:
                remote.close()
                return
            remote_sock.settimeout(None)
            _relay(client.sock, remote_sock,
                   initial_a=bytes(client.buf), initial_b=bytes(remote.buf))

    def _handle_http(self, client: _Buffered, remote: _Buffered | None,
                     method, target, version, headers) -> tuple[bool, _Buffered | None]:
        """Forward one plain-HTTP request; return (keep_client_alive, remote).

        Auth is re-injected on every request, including keep-alive reuses;
        a tunnel is never reused raw without re-auth.
        """
        kind, length = _framing(headers)
        client_close = _wants_close(headers, version)
        ambiguous = kind == "ambiguous"

        if self.upstream.scheme == "socks5":
            parts = urlsplit(target)
            host = parts.hostname or ""
            port = parts.port or 80
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            remote = _Buffered(_socks5_connect(self.upstream, host, port))
            request_line = f"{method} {path} {version}"
            extra = ""
            upstream_reuse = False  # fresh SOCKS conn per request
        else:
            if remote is None:
                remote = self._open_upstream()
            request_line = f"{method} {target} {version}"
            extra = self.upstream.auth_header() if self.upstream.username else ""
            upstream_reuse = True

        kept = [(k, v) for k, v in headers if k.lower() not in _HOP]
        for name in ("content-length", "transfer-encoding"):
            for value in _header_values(headers, name):
                kept.append((name.title(), value))
        close_upstream = ambiguous or client_close
        request = (request_line + "\r\n"
                   + "".join(f"{k}: {v}\r\n" for k, v in kept) + extra
                   + f"Connection: {'close' if close_upstream else 'keep-alive'}\r\n\r\n")
        remote.sendall(request.encode("iso-8859-1"))

        if ambiguous:
            # Cannot frame the body safely: relay raw until EOF, then
            # close both sides. Auth was injected for this request; the
            # tunnel is never reused.
            _relay(client.sock, remote.sock, initial_a=bytes(client.buf))
            return False, None

        _forward_body(client, remote, kind, length)

        while True:  # skip 1xx interim heads (except 101)
            resp_head = remote.read_until(b"\r\n\r\n")
            if not resp_head or b"\r\n\r\n" not in resp_head:
                raise ConnectionError("upstream closed without a response")
            status_line, resp_headers = _parse_head(resp_head[:-4])
            status = int(status_line.split(" ")[1])
            if 100 <= status < 200 and status != 101:
                continue
            break

        resp_kind, resp_length = _framing(resp_headers)
        no_body = (method.upper() == "HEAD" or status in (204, 304)
                   or 100 <= status < 200)
        upstream_close = _wants_close(resp_headers, version) or resp_kind == "ambiguous"
        keep_alive = not (client_close or upstream_close)
        if not no_body and resp_kind == "none":
            keep_alive = False  # body delimited by EOF
            upstream_close = True

        kept_resp = [(k, v) for k, v in resp_headers if k.lower() not in _HOP]
        for name in ("content-length", "transfer-encoding"):
            for value in _header_values(resp_headers, name):
                kept_resp.append((name.title(), value))
        out_head = (status_line + "\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in kept_resp)
                    + f"Connection: {'keep-alive' if keep_alive else 'close'}\r\n\r\n")
        client.sendall(out_head.encode("iso-8859-1"))

        if no_body:
            pass
        elif resp_kind in ("length", "chunked"):
            _forward_body(remote, client, resp_kind, resp_length)
        else:
            if remote.buf:
                client.sendall(bytes(remote.buf))
                remote.buf.clear()
            while True:
                chunk = remote.sock.recv(65536)
                if not chunk:
                    break
                client.sendall(chunk)

        if upstream_close or not upstream_reuse:
            remote.close()
            remote = None
        return keep_alive, remote
