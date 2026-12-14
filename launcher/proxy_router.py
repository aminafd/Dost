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
honoured (response version decides for the upstream side), an idle
upstream socket closed between requests is transparently reconnected
once, 101 Switching Protocols switches to raw relay, and ambiguous
framing falls back to close-relay. A tunnel is never reused raw
without re-auth.

Chaining (v0.3): an Upstream may carry a ``via`` upstream. The tunnel
to the final upstream is opened THROUGH ``via`` first, then the final
upstream's protocol (SOCKS5 auth / HTTP CONNECT auth) is spoken over
that tunnel, so credentials are presented at every hop. This powers
tor_then_proxy (via=Tor SOCKS5, final=custom proxy: exit IP is the
custom proxy's, ISP sees only Tor). proxy_then_tor is NOT done here --
a remote proxy cannot reach the local Tor daemon; instead Tor itself
is configured to egress through the custom proxy (see tor_manager).

Kill switch (v0.3): with kill_switch=True a health monitor watches
the first hop; while it is unreachable the forwarder answers 503 to
everything instead of failing open, and recovers automatically.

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
    via: "Upstream | None" = None  # chain: reach this upstream through via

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


def _graceful_close(sock: socket.socket, drain_timeout: float = 0.5,
                    max_drain: int = 65536) -> None:
    """Close without RST-ing away bytes we already sent.

    Windows (unlike Linux in practice) sends RST when a socket is
    closed with unread received data, and the peer then discards
    response bytes already in its receive buffer (WinError 10053/
    10054 instead of the 502/503 we just sent). So: half-close our
    write side (peer sees our bytes, then FIN), briefly drain
    whatever the peer already sent, then close."""
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    try:
        sock.settimeout(drain_timeout)
        drained = 0
        while drained < max_drain:
            chunk = sock.recv(min(4096, max_drain - drained))
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _relay(a: socket.socket, b: socket.socket,
           initial_a: bytes = b"", initial_b: bytes = b"",
           grace: float = 120.0) -> None:
    try:
        if initial_a:
            b.sendall(initial_a)
        if initial_b:
            a.sendall(initial_b)
    except OSError:
        _graceful_close(a)
        _graceful_close(b)
        return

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
            # Half-close only: dst's peer gets FIN after the bytes we
            # forwarded and can finish reading/sending. SHUT_RDWR on
            # both sockets (the old behaviour) RSTs on Windows when
            # either side has unread data, discarding in-flight bytes.
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    threads = [threading.Thread(target=pump, args=(a, b), daemon=True),
               threading.Thread(target=pump, args=(b, a), daemon=True)]
    for t in threads:
        t.start()
    # Wait for both pumps. If one side ended but the peer ignores the
    # FIN and never closes its side, force-close after a grace period
    # so the handler thread/socket do not leak forever.
    import time as _time
    deadline = None
    while any(t.is_alive() for t in threads):
        for t in threads:
            t.join(timeout=0.5)
        if deadline is None and not all(t.is_alive() for t in threads):
            deadline = _time.monotonic() + grace
        elif deadline is not None and _time.monotonic() > deadline:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            break
    for s in (a, b):
        _graceful_close(s, drain_timeout=0.2)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("SOCKS5 upstream closed during handshake")
        data += chunk
    return data


def _socks5_connect(up: Upstream, host: str, port: int,
                    sock: socket.socket | None = None) -> socket.socket:
    """SOCKS5 handshake to (host, port). With ``sock`` given, the
    handshake runs over an existing tunnel (chaining); otherwise a
    fresh TCP connection to the upstream is opened."""
    if sock is None:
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


def _http_connect(up: Upstream, host: str, port: int,
                  sock: socket.socket | None = None) -> socket.socket:
    """HTTP CONNECT to (host, port) through upstream ``up`` (auth
    injected), over a fresh connection or an existing tunnel (chain)."""
    if sock is None:
        sock = socket.create_connection((up.host, up.port), timeout=30)
    try:
        target = f"{host}:{port}"
        request = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                   + (up.auth_header() if up.username else "")
                   + "Connection: close\r\n\r\n")
        sock.sendall(request.encode("iso-8859-1"))
        buf = _Buffered(sock)
        head = buf.read_until(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0]
        if b" 200" not in status:
            raise ConnectionError(
                f"upstream CONNECT failed: {status.decode('iso-8859-1', 'replace')}")
        if buf.buf:
            # Bytes past the CONNECT head belong to the tunnel; they
            # cannot be pushed back into a raw socket. This only
            # happens if the origin spoke first, which CONNECT targets
            # (TLS etc.) do not. Fail loudly rather than lose bytes.
            raise ConnectionError("unexpected bytes after upstream CONNECT head")
    except BaseException:
        sock.close()
        raise
    sock.settimeout(None)
    return sock


def connect_through(up: Upstream, host: str, port: int) -> socket.socket:
    """Open a tunnel to (host, port) through upstream chain ``up``.

    Order: if up.via is set, first tunnel to up.host:up.port through
    via (recursively), then speak up's own protocol over that tunnel.
    Credentials are presented at every hop."""
    if up.via is not None:
        tunnel = connect_through(up.via, up.host, up.port)
        tunnel.settimeout(30)
        if up.scheme == "socks5":
            return _socks5_connect(up, host, port, sock=tunnel)
        return _http_connect(up, host, port, sock=tunnel)
    if up.scheme == "socks5":
        return _socks5_connect(up, host, port)
    return _http_connect(up, host, port)


def first_hop(up: Upstream) -> Upstream:
    """The hop we connect to directly (health-check target)."""
    while up.via is not None:
        up = up.via
    return up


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

    def graceful_close(self) -> None:
        _graceful_close(self.sock)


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


SPLIT_ROUTES = ("direct", "tor", "proxy")


def split_route_for(host: str, rules: list[dict] | None) -> str | None:
    """First matching split rule's route for a hostname, or None.
    Pattern forms match URL routing: example.com (host+subdomains),
    *.example.com (subdomains only), substring."""
    host = (host or "").lower().strip("[]")
    for rule in rules or []:
        pattern = (rule.get("pattern") or "").strip().lower()
        route = rule.get("route")
        if not pattern or route not in SPLIT_ROUTES:
            continue
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]) and host != pattern[2:]:
                return route
        elif "." in pattern:
            if host == pattern or host.endswith("." + pattern):
                return route
        elif pattern in host:
            return route
    return None


class ProxyForwarder:
    def __init__(self, upstream: Upstream | None, listen_port: int = 0,
                 kill_switch: bool = False, health_interval: float = 15.0,
                 split_rules: list[dict] | None = None,
                 split_routes: dict | None = None):
        # upstream=None means the default route is direct (split
        # tunneling on a proxy_mode=none profile). split_routes maps
        # route name -> Upstream or None (direct); only consulted
        # when split_rules is non-empty (feature gated by caller).
        self.upstream = upstream
        self.split_rules = list(split_rules or [])
        self.split_routes = dict(split_routes or {})
        self.kill_switch = kill_switch
        self.health_interval = health_interval
        # Kill-switch state: while blocked, every request gets 503
        # instead of any chance of failing open. Set by the health
        # monitor (or directly in tests / by the launcher).
        self.blocked = False
        self.block_reason = ""
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", listen_port))
        self.port = self._server.getsockname()[1]
        self._running = False

    def start(self) -> None:
        self._server.listen(64)
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        if self.kill_switch:
            threading.Thread(target=self._health_loop, daemon=True).start()

    def stop(self) -> None:
        self._running = False
        try:
            self._server.close()
        except OSError:
            pass

    def set_blocked(self, blocked: bool, reason: str = "") -> None:
        self.blocked = blocked
        self.block_reason = reason if blocked else ""

    def upstream_reachable(self, timeout: float = 3.0) -> bool:
        if self.upstream is None:
            return True  # default route direct: nothing to drop
        hop = first_hop(self.upstream)
        try:
            with socket.create_connection((hop.host, hop.port), timeout=timeout):
                return True
        except OSError:
            return False

    def check_health_once(self) -> bool:
        """One kill-switch health probe; updates blocked state."""
        ok = self.upstream_reachable()
        if ok and self.blocked:
            self.set_blocked(False)
        elif not ok and not self.blocked:
            hop = first_hop(self.upstream)  # not None: reachable() True otherwise
            self.set_blocked(
                True, f"upstream {hop.host}:{hop.port} unreachable; "
                      "kill switch blocking outbound requests")
        return ok

    def _health_loop(self) -> None:
        import time as _time
        while self._running:
            _time.sleep(self.health_interval)
            if self._running:
                self.check_health_once()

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
        remote_upstream = None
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
                upstream = self._upstream_for(method, target, headers)
                if self.kill_switch and self.blocked and upstream is not None:
                    # Proxied route while upstream is down: 503, never
                    # fail open. Explicit direct split routes still go
                    # direct -- the user chose that per site. Head was
                    # already read, so Windows will not RST the 503.
                    client.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                if remote is not None and remote_upstream is not upstream:
                    remote.close()
                    remote = None
                if method.upper() == "CONNECT":
                    self._handle_connect(client, target, version, headers,
                                         upstream)
                    return
                keep, remote = self._handle_http(
                    client, remote, method, target, version, headers,
                    upstream)
                remote_upstream = upstream if remote is not None else None
                if not keep:
                    return
        except (OSError, ValueError, ConnectionError):
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                               b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            # Graceful: a plain close with unread client bytes (e.g.
            # request body after a 502, pipelined request after a
            # Connection: close response) RSTs on Windows and can
            # discard the response we just sent.
            client.graceful_close()
            if remote is not None:
                remote.close()

    def _upstream_for(self, method, target, headers):
        """Upstream for this request: split rule by hostname when
        split tunneling is active, else the profile default."""
        if not self.split_rules:
            return self.upstream
        if method.upper() == "CONNECT":
            host = target.rpartition(":")[0]
        else:
            host = urlsplit(target).hostname or ""
            if not host:
                host = (_header_values(headers, "host") or [""])[0]
                host = host.rpartition(":")[0] if ":" in host else host
        route = split_route_for(host, self.split_rules)
        if route is None:
            return self.upstream
        return self.split_routes.get(route, self.upstream)

    def _open_upstream(self, upstream: Upstream) -> _Buffered:
        sock = socket.create_connection(
            (upstream.host, upstream.port), timeout=30)
        sock.settimeout(None)
        return _Buffered(sock)

    def _tunnel(self, upstream, host: str, port: int) -> socket.socket:
        if upstream is None:  # direct split route
            sock = socket.create_connection((host, port), timeout=30)
            sock.settimeout(None)
            return sock
        return connect_through(upstream, host, port)

    def _handle_connect(self, client: _Buffered, target, version, headers,
                        upstream) -> None:
        host, _, port = target.rpartition(":")
        # Chain-aware tunnel (single hop included): credentials are
        # presented at every hop by connect_through.
        remote_sock = self._tunnel(upstream, host.strip("[]"), int(port))
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        _relay(client.sock, remote_sock, initial_a=bytes(client.buf))

    def _read_body_raw(self, client: _Buffered, kind: str,
                       length: int) -> bytes | None:
        """Buffer a framed request body so the request is replayable
        (needed for the idle-socket reconnect retry). Returns None if
        too large to buffer safely; caller then streams (no retry)."""
        if kind == "none":
            return b""
        if kind == "length":
            if length > 8 * 1024 * 1024:
                return None
            return client.read_exact(length)
        if kind == "chunked":
            out = bytearray()
            while True:
                line = client.read_line()
                out += line
                try:
                    size = int(line.strip().split(b";", 1)[0], 16)
                except ValueError:
                    raise ConnectionError("bad chunk size") from None
                if size == 0:
                    while True:
                        trailer = client.read_line()
                        out += trailer
                        if trailer == b"\r\n":
                            return bytes(out)
                out += client.read_exact(size + 2)
                if len(out) > 64 * 1024 * 1024:
                    raise ConnectionError("request body too large to buffer")
        return None

    def _handle_http(self, client: _Buffered, remote: _Buffered | None,
                     method, target, version, headers,
                     upstream) -> tuple[bool, _Buffered | None]:
        """Forward one plain-HTTP request; return (keep_client_alive, remote).

        Auth is re-injected on every request, including keep-alive
        reuses; a tunnel is never reused raw without re-auth. If a
        REUSED upstream socket turns out to have been closed while
        idle (no response bytes received), reconnect and replay the
        request exactly once.
        """
        kind, length = _framing(headers)
        client_close = _wants_close(headers, version)
        ambiguous = kind == "ambiguous"
        upgrade = bool(_header_values(headers, "upgrade"))

        # Direct-to-origin mode: SOCKS5 final hop, or any chain. The
        # tunnel goes to the origin; request is sent in origin-form.
        # Plain single HTTP upstream keeps the keep-alive proxy path.
        direct = (upstream is None or upstream.scheme == "socks5"
                  or upstream.via is not None)
        if direct:
            parts = urlsplit(target)
            host = parts.hostname or ""
            port = parts.port or 80
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            request_line = f"{method} {path} {version}"
            extra = ""
        else:
            request_line = f"{method} {target} {version}"
            extra = upstream.auth_header() if upstream.username else ""

        kept = [(k, v) for k, v in headers
                if (k.lower() not in _HOP
                    and k.lower() not in ("content-length", "transfer-encoding"))
                or (upgrade and k.lower() in ("upgrade", "connection"))]
        for name in ("content-length", "transfer-encoding"):
            for value in _header_values(headers, name):
                kept.append((name.title(), value))
        close_upstream = ambiguous or client_close
        if upgrade:
            conn_line = ""  # client's Connection: Upgrade already kept
        else:
            conn_line = f"Connection: {'close' if close_upstream else 'keep-alive'}\r\n"
        request_head = (request_line + "\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in kept) + extra
                        + conn_line + "\r\n").encode("iso-8859-1")

        body = None if ambiguous else self._read_body_raw(client, kind, length)

        reused = remote is not None
        attempts = 2 if (reused and body is not None) else 1
        for attempt in range(attempts):
            if direct:
                remote = _Buffered(self._tunnel(upstream, host, port))
            elif remote is None:
                remote = self._open_upstream(upstream)
            try:
                remote.sendall(request_head)
                if ambiguous:
                    _relay(client.sock, remote.sock, initial_a=bytes(client.buf))
                    return False, None
                if body is not None:
                    if body:
                        remote.sendall(body)
                else:  # too large to buffer: stream, no retry possible
                    _forward_body(client, remote, kind, length)
                resp_head, status_line, resp_headers, status = self._read_response_head(remote)
            except (OSError, ConnectionError):
                # Idle keep-alive socket closed by upstream between
                # requests: no response bytes were received and the
                # request is fully replayable -> reconnect once.
                if attempt + 1 < attempts:
                    remote.close()
                    remote = None
                    continue
                raise
            break

        resp_kind, resp_length = _framing(resp_headers)
        resp_version = status_line.split(" ", 1)[0]
        no_body = (method.upper() == "HEAD" or status in (204, 304)
                   or 100 <= status < 200)
        # Response version decides upstream keep-alive (an HTTP/1.0
        # upstream omitting Connection: close still closes).
        upstream_close = (_wants_close(resp_headers, resp_version)
                          or resp_kind == "ambiguous" or direct)
        keep_alive = not (client_close or upstream_close)
        if status == 101:
            keep_alive = False
        if not no_body and resp_kind == "none" and status != 101:
            keep_alive = False  # body delimited by EOF
            upstream_close = True

        kept_resp = [(k, v) for k, v in resp_headers
                     if (k.lower() not in _HOP
                         and k.lower() not in ("content-length", "transfer-encoding"))
                     or (status == 101 and k.lower() in ("upgrade", "connection"))]
        for name in ("content-length", "transfer-encoding"):
            for value in _header_values(resp_headers, name):
                kept_resp.append((name.title(), value))
        conn_resp = "" if status == 101 else \
            f"Connection: {'keep-alive' if keep_alive else 'close'}\r\n"
        out_head = (status_line + "\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in kept_resp)
                    + conn_resp + "\r\n")
        client.sendall(out_head.encode("iso-8859-1"))

        if status == 101:
            # WebSocket etc.: raw relay from here, buffered bytes first.
            _relay(client.sock, remote.sock,
                   initial_a=bytes(client.buf), initial_b=bytes(remote.buf))
            return False, None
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

        if upstream_close:
            remote.close()
            remote = None
        return keep_alive, remote

    @staticmethod
    def _read_response_head(remote: _Buffered):
        while True:  # skip 1xx interim heads (except 101)
            resp_head = remote.read_until(b"\r\n\r\n")
            if not resp_head or b"\r\n\r\n" not in resp_head:
                raise ConnectionError("upstream closed without a response")
            status_line, resp_headers = _parse_head(resp_head[:-4])
            status = int(status_line.split(" ")[1])
            if 100 <= status < 200 and status != 101:
                continue
            return resp_head, status_line, resp_headers, status
