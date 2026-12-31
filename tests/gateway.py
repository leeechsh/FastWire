"""A gateway for tests: sign-in, lookup and signaling for a few local clients.

It accepts one token and keeps no state. It is NOT a gateway to
deploy: every client with the token may reach every other one.
"""
import base64
import hashlib
import http.client
import json
import secrets
import select
import socket
import ssl
import struct
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
HEADER = struct.Struct("<IHH")
ROUTE = struct.Struct("<QQ")
ROUTED = {1, 2, 8, 13, 14}
PROBE_UDP, PROBE_TCP = range(27180, 27184), range(27180, 27182)  # fixed in the engine


def node_id(name):
    crc = (1 << 64) - 1
    for byte in name.encode("ascii"):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xD800000000000000 if crc & 1 else 0)
    return crc ^ ((1 << 64) - 1)


def certificate(directory, openssl="openssl", host="127.0.0.1"):
    key, cert = directory / "key.pem", directory / "ca.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=" + host, "-addext", "subjectAltName=IP:" + host,
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return key, cert


class Stream:
    """A TLS connection that one thread reads while others write. Python's own
    file objects lose their place when both happen at once."""

    def __init__(self, sock, timeout=60):
        self.sock, self.timeout, self.lock, self.data = sock, timeout, threading.Lock(), b""
        sock.setblocking(False)

    def more(self):
        end = time.monotonic() + self.timeout
        while time.monotonic() < end:
            with self.lock:
                try:
                    data = self.sock.recv(65536)
                    self.data += data
                    return bool(data)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
            select.select([self.sock], [], [], 1)
        return False

    def read(self, size):
        while len(self.data) < size and self.more():
            pass
        out, self.data = self.data[:size], self.data[size:]
        return out

    def readline(self, limit=65536):
        while b"\n" not in self.data and len(self.data) < limit and self.more():
            pass
        return self.read(min(self.data.find(b"\n") + 1 or len(self.data), limit))

    def write(self, data):
        view = memoryview(data)
        with self.lock:
            while view:
                try:
                    view = view[self.sock.send(view):]
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    if not select.select([], [self.sock], [], 5)[1]:
                        raise OSError("the other end does not read")


class Client:
    def __init__(self, name, stream, sock):
        self.name, self.stream, self.sock = name, stream, sock
        self.address = sock.getpeername()[0]
        self.report, self.lock = {}, threading.Lock()
        self.meets = False

    def frames(self):
        """Yield (opcode, payload) of whole messages."""
        message, kind = b"", 0
        while True:
            head = self.stream.read(2)
            if len(head) < 2:
                return
            size = head[1] & 127
            if size == 126:
                size, = struct.unpack("!H", self.stream.read(2))
            elif size == 127:
                size, = struct.unpack("!Q", self.stream.read(8))
            if not head[1] & 128 or size > 1 << 20:
                return
            mask = self.stream.read(4)
            data = self.stream.read(size)
            if len(data) < size:
                return
            data = (int.from_bytes(data, "big") ^
                    int.from_bytes((mask * (size // 4 + 1))[:size], "big")).to_bytes(size, "big")
            code = head[0] & 15
            if code >= 8:
                yield code, data
                continue
            kind, message = code or kind, message + data
            if head[0] & 128:
                yield kind, message
                message = b""

    def raw(self, code, data):
        size = len(data)
        prefix = bytes([size]) if size < 126 else struct.pack("!BH", 126, size) \
            if size < 65536 else struct.pack("!BQ", 127, size)
        with self.lock:
            self.stream.write(bytes([128 | code]) + prefix + data)

    def send(self, main, sub, body):
        if not isinstance(body, bytes):
            body = json.dumps(body, separators=(",", ":")).encode()
        self.raw(2, HEADER.pack(len(body), main, sub) + body)


class Probes:
    """Tell a client the address its packet came from, as a NAT would show it.
    The ports in `mute` never answer, as if a firewall dropped what goes there."""

    def __init__(self, host="127.0.0.1", udp=True, mute=()):
        self.kept = []
        for port in PROBE_UDP if udp else ():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((host, port))
            if port in mute:
                self.kept.append(s)
                continue
            threading.Thread(target=self.udp, args=(s,), daemon=True).start()
        for port in PROBE_TCP:
            s = socket.create_server((host, port))
            if port in mute:
                self.kept.append(s)
                continue
            threading.Thread(target=self.tcp, args=(s,), daemon=True).start()

    @staticmethod
    def udp(s):
        while True:
            data, source = s.recvfrom(2048)
            if len(data) >= HEADER.size and HEADER.unpack_from(data)[1:] == (2, 0):
                body = json.dumps({"IP": source[0], "port": source[1],
                                   "serverMonoMs": time.monotonic_ns() // 1000000 + 1}).encode()
                s.sendto(HEADER.pack(len(body), 2, 0) + body, source)

    @staticmethod
    def tcp(s):
        def answer(c, source):
            with c:
                try:
                    c.settimeout(5)
                    if c.recv(2048):
                        c.sendall(json.dumps({"ip": source[0], "port": source[1]}).encode() + b"\n")
                        c.recv(1)
                except OSError:
                    pass
        while True:
            threading.Thread(target=answer, args=s.accept(), daemon=True).start()


class Gateway:
    """Answers on `host` until stop(). `online` holds the signed-in clients.

    edit(sub, body) may change a punch message, like a peer or a network that
    differs from this computer. None drops it. sub is 1 for what the end that
    leads says, and 2 for the answer. knows_meetings: False for an old gateway.

    versions: what to add to the session version that each of the two ends names.
    sites: relay sites (relay_site.py) for everybody, or nobody if permits is
    False. lifetime: of a permit, in seconds. renewed counts the later ones.

    udp: False drops what the ends tell each other for a punch over UDP, so that
    none succeeds. apart: the ends cannot share a network, although they have the
    same address here. over_tcp counts the rendezvous for TCP.

    keys: device keys to tell instead of what a client announced, by its name.

    A rendezvous is described in docs/rendezvous.zh-CN.md. meetings counts them."""

    HOLD, LIFETIME, RECENT = 15, 30, 60

    def __init__(self, key, cert, token, port=0, host="127.0.0.1"):
        self.token, self.online, self.signed_in = token, {}, 0
        self.knows_meetings, self.meetings, self.asked = True, 0, 0
        self.last, self.live, self.held, self.left, self.wants_tcp = time.time_ns(), {}, {}, {}, {}
        self.lock = threading.RLock()  # of what is about a rendezvous
        self.edit, self.keys = lambda sub, body: body, {}
        self.udp, self.apart, self.over_tcp = True, False, 0
        self.versions, self.sites, self.permits, self.lifetime, self.renewed = (0, 0), [], True, 300, 0
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        self.listener = socket.create_server((host, port))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(raw,), daemon=True).start()

    def stop(self):
        # A blocked accept() keeps a closed socket alive on Linux.
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        for client in list(self.online.values()):
            try:
                client.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def serve(self, raw):
        client = None
        try:
            raw.settimeout(60)
            with self.tls.wrap_socket(raw, server_side=True) as sock:
                client = self.sign_in(Stream(sock), sock)
                if client:
                    for code, data in client.frames():
                        if code == 9:
                            client.raw(10, data)
                        elif code == 2:
                            self.message(client, data)
        except (OSError, ValueError, KeyError, struct.error):
            pass  # a bad or closed connection ends here; the test sees the client go offline
        finally:
            if client:
                self.leave(client)

    def sign_in(self, stream, sock):
        method, path, _ = stream.readline(8192).decode("ascii").split()
        url = urlsplit(path)
        query = parse_qs(url.query)
        headers = http.client.parse_headers(stream)
        name = query.get("node", [""])[0]
        if (method, url.path) != ("GET", "/api/v1/login") or query.get("token") != [str(self.token)] or not name:
            stream.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return None
        digest = hashlib.sha1((headers["Sec-WebSocket-Key"] + GUID).encode("ascii")).digest()
        stream.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + base64.b64encode(digest) + b"\r\n\r\n")
        client = Client(name, stream, sock)
        client.meets = self.knows_meetings and query.get("rendezvous") == ["1"]
        with self.lock:
            old = self.online.get(name)
            if old:
                self.leave(old)
            self.online[name] = client
        client.send(0, 0, {"protocol": "fastp2p2", "token": self.token, "error": 0,
                           **({"rendezvous": 1} if client.meets else {})})
        return client

    def leave(self, client):
        with self.lock:
            if self.online.get(client.name) is client:
                del self.online[client.name]
                self.left[client.name] = time.monotonic()
            for asker, peer in list(self.held):
                if asker is client:
                    self.held.pop((asker, peer)).cancel()
            for number, (ends, asked, _, tcp) in list(self.live.items()):
                if client in ends:
                    del self.live[number]
                    other = ends[1 - ends.index(client)]
                    if other in asked:
                        self.hold(other, client.name, tcp)

    def hold(self, client, peer, tcp):
        self.wants_tcp[client, peer] = tcp
        if (client, peer) not in self.held:
            def give_up():
                with self.lock:
                    if self.held.pop((client, peer), None):
                        self.tell(client, 3, {"peer": peer, "reason": "offline"})
            self.held[client, peer] = threading.Timer(self.HOLD, give_up)
            self.held[client, peer].daemon = True
            self.held[client, peer].start()

    @staticmethod
    def tell(client, sub, body):
        try:
            client.send(8, sub, body)
        except (OSError, ValueError):
            pass  # its own thread notices

    def about(self, client):
        address = client.address
        lan = {"lanIP": address} if address == "127.0.0.1" else \
            {k: client.report[k] for k in ("lanIP", "lanIPList") if client.report.get(k)}
        return {"peerNode": client.name, "families": 1, "hasIPv4": 1, "IPv4": address,
                **lan, "online": 1,
                **({"udpBlocked": 1} if client.report.get("udpBlocked") else {})}

    def ask(self, client, name, seen=0, tcp=False):
        with self.lock:
            peer = self.online.get(name)
            if not peer or not peer.report:
                if peer or time.monotonic() - self.left.get(name, -self.RECENT) < self.RECENT:
                    self.hold(client, name, tcp)
                else:
                    self.tell(client, 3, {"peer": name, "reason": "offline"})
                return
            if not peer.meets or not peer.report.get("deviceKey"):
                self.tell(client, 3, {"peer": name, "reason": "version"})
                return
            for number, (ends, asked, until, _) in list(self.live.items()):
                if set(ends) == {client, peer}:
                    if number > seen and time.monotonic() < until:
                        asked.add(client)
                        return
                    del self.live[number]
            self.last += 1
            self.meetings += 1
            self.live[self.last] = (client, peer), {client}, time.monotonic() + self.LIFETIME, tcp
            secret = secrets.token_hex(32)
            # Inside a network that they may share, UDP may work all the same.
            tcp = tcp or (self.apart or client.address != peer.address) and any(c.report.get("udpBlocked") for c in (client, peer))
            self.over_tcp += tcp
            for to, other in ((peer, client), (client, peer)):
                self.tell(to, 1, {"id": self.last, "peer": other.name, "primary": to is client,
                                  "key": self.keys.get(other.name, other.report.get("deviceKey")),
                                  "secret": secret, "about": self.about(other),
                                  **({"tcp": True} if tcp else {}), **self.relay(to, other)})

    def relay(self, client, peer):
        """The permits for one of two devices, if they may use a site."""
        keys = [c.report.get("deviceKey") for c in (client, peer)]
        return {"relay": {"seconds": self.lifetime,
                          "sites": [{"url": s.url, "permit": s.permit(*keys, self.lifetime)} for s in self.sites]}} \
            if self.sites and self.permits else {}

    def renew(self, client, name):
        with self.lock:
            peer = self.online.get(name)
            if peer and peer.report:
                self.renewed += 1
                self.tell(client, 4, {"peer": name, "key": peer.report["deviceKey"], **self.relay(client, peer)})

    def offer(self, client, body):
        with self.lock:
            ends, _, _, tcp = self.live.get(body["id"], ((), None, None, False))
        if client in ends:
            sub = 1 if client is ends[0] else 2
            if "link" in body:
                body["link"]["version"] += self.versions[sub - 1]
            elif not self.udp and not tcp:
                return
            elif not {"udpPunchReady", "tcpPredictReady"} & body.keys():
                body = self.edit(sub, body)
            if body is not None:
                self.tell(ends[1 - ends.index(client)], 2, body)

    def message(self, client, data):
        size, main, sub = HEADER.unpack_from(data)
        body = data[HEADER.size:]
        if size != len(body):
            raise ValueError("frame length")
        if main == 1:
            client.send(1, 0, struct.pack("<Q", time.time_ns()))
        elif (main, sub) == (6, 0):
            client.report = json.loads(body)
            client.send(6, 7, {})
            self.signed_in += 1
            with self.lock:
                for asker, peer in list(self.held):
                    if peer == client.name:
                        self.held.pop((asker, peer)).cancel()
                        self.ask(asker, peer, tcp=self.wants_tcp[asker, peer])
        elif (main, sub) == (6, 9):
            client.report.update(json.loads(body))
        elif (main, sub) == (8, 0) and client.meets:
            self.asked += 1
            ask = json.loads(body)
            self.ask(client, ask["peer"], ask.get("seen", 0), ask.get("tcp", False))
        elif (main, sub) == (8, 2) and client.meets:
            self.offer(client, json.loads(body))
        elif (main, sub) == (8, 4) and client.meets:
            self.renew(client, json.loads(body)["peer"])
        elif (main, sub) == (7, 0):
            peer = json.loads(body)["peerNode"]
            if peer in self.online:
                client.send(7, 1, self.about(self.online[peer]))
            else:
                client.send(3, 0, {"error": 1, "detail": "peer offline", "peer": peer})
        elif main == 3 and sub in ROUTED:
            source, target = ROUTE.unpack_from(body)
            if source != node_id(client.name):
                raise ValueError("forged sender")
            if sub in (1, 2):
                changed = self.edit(sub, json.loads(body[ROUTE.size:]))
                if changed is None:
                    return
                body = body[:ROUTE.size] + json.dumps(changed, separators=(",", ":")).encode()
            for peer in list(self.online.values()):
                if node_id(peer.name) == target:
                    peer.send(3, sub, body)
        elif (main, sub) == (5, 0):
            client.send(5, 1, {"error": 1})
