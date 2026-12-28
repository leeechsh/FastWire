"""A gateway for tests: sign-in, lookup and signaling for a few local clients.

It accepts one token, keeps no state and grants no relay. It is NOT a gateway to
deploy: every client with the token may reach every other one.
"""
import base64
import hashlib
import http.client
import json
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


class Client:
    def __init__(self, name, stream, sock):
        self.name, self.stream, self.sock = name, stream, sock
        self.address = sock.getpeername()[0]
        self.report, self.lock = {}, threading.Lock()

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
            self.stream.flush()

    def send(self, main, sub, body):
        if not isinstance(body, bytes):
            body = json.dumps(body, separators=(",", ":")).encode()
        self.raw(2, HEADER.pack(len(body), main, sub) + body)


class Probes:
    """Tell a client the address its packet came from, as a NAT would show it."""

    def __init__(self, host="127.0.0.1"):
        for port in PROBE_UDP:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((host, port))
            threading.Thread(target=self.udp, args=(s,), daemon=True).start()
        for port in PROBE_TCP:
            s = socket.create_server((host, port))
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
    differs from this computer. None drops it."""

    def __init__(self, key, cert, token, port=0, host="127.0.0.1"):
        self.token, self.online, self.signed_in = token, {}, 0
        self.edit = lambda sub, body: body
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
            with self.tls.wrap_socket(raw, server_side=True) as sock, sock.makefile("rwb") as stream:
                client = self.sign_in(stream, sock)
                if client:
                    for code, data in client.frames():
                        if code == 9:
                            client.raw(10, data)
                        elif code == 2:
                            self.message(client, data)
        except (OSError, ValueError, KeyError, struct.error):
            pass  # a bad or closed connection ends here; the test sees the client go offline
        finally:
            if client and self.online.get(client.name) is client:
                del self.online[client.name]

    def sign_in(self, stream, sock):
        method, path, _ = stream.readline(8192).decode("ascii").split()
        url = urlsplit(path)
        query = parse_qs(url.query)
        headers = http.client.parse_headers(stream)
        name = query.get("node", [""])[0]
        if (method, url.path) != ("GET", "/api/v1/login") or query.get("token") != [str(self.token)] or not name:
            stream.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            stream.flush()
            return None
        digest = hashlib.sha1((headers["Sec-WebSocket-Key"] + GUID).encode("ascii")).digest()
        stream.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + base64.b64encode(digest) + b"\r\n\r\n")
        stream.flush()
        client = Client(name, stream, sock)
        self.online[name] = client
        client.send(0, 0, {"protocol": "fastp2p2", "token": self.token, "error": 0})
        return client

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
        elif (main, sub) == (7, 0):
            peer = json.loads(body)["peerNode"]
            if peer in self.online:
                address = self.online[peer].address
                client.send(7, 1, {"peerNode": peer, "families": 1, "hasIPv4": 1, "IPv4": address,
                                   **({"lanIP": address} if address == "127.0.0.1" else {}), "online": 1})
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
