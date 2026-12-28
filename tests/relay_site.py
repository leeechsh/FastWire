"""A private relay site for tests, see docs/site-relay.zh-CN.md.

It checks what a real one has to check, so that a mistake of the engine shows.
Slow, and NOT a site to deploy.
"""
import base64
import hashlib
import hmac
import http.client
import os
import random
import secrets
import socket
import ssl
import struct
import threading
import time

from gateway import GUID, Client, Stream

UDP_PACKET = 1384

P = 2 ** 255 - 19
D = -121665 * pow(121666, P - 2, P) % P
LIFETIME = 300


def _add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    z, t = 2 * a[2] * b[2] % P, 2 * a[3] * b[3] * D % P
    e, f, g, h = y - x, z - t, z + t, y + x
    return e * f % P, g * h % P, f * g % P, e * h % P


def _times(n, a):
    out = 0, 1, 1, 0
    while n:
        if n & 1:
            out = _add(out, a)
        a, n = _add(a, a), n >> 1
    return out


def _point(data):
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    square = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if y >= P or (x * x - square) % P:
        raise ValueError("not a point")
    x = P - x if x & 1 != sign else x
    return x, y, 1, x * y % P


BASE = _point((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def signed(key, text, signature):
    """Ed25519 as in RFC 8032."""
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + text).digest(), "little")
    a = _times(int.from_bytes(signature[32:], "little"), BASE)
    b = _add(_point(signature[:32]), _times(k, _point(key)))
    return not (a[0] * b[2] - b[0] * a[2]) % P and not (a[1] * b[2] - b[1] * a[2]) % P


class Channel:
    def __init__(self, client, number, own, peer, until):
        self.client, self.number, self.own, self.peer, self.until = client, number, own, peer, until


class Site:
    """Open until stop(). `forwarded` counts packets, `refused` permits.

    Who signs permits is between the site and the gateway. A real one uses
    Ed25519, here both have a secret."""

    def __init__(self, key, cert, port=0, host="127.0.0.1", secret=None, udp=True):
        self.secret = secret or secrets.token_bytes(32)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        self.lock, self.pairs, self.clients = threading.RLock(), {}, []
        self.forwarded = self.refused = self.signed_in = 0
        self.listener = socket.create_server((host, port))
        self.port = self.listener.getsockname()[1]
        self.url = f"wss://{host}:{self.port}/fastpeer/"
        self.mute = set()
        self.flows, self.over_udp, self.wrong = {}, 0, None
        self.loses = self.loses_up = 0  # share of the UDP packets, and of those to the site
        self.stops, self.udp_secret = 0, secrets.token_bytes(32)
        self.udp = None
        if udp:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind((host, 0))
            threading.Thread(target=self.serve_udp, daemon=True).start()
        for target in (self.accept, self.expire):
            threading.Thread(target=target, daemon=True).start()

    def permit(self, own, peer, seconds=LIFETIME):
        """What the gateway tells the device with the key `own`."""
        body = (b"FWP1" + struct.pack("<Q", int(time.time() + seconds)) + bytes.fromhex(own) + bytes.fromhex(peer) +
                hashlib.sha256(self.url.encode()).digest())
        return (body + hmac.digest(self.secret, body, "sha512")).hex()

    def stop(self):
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        if self.udp:
            self.udp.close()
        for client in list(self.clients):
            try:
                client.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def forget_addresses(self):
        """As if every device had got another public port."""
        with self.lock:
            self.udp_secret = secrets.token_bytes(32)
            for client in self.flows.values():
                client.bound = None

    def silence(self):
        """Nothing passes on the open connections any more, as after a move to
        another network. New ones work."""
        self.mute.update(self.clients)

    def accept(self):
        while True:
            try:
                raw, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(raw,), daemon=True).start()

    def expire(self):
        while True:
            time.sleep(.1)
            with self.lock:
                for c in [c for c in self.pairs.values() if time.time() >= c.until]:
                    self.end(c)
                    self.tell(c, 5)

    def serve(self, raw):
        client, channels = None, {}
        try:
            raw.settimeout(60)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self.tls.wrap_socket(raw, server_side=True) as sock:
                stream = Stream(sock)
                method, path, _ = stream.readline(8192).decode("ascii").split()
                headers = http.client.parse_headers(stream)
                if (method, path) != ("GET", "/fastpeer/"):
                    raise ValueError("not for us")
                digest = hashlib.sha1((headers["Sec-WebSocket-Key"] + GUID).encode("ascii")).digest()
                stream.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             b"Sec-WebSocket-Accept: " + base64.b64encode(digest) + b"\r\n\r\n")
                client = Client("", stream, sock)
                self.clients.append(client)
                challenge = b"FPC1" + os.urandom(32)
                client.raw(2, challenge)
                key = None
                for code, data in client.frames():
                    while client in self.mute:
                        time.sleep(.05)
                        if sock.fileno() < 0:
                            return
                    if code == 9:
                        client.raw(10, data)
                    elif code == 2 and key is None:
                        if len(data) != 244 or data[:4] != b"FWR1":
                            raise ValueError("no proof")
                        key = data[84:116]
                        if not signed(key, b"FastWire site proof v1\0" + challenge + self.url.encode(), data[4:68]):
                            raise ValueError("another device")
                        self.signed_in += 1
                        if not self.open(client, channels, key, struct.unpack_from("<I", data, 68)[0], data[72:]):
                            raise ValueError("no permit")
                        if self.udp:
                            self.enter_udp(client)
                    elif code == 2:
                        self.message(client, channels, key, data)
        except (OSError, ValueError, KeyError, struct.error) as e:
            self.why = e
        finally:
            with self.lock:
                for c in channels.values():
                    self.end(c)
                if client:
                    self.flows.pop(getattr(client, "flow", None), None)
            if client in self.clients:
                self.clients.remove(client)

    def open(self, client, channels, key, number, permit):
        body, own, peer = permit[:108], permit[12:44], permit[44:76]
        until = struct.unpack_from("<Q", permit, 4)[0]
        good = (len(permit) == 172 and permit[:4] == b"FWP1" and own == key != peer and number and
                time.time() < until <= time.time() + LIFETIME + 60 and
                permit[76:108] == hashlib.sha256(self.url.encode()).digest() and
                hmac.compare_digest(permit[108:], hmac.digest(self.secret, body, "sha512")))
        with self.lock:
            c = channels.get(number)
            if not good:
                self.refused += 1
                if not c:
                    self.tell(Channel(client, number, own, peer, 0), 5)
                return c is not None
            if c and c.peer != peer:
                raise ValueError("a number for two peers")
            if c and self.pairs.get((own, peer)) is c:
                c.until = until
            else:
                old = self.pairs.get((own, peer))
                if old:
                    self.tell(old, 5)
                c = channels[number] = self.pairs[own, peer] = Channel(client, number, own, peer, until)
                other = self.pairs.get((peer, own))
                if other and not old:
                    self.tell(other, 3)
            self.tell(c, 3 if (peer, own) in self.pairs else 4)
            return True

    def end(self, c):
        if self.pairs.get((c.own, c.peer)) is c:
            del self.pairs[c.own, c.peer]
            other = self.pairs.get((c.peer, c.own))
            if other:
                self.tell(other, 4)

    def tell(self, c, kind):
        self.send(c.client, struct.pack("<IBI", 0, kind, c.number))

    def send(self, client, data):
        if client not in self.mute:
            try:
                client.raw(2, data)
            except (OSError, ValueError):
                pass

    def message(self, client, channels, key, data):
        number, = struct.unpack_from("<I", data)
        if not number:
            _, kind, number = struct.unpack_from("<IBI", data)
            if kind == 1:
                self.open(client, channels, key, number, data[9:])
            elif kind == 2 and len(data) == 9:
                with self.lock:
                    if number in channels:
                        self.end(channels.pop(number))
            elif kind == 7 and len(data) == 9:
                self.stops += 1
                client.seq = max(client.seq, number)
                client.bound = None
            else:
                raise ValueError("unknown control message")
            return
        if not 4 < len(data) <= 1504:
            raise ValueError("packet size")
        with self.lock:
            c = channels.get(number)
            other = self.pairs.get((c.peer, c.own)) if c and self.pairs.get((c.own, c.peer)) is c else None
        if other:
            self.forwarded += 1
            self.pass_on(other, data[4:])

    def pass_on(self, other, packet):
        client = other.client
        bound = getattr(client, "bound", None)
        if not bound or len(packet) > UDP_PACKET:
            self.send(client, struct.pack("<I", other.number) + packet)
        elif client not in self.mute:
            self.over_udp += 1
            client.sent += 1
            self.send_udp(client.flow + struct.pack("<I", other.number) + packet, bound)

    def send_udp(self, data, to):
        if random.random() >= self.loses:
            try:
                self.udp.sendto(data, to)
            except OSError:
                pass

    def enter_udp(self, client):
        client.flow, client.key = secrets.token_bytes(8), secrets.token_bytes(32)
        client.bound, client.seq, client.received, client.sent = None, 0, 0, 0
        with self.lock:
            self.flows[client.flow] = client
        port = self.udp.getsockname()[1]
        self.send(client, struct.pack("<IBIHB", 0, 6, 0, port, 0) + client.flow + client.key)

    def serve_udp(self):
        while True:
            try:
                data, source = self.udp.recvfrom(2048)
            except OSError:
                return
            client = self.flows.get(data[:8])
            if random.random() < max(self.loses, self.loses_up) or not client or client in self.mute or not 12 < len(data) <= 12 + UDP_PACKET:
                continue
            number, = struct.unpack_from("<I", data, 8)
            if not number:
                self.hello(client, data, source)
            elif client.bound == source:
                client.received += 1
                with self.lock:
                    c = next((c for c in self.pairs.values() if c.client is client and c.number == number), None)
                    other = self.pairs.get((c.peer, c.own)) if c else None
                if other:
                    self.forwarded += 1
                    self.pass_on(other, data[12:])

    def hello(self, client, data, source):
        body, mac = data[:-16], data[-16:]
        if len(data) != 12 + UDP_PACKET or not hmac.compare_digest(mac, hmac.digest(client.key, body, "sha256")[:16]):
            self.wrong = "HELLO " + data.hex()
            return
        kind, seq, token = struct.unpack_from("<I", data, 12)[0], *struct.unpack_from("<I8s", data, 16)
        if kind != 1 or any(data[28:-16]):
            self.wrong = "HELLO " + data.hex()
            return
        if seq <= client.seq:
            return
        client.seq = seq
        right = hmac.digest(self.udp_secret, client.flow + repr(source).encode(), "sha256")[:8]
        if token == right:
            client.bound = source
        answer = (client.flow + struct.pack("<III8sIII", 0, 2, seq, right, token == right, client.received, client.sent))
        answer += bytes(len(data) - 16 - len(answer))
        self.send_udp(answer + hmac.digest(client.key, answer, "sha256")[:16], source)
