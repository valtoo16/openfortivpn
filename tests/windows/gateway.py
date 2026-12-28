"""A fake FortiGate gateway: just enough of its TLS, HTTP and PPP protocols."""

import socket
import ssl
import struct
import subprocess
import threading
import urllib.parse

LCP, IPCP, IPV6CP, IPV4 = 0xC021, 0x8021, 0x8057, 0x0021
REQ, ACK, NAK, REJ, TERM_REQ, TERM_ACK = 1, 2, 3, 4, 5, 6
PROTO_REJ, ECHO_REQ, ECHO_REP = 8, 9, 10

CLIENT_IP = "10.99.0.2"
SERVER_IP = "10.99.0.1"


def make_certificate(directory, openssl):
    """Create a self-signed certificate for localhost."""
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    return cert, key


def checksum(data):
    """Internet checksum."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_packet(source, dest, protocol, payload):
    """Build an IPv4 packet."""
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0,
        socket.inet_aton(source), socket.inet_aton(dest))
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def icmp_echo(kind, ident, seq, data):
    """Build an ICMP echo request (8) or reply (0)."""
    packet = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + data
    return packet[:2] + struct.pack("!H", checksum(packet)) + packet[4:]


def option(kind, data):
    """Build a PPP option."""
    return bytes([kind, 2 + len(data)]) + data


def parse_options(data):
    """Parse a list of PPP options."""
    options = {}
    while data:
        options[data[0]] = data[2:data[1]]
        data = data[data[1]:]
    return options


class Peer:
    """The PPP side of the gateway, for one tunnel."""

    def __init__(self, conn):
        self.conn = conn
        self.up = threading.Event()
        self.closed = threading.Event()
        self.ipcp_acks = set()
        self.rejected = {}
        self.rejected_protocols = []
        self.echo_replies = []
        self.ip_packets = []
        self.on_ip = self.ip_packets.append

    def send(self, protocol, data):
        """Send a PPP frame."""
        size = 2 + len(data)
        self.conn.sendall(struct.pack("!HHHH", 6 + size, 0x5050, size, protocol) + data)

    def control(self, protocol, code, ident, data=b""):
        """Send a control packet."""
        self.send(protocol, struct.pack("!BBH", code, ident, 4 + len(data)) + data)

    def read(self, size):
        """Read exactly this number of bytes."""
        data = b""
        while len(data) < size:
            chunk = self.conn.recv(size - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def request(self, protocol):
        """Request options, with some that the client does not support."""
        ident = 7
        if protocol == LCP:
            options = [option(1, struct.pack("!H", 1354)), option(5, b"\1\2\3\4"),
                       option(7, b""), option(8, b"")]
        else:
            options = [option(2, b"\x00\x2d\x0f\x01"), option(3, socket.inet_aton(SERVER_IP))]
        options = [o for o in options if o[0] not in self.rejected.get(protocol, ())]
        self.control(protocol, REQ, ident, b"".join(options))

    def serve(self):
        """Process frames until the connection is closed."""
        try:
            while True:
                total, magic, size, protocol = struct.unpack("!HHHH", self.read(8))
                assert magic == 0x5050 and total == size + 6
                self.handle(protocol, self.read(size - 2))
        except (OSError, ConnectionError):
            pass
        finally:
            self.closed.set()

    def handle(self, protocol, data):
        """Process a frame."""
        if protocol == IPV4:
            self.on_ip(data)
            return
        code, ident, length = struct.unpack("!BBH", data[:4])
        data = data[4:length]
        if code == REQ and protocol == LCP:
            assert parse_options(data)[1] == struct.pack("!H", 1354)
            self.control(LCP, ACK, ident, data)
            self.request(LCP)
        elif code == REQ and protocol == IPCP:
            wanted = option(3, socket.inet_aton(CLIENT_IP))
            if data != wanted:
                self.control(IPCP, NAK, ident, wanted)
                return
            self.control(IPCP, ACK, ident, data)
            self.ipcp_acks.add("client")
        elif code == REJ:
            self.rejected[protocol] = set(parse_options(data))
            self.request(protocol)
        elif code == ACK and protocol == LCP:
            self.control(IPV6CP, REQ, 1, option(1, b"\1\2\3\4\5\6\7\x08"))
            self.request(IPCP)
        elif code == ACK and protocol == IPCP:
            self.ipcp_acks.add("gateway")
        elif code == PROTO_REJ:
            self.rejected_protocols.append(struct.unpack("!H", data[:2])[0])
        elif code == ECHO_REQ:
            self.control(LCP, ECHO_REP, ident, data)
        elif code == ECHO_REP:
            self.echo_replies.append(data[4:])
        if len(self.ipcp_acks) == 2:
            self.up.set()


class Gateway:
    """The gateway, listening on a free port of the loopback interface."""

    def __init__(self, certificate, on_tunnel, password="secret", split=(), dns=None):
        self.on_tunnel = on_tunnel
        self.password = password
        self.split = split
        self.dns = dns
        self.requests = []
        self.peers = []
        self.logged_out = threading.Event()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(*map(str, certificate))
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        """Serve each connection in a thread."""
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def close(self):
        """Stop listening."""
        self.listener.close()

    def serve(self, conn):
        """Serve HTTP requests."""
        try:
            with self.context.wrap_socket(conn, server_side=True) as tls:
                data = b""
                while True:
                    while b"\r\n\r\n" not in data:
                        chunk = tls.recv(65536)
                        if not chunk:
                            return
                        data += chunk
                    head, data = data.split(b"\r\n\r\n", 1)
                    lines = head.decode().split("\r\n")
                    path = lines[0].split(" ")[1]
                    headers = dict(line.split(": ", 1) for line in lines[1:])
                    size = int(headers.get("Content-Length", 0))
                    while len(data) < size:
                        data += tls.recv(65536)
                    body, data = data[:size], data[size:]
                    if path == "/remote/sslvpn-tunnel":
                        self.tunnel(tls)
                        return
                    tls.sendall(self.respond(path, headers, body.decode()))
        except (OSError, ConnectionError):
            pass

    def tunnel(self, tls):
        """Carry PPP frames."""
        peer = Peer(tls)
        self.peers.append(peer)
        threading.Thread(target=self.on_tunnel, args=(self, peer), daemon=True).start()
        peer.serve()

    def respond(self, path, headers, body):
        """Answer to a HTTP request."""
        self.requests.append(path)
        cookie = "Set-Cookie: SVPNCOOKIE=abcdef; path=/\r\n"
        extra, content = "", "ok"
        if path == "/remote/logincheck":
            form = urllib.parse.parse_qs(body)
            if form.get("credential") == [self.password]:
                extra, content = cookie, "ret=1,redir=/remote/index"
            else:
                content = "ret=0,redir=/remote/login"
        elif path.startswith("/remote/saml/auth_id?id="):
            extra = cookie
        elif path != "/remote/logout":  # also requested after a failure
            assert headers["Cookie"] == "SVPNCOOKIE=abcdef"
        if path == "/remote/fortisslvpn_xml":
            routes = "".join(f"<addr ip='{ip}' mask='{mask}' />" for ip, mask in self.split)
            dns = f"<dns ip='{self.dns}' /><dns domain='corp.example' />" if self.dns else ""
            content = (f"<?xml version='1.0' encoding='utf-8'?><sslvpn-tunnel><ipv4>{dns}"
                       f"<assigned-addr ipv4='{CLIENT_IP}' />"
                       f"<split-tunnel-info>{routes}</split-tunnel-info></ipv4></sslvpn-tunnel>")
        if path == "/remote/logout":
            self.logged_out.set()
        return (f"HTTP/1.1 200 OK\r\n{extra}Content-Length: {len(content)}\r\n\r\n"
                f"{content}").encode()
