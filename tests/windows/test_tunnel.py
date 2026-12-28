"""Tests of openfortivpn on Windows against a fake gateway.

Usage: test_tunnel.py <openfortivpn-test.exe>

The program under test is linked with fake_adapter.c instead of the network
driver, so that no privileges are required. Tests run in parallel.
"""

import concurrent.futures
import hashlib
import os
import pathlib
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import gateway as gw

TIMEOUT = 30
EXE = str(pathlib.Path(sys.argv[1]).resolve())


class Client:
    """The program under test."""

    def __init__(self, port, *args, stdin="", config="", cwd=None, extra_env=None):
        host = [f"localhost:{port}"] if port else []
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update(extra_env or {})
        config_args = [] if config is None else ["-c", config]
        self.output = ""
        self.changed = threading.Condition()
        self.process = subprocess.Popen(
            [EXE, *host, "-v", *config_args, "--no-routes", "--set-dns=0", *args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP, env=env, cwd=cwd)
        self.process.stdin.write(stdin.encode())
        self.process.stdin.close()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        """Collect the output."""
        for line in self.process.stdout:
            with self.changed:
                self.output += line.decode("utf-8", "replace")
                self.changed.notify_all()

    def wait_for(self, text):
        """Wait for a text in the output."""
        with self.changed:
            found = self.changed.wait_for(lambda: text in self.output, TIMEOUT)
        assert found, f"no {text!r} in output:\n{self.output}"

    def interrupt(self):
        """Send Ctrl+Break, which is handled like Ctrl+C."""
        self.process.send_signal(signal.CTRL_BREAK_EVENT)

    def finish(self, code):
        """Wait for the end of the program and check its exit code."""
        try:
            actual = self.process.wait(TIMEOUT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise AssertionError(f"still running:\n{self.output}") from None
        self.reader.join(TIMEOUT)
        assert actual == code, f"exit code {actual} instead of {code}:\n{self.output}"


def idle(_gateway, _peer):
    """Tunnel handler which does nothing."""


def trusted(cert):
    """Option to trust the certificate."""
    der = ssl.PEM_cert_to_DER_cert(cert[0].read_text())
    return "--trusted-cert=" + hashlib.sha256(der).hexdigest()


def test_tunnel(cert, _tmp):
    """Negotiation, traffic in both directions, Ctrl+C and log out."""
    gateway = gw.Gateway(cert, idle, split=[("10.99.0.0", "255.255.255.0")])
    client = Client(gateway.port, "-u", "me", "-p", "secret", trusted(cert))
    client.wait_for("Tunnel is up and running.")
    peer = gateway.peers[0]
    assert peer.up.wait(TIMEOUT)
    assert f"TEST: address {gw.CLIENT_IP} mtu 1354" in client.output, client.output
    assert peer.rejected == {gw.LCP: {7, 8}, gw.IPCP: {2}}, peer.rejected
    assert gw.IPV6CP in peer.rejected_protocols

    peer.control(gw.LCP, gw.ECHO_REQ, 9, b"\1\2\3\4hello")
    request = gw.icmp_echo(8, 1, 1, b"ping")
    peer.send(gw.IPV4, gw.ipv4_packet(gw.SERVER_IP, gw.CLIENT_IP, 1, request))
    deadline = time.time() + TIMEOUT
    while not (peer.ip_packets and peer.echo_replies) and time.time() < deadline:
        time.sleep(0.01)
    assert peer.echo_replies == [b"hello"], peer.echo_replies
    reply = peer.ip_packets[0]
    assert reply[12:16] == socket.inet_aton(gw.CLIENT_IP)
    assert reply[16:20] == socket.inet_aton(gw.SERVER_IP)
    assert reply[20] == 0 and reply[28:] == b"ping"

    client.interrupt()
    client.finish(0)
    assert gateway.logged_out.is_set()


def test_bulk(cert, _tmp):
    """Many packets in both directions, without loss nor corruption."""
    count, window = 20000, 256
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, "-u", "me", "-p", "secret", "-q", trusted(cert))
    client.wait_for("Tunnel is up and running.")
    peer = gateway.peers[0]
    credits = threading.Semaphore(window)
    received = []

    def on_ip(packet):
        received.append(packet[24:28] + packet[28:])
        credits.release()

    peer.on_ip = on_ip
    expected = []
    for i in range(count):
        data = i.to_bytes(4, "big") * 325
        icmp = b"\x08\0\0\0" + i.to_bytes(4, "big") + data
        assert credits.acquire(timeout=TIMEOUT)
        peer.send(gw.IPV4, gw.ipv4_packet(gw.SERVER_IP, gw.CLIENT_IP, 1, icmp))
        expected.append(icmp[4:])
    for _ in range(window):
        assert credits.acquire(timeout=TIMEOUT)
    assert received == expected
    client.interrupt()
    client.finish(0)


def test_untrusted_certificate(cert, _tmp):
    """The certificate is refused, and its digest is shown."""
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, "-u", "me", "-p", "secret")
    client.finish(1)
    assert trusted(cert).replace("=", " ") in client.output, client.output
    assert "CN=localhost" in client.output
    assert not gateway.requests


def test_ca_file(cert, _tmp):
    """The certificate is verified with --ca-file."""
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, "-u", "me", "-p", "secret", f"--ca-file={cert[0]}")
    client.wait_for("Tunnel is up and running.")
    client.interrupt()
    client.finish(0)


def test_config_file(cert, tmp):
    """Configuration with Windows line ends, UTF-8 and options for pppd."""
    password = "pâss *&é€"
    gateway = gw.Gateway(cert, idle, password=password)
    config = tmp / "configuré"
    config.write_bytes("\r\n".join([
        "# comment", "host = localhost", f"port = {gateway.port}", "username = me",
        f"password = {password}", "pppd-use-peerdns = 0",
        trusted(cert)[2:].replace("=", " = "), ""]).encode())
    client = Client(None, config=str(config))
    client.wait_for("Tunnel is up and running.")
    client.interrupt()
    client.finish(0)


def test_password(cert, _tmp):
    """Password from standard input, then from the command line."""
    password = "* é"
    gateway = gw.Gateway(cert, idle, password=password)
    clients = [
        Client(gateway.port, "-u", "me", trusted(cert), stdin=password + "\n"),
        Client(gateway.port, "-u", "me", "-p", password, trusted(cert)),
    ]
    for client in clients:
        client.wait_for("Tunnel is up and running.")
        client.interrupt()
        client.finish(0)


def test_pinentry(cert, tmp):
    """Password from a program. It is not searched in unsafe places."""
    directory = tmp / "pinentry dir"
    directory.mkdir()
    program = pathlib.Path(EXE).with_name("pinentry-test.exe")
    shutil.copy(program, directory / "planted-pinentry.exe")
    gateway = gw.Gateway(cert, idle)
    args = [gateway.port, "-u", "me", trusted(cert), "--pinentry"]
    client = Client(*args, str(program))
    client.wait_for("Tunnel is up and running.")
    client.interrupt()
    client.finish(0)
    path = str(directory) + os.pathsep + os.environ["PATH"]
    for options in {"extra_env": {"PATH": path}}, {"cwd": directory}:
        client = Client(*args, "planted-pinentry", **options)
        client.finish(1)
        assert "Could not authenticate" in client.output, client.output


def test_default_config_file(cert, tmp):
    """The default configuration file cannot choose a program to run."""
    gateway = gw.Gateway(cert, idle)
    program = pathlib.Path(EXE).with_name("pinentry-test.exe")
    directory = tmp / "appdata" / "openfortivpn"
    directory.mkdir(parents=True)
    (directory / "config").write_text(
        f"host = localhost\nport = {gateway.port}\nusername = me\npinentry = {program}\n")
    client = Client(None, trusted(cert), config=None,
                    extra_env={"APPDATA": str(tmp / "appdata")})
    client.finish(1)
    assert "Ignoring pinentry" in client.output, client.output
    assert "Could not authenticate" in client.output, client.output


def test_openssl_conf(cert, tmp):
    """OPENSSL_CONF is ignored: it can load code. This one would be an error."""
    config = tmp / "openssl.cnf"
    config.write_text("config_diagnostics = 1\nopenssl_conf = init\n[init]\n"
                      "providers = list\n[list]\nplanted = planted\n"
                      "[planted]\nmodule = C:/missing.dll\nactivate = 1\n")
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, "-u", "me", "-p", "secret", trusted(cert),
                    extra_env={"OPENSSL_CONF": str(config)})
    client.wait_for("Tunnel is up and running.")
    client.interrupt()
    client.finish(0)


def test_wrong_password(cert, _tmp):
    """Authentication failure."""
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, "-u", "me", "-p", "wrong", trusted(cert))
    client.finish(1)
    assert "Could not authenticate to gateway" in client.output


def test_gateway_terminates(cert, _tmp):
    """The gateway closes the PPP link."""
    def on_tunnel(_gateway, peer):
        client.wait_for("Tunnel is up and running.")
        peer.control(gw.LCP, gw.TERM_REQ, 1)

    gateway = gw.Gateway(cert, on_tunnel)
    client = Client(gateway.port, "-u", "me", "-p", "secret", trusted(cert))
    client.finish(0)


def test_persistent(cert, _tmp):
    """Reconnection after the connection is lost."""
    def on_tunnel(gateway, peer):
        if len(gateway.peers) == 1:
            client.wait_for("Tunnel is up and running.")
            peer.conn.shutdown(socket.SHUT_RDWR)

    gateway = gw.Gateway(cert, on_tunnel)
    client = Client(gateway.port, "-u", "me", "-p", "secret", "--persistent=1",
                    trusted(cert))
    deadline = time.time() + TIMEOUT
    while client.output.count("Tunnel is up") < 2 and time.time() < deadline:
        time.sleep(0.05)
    assert client.output.count("Tunnel is up") == 2, client.output
    client.interrupt()
    client.finish(0)


def test_interrupt_retry(cert, _tmp):
    """Ctrl+C while waiting before a reconnection."""
    def on_tunnel(_gateway, peer):
        client.wait_for("Tunnel is up and running.")
        peer.conn.shutdown(socket.SHUT_RDWR)

    gateway = gw.Gateway(cert, on_tunnel)
    client = Client(gateway.port, "-u", "me", "-p", "secret", "--persistent=600",
                    trusted(cert))
    client.wait_for("Logged out.")
    time.sleep(0.5)
    client.interrupt()
    client.finish(1)


def test_saml(cert, _tmp):
    """SAML login, with the token sent by the browser."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    gateway = gw.Gateway(cert, idle)
    client = Client(gateway.port, f"--saml-login={port}", trusted(cert))
    client.wait_for("Authenticate at")
    with socket.create_connection(("127.0.0.1", port)) as browser:
        browser.sendall(b"GET /?id=123-abc HTTP/1.1\r\n\r\n")
        assert b"200 OK" in browser.recv(4096)
    client.wait_for("Tunnel is up and running.")
    assert "/remote/saml/auth_id?id=123-abc" in gateway.requests
    client.interrupt()
    client.finish(0)


def test_dns_rules(cert, _tmp):
    """Warn when a rule sends all DNS requests to other name servers."""
    rules = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "(Get-DnsClientNrptRule).Namespace; (Get-DnsClientNrptPolicy).Namespace"],
        capture_output=True, text=True, timeout=60, check=False).stdout.split()
    gateway = gw.Gateway(cert, idle, dns=gw.SERVER_IP)
    # The simulated interface is unknown to Windows, so nothing is changed
    client = Client(gateway.port, "-u", "me", "-p", "secret", "--set-dns=1", trusted(cert))
    client.wait_for("Tunnel is up and running.")
    client.interrupt()
    client.finish(0)
    warned = "forces Windows to use its own name servers" in client.output
    assert warned == ("." in rules), f"{rules}\n{client.output}"
    print(f"      (rule for all names: {warned})")


def test_connection_refused(_cert, _tmp):
    """Errors from Winsock have a message."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    client = Client(port, "-u", "me", "-p", "secret")
    client.finish(1)
    line = next(x for x in client.output.splitlines() if "connect: " in x)
    assert len(line) > 30 and "unknown" not in line.lower(), line


def run(test, cert, tmp):
    """Run a test and return its error, if any."""
    start = time.time()
    try:
        test(cert, tmp)
        return test, time.time() - start, None
    except Exception:  # pylint: disable=broad-except
        return test, time.time() - start, traceback.format_exc()


def main():
    """Run all tests."""
    tests = [f for name, f in sorted(globals().items()) if name.startswith("test_")]
    failed = 0
    with tempfile.TemporaryDirectory() as directory:
        tmp = pathlib.Path(directory)
        cert = gw.make_certificate(tmp, os.environ.get("OPENSSL", "openssl"))
        with concurrent.futures.ThreadPoolExecutor(len(tests)) as pool:
            jobs = [pool.submit(run, test, cert, tmp) for test in tests]
            for job in concurrent.futures.as_completed(jobs):
                test, duration, error = job.result()
                print(f"{'FAIL' if error else 'ok':5} {test.__name__} ({duration:.1f} s)")
                if error:
                    failed += 1
                    print(error)
    print(f"{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
