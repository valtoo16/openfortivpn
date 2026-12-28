"""Test of openfortivpn.exe with the real network driver, against a fake gateway.

Usage: test_driver.py <openfortivpn.exe> [--full]

This must be run as administrator. It creates a network interface for a few
seconds, with a route to 10.99.0.0/24. With --full, all the IPv4 traffic of the
computer goes to the fake gateway instead, and is lost.
"""

import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading

import gateway as gw

IFACE = "openfortivpn"
NAME = "intranet.corp.example"


def powershell(command):
    """Run a PowerShell command and return its result."""
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"ConvertTo-Json -Compress -InputObject @({command})"],
        capture_output=True, text=True, timeout=60, check=False)
    return json.loads(result.stdout or "[]")


def answer(peer, packet):
    """Answer to pings and to DNS requests, as a host behind the gateway."""
    header = (packet[0] & 15) * 4
    source, dest = (socket.inet_ntoa(packet[i:i + 4]) for i in (12, 16))
    payload = packet[header:]
    if dest != gw.SERVER_IP:
        return
    if packet[9] == 1 and payload[0] == 8:
        ident, seq = struct.unpack("!HH", payload[4:8])
        reply = gw.icmp_echo(0, ident, seq, payload[8:])
    elif packet[9] == 17 and payload[2:4] == b"\0\x35":
        query = payload[8:]
        end = query.index(b"\0", 12) + 5
        name, kind = query[12:end - 4], query[end - 4:end - 2]
        if name.lower() != b"\x08intranet\x04corp\x07example\0":
            return
        found = kind == b"\0\1"
        dns = query[:2] + b"\x85\x80\0\1" + bytes([0, found]) + b"\0\0\0\0"
        dns += query[12:end]
        if found:
            dns += b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + socket.inet_aton(gw.SERVER_IP)
        reply = b"\0\x35" + payload[:2] + struct.pack("!HH", 8 + len(dns), 0) + dns
    else:
        return
    peer.send(gw.IPV4, gw.ipv4_packet(dest, source, packet[9], reply))


def check_tunnel(full):
    """Check the configuration of Windows, then use the tunnel."""
    routes = powershell(f"Get-NetRoute -InterfaceAlias {IFACE} -AddressFamily IPv4"
                        " | ForEach-Object DestinationPrefix")
    expected = {"0.0.0.0/1", "128.0.0.0/1"} if full else {"10.99.0.0/24"}
    assert expected <= set(routes), routes
    print("ok    routes")

    mtu = powershell(f"(Get-NetIPInterface -InterfaceAlias {IFACE}"
                     " -AddressFamily IPv4).NlMtu")
    assert mtu == [1354], mtu
    print("ok    mtu")

    servers = powershell(f"(Get-DnsClientServerAddress -InterfaceAlias {IFACE}"
                         " -AddressFamily IPv4).ServerAddresses")
    assert servers == [gw.SERVER_IP], servers
    print("ok    name server")

    for size in "32", "1326":  # the latter fills the MTU
        ping = subprocess.run(["ping", "-n", "2", "-f", "-l", size, gw.SERVER_IP],
                              capture_output=True, timeout=30, check=False)
        assert b"TTL=" in ping.stdout, ping.stdout.decode(errors="replace")
    print("ok    ping")

    query = b"\x12\x34\1\0\0\1\0\0\0\0\0\0"
    query += b"".join(bytes([len(x)]) + x.encode() for x in NAME.split("."))
    query += b"\0\0\1\0\1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(query, (gw.SERVER_IP, 53))
        response = sock.recv(512)
    assert response.endswith(socket.inet_aton(gw.SERVER_IP)), response
    print("ok    UDP, with a direct request to the name server")

    rules = powershell("Get-DnsClientNrptPolicy | ForEach-Object Namespace")
    if "." in rules:
        print("SKIP  name resolution by Windows: another program, probably another"
              " VPN, forces its own name servers. Disconnect it and try again.")
        return
    for name in NAME, NAME.split(".", maxsplit=1)[0]:
        address = socket.gethostbyname(name)
        assert address == gw.SERVER_IP, address
    print("ok    name resolution, with and without the DNS suffix")


def main():
    """Run the test."""
    full = "--full" in sys.argv
    exe = str(pathlib.Path(sys.argv[1]).resolve())

    def on_tunnel(_gateway, peer):
        peer.on_ip = lambda packet: answer(peer, packet)

    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    with tempfile.TemporaryDirectory() as directory:
        cert = gw.make_certificate(pathlib.Path(directory),
                                   os.environ.get("OPENSSL", "openssl"))
        gateway = gw.Gateway(cert, on_tunnel, dns=gw.SERVER_IP,
                             split=() if full else [("10.99.0.0", "255.255.255.0")])
        process = subprocess.Popen(
            [exe, f"localhost:{gateway.port}", "-v", "-c", "", "-u", "me",
             "-p", "secret", f"--ca-file={cert[0]}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        watchdog = threading.Timer(90, process.kill)
        watchdog.daemon = True
        watchdog.start()
        up = False
        try:
            for line in process.stdout:
                print("    " + line.decode("utf-8", "replace").rstrip())
                if b"Tunnel is up and running." in line:
                    up = True
                    break
            assert up, "the tunnel is not up"
            check_tunnel(full)
        finally:
            if up:
                process.send_signal(signal.CTRL_BREAK_EVENT)
            print("    " + process.stdout.read().decode("utf-8", "replace")
                  .replace("\n", "\n    "))
            code = process.wait()
    assert code == 0, code
    left = powershell(f"Get-NetAdapter -IncludeHidden | Where-Object Name -eq {IFACE}"
                      " | ForEach-Object Name")
    assert left == [], left
    print("ok    the network interface is removed")
    print("Test passed")


if __name__ == "__main__":
    main()
