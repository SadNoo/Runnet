#!/usr/bin/env python3
"""SOCKS5 UDP ASSOCIATE round trip through a proxy to a local UDP echo server.

Usage: socks5_udp_check.py <proxy_port>
Exits 0 if 20 datagrams of various sizes come back intact.
"""
import os
import socket
import struct
import sys
import threading


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def run():
        while True:
            data, peer = s.recvfrom(65535)
            s.sendto(data, peer)

    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()


def main():
    proxy_port = int(sys.argv[1])
    echo = echo_server()

    ctl = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    ctl.sendall(b"\x05\x01\x00")
    assert ctl.recv(2) == b"\x05\x00", "auth negotiation failed"
    ctl.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
    rep = ctl.recv(10)
    assert len(rep) == 10 and rep[1] == 0, f"udp associate refused: {rep!r}"
    relay = (socket.inet_ntoa(rep[4:8]), struct.unpack(">H", rep[8:10])[0])

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    header = b"\x00\x00\x00\x01" + socket.inet_aton(echo[0]) + struct.pack(">H", echo[1])
    for i in range(20):
        payload = os.urandom([1, 100, 512, 1200, 1400][i % 5])
        u.sendto(header + payload, relay)
        data, _ = u.recvfrom(65535)
        assert data[len(header):] == payload, f"datagram {i} corrupted"
    ctl.close()
    print("udp ok")


if __name__ == "__main__":
    main()
