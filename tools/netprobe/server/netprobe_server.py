#!/usr/bin/env python3
"""Rapport netprobe: UDP server for route measurement.

Provides three functions on a single UDP port:
  E  echo        - reflect the packet back to the sender (one-leg RTT / loss)
  H  hello       - register (session, role) and tell both peers each other's
                   public address (rendezvous for hole punching)
  R  relay       - forward packets between the two registered peers of a
                   session (a stand-in for a TURN relay)

Every packet carries an 8-byte key derived from NETPROBE_TOKEN; packets with
a wrong key are dropped, so the relay cannot be used by strangers.

Packet header (31 bytes, big-endian):
  [0] type  [1] role  [2..9] token key  [10..17] session key
  [18..21] seq  [22..29] sender timestamp  [30] kind (0 = request, 1 = reply)
"""
import argparse
import hashlib
import hmac
import logging
import os
import socket
import time

HDR = 31
MAX_PACKET = 1500
PEER_TTL = 60.0        # a peer that has been silent this long is not relayed to
SESSION_TTL = 600.0    # forget sessions after this long
CLIENT_TTL = 7200.0    # clients listed for reverse traceroute
OTHER = {b"A": b"B", b"B": b"A"}


def key8(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()[:8]


def make_peer_packet(src: bytes, peer_addr) -> bytes:
    hdr = bytearray(src[:HDR])
    hdr[0] = ord("P")
    hdr[30] = 0
    return bytes(hdr) + f"{peer_addr[0]} {peer_addr[1]}".encode("ascii")


def write_clients(path: str, clients: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        for ip, seen in sorted(clients.items()):
            f.write(f"{ip} {int(seen)}\n")
    os.replace(tmp, path)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--state-dir", default=os.environ.get("STATE_DIRECTORY", "."))
    args = ap.parse_args()

    token_text = os.environ.get("NETPROBE_TOKEN", "")
    if len(token_text) < 12:
        raise SystemExit("NETPROBE_TOKEN must be set (at least 12 characters)")
    token = key8(token_text)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.bind((args.bind, args.port))
    sock.settimeout(5.0)
    logging.info("listening on udp %s:%d", args.bind, args.port)

    sessions = {}  # session key -> {role: [addr, last_seen_monotonic]}
    clients = {}   # client ip -> last_seen (unix time)
    clients_path = os.path.join(args.state_dir, "clients.txt")
    clients_dirty = False
    last_maintenance = time.monotonic()

    while True:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            data = None
        except OSError as e:  # e.g. ICMP errors surfaced on some platforms
            logging.debug("recv error: %s", e)
            data = None
        now = time.monotonic()

        if data is not None and HDR <= len(data) <= MAX_PACKET \
                and hmac.compare_digest(data[2:10], token):
            ptype, role, sess = data[0:1], data[1:2], data[10:18]

            if ptype in (b"E", b"H"):
                if addr[0] not in clients:
                    clients_dirty = True
                clients[addr[0]] = time.time()

            if ptype == b"E":
                reply = bytearray(data)
                reply[30] = 1
                sock.sendto(reply, addr)

            elif ptype == b"H" and role in OTHER:
                peers = sessions.setdefault(sess, {})
                mine = peers.get(role)
                if mine is None or mine[0] != addr:
                    logging.info("session %s role %s at %s:%d",
                                 sess.hex()[:8], role.decode(), addr[0], addr[1])
                peers[role] = [addr, now]
                other = peers.get(OTHER[role])
                if other and now - other[1] < PEER_TTL:
                    sock.sendto(make_peer_packet(data, other[0]), addr)
                    sock.sendto(make_peer_packet(data, addr), other[0])

            elif ptype == b"R" and role in OTHER:
                peers = sessions.get(sess)
                mine = peers.get(role) if peers else None
                if mine and mine[0] == addr:
                    mine[1] = now
                    other = peers.get(OTHER[role])
                    if other and now - other[1] < PEER_TTL:
                        sock.sendto(data, other[0])

        if now - last_maintenance > 30:
            last_maintenance = now
            for sess in [s for s, p in sessions.items()
                         if all(now - v[1] > SESSION_TTL for v in p.values())]:
                del sessions[sess]
            cutoff = time.time() - CLIENT_TTL
            for ip in [ip for ip, seen in clients.items() if seen < cutoff]:
                del clients[ip]
                clients_dirty = True
            try:
                write_clients(clients_path, clients)
                clients_dirty = False
            except OSError as e:
                if clients_dirty:
                    logging.warning("cannot write %s: %s", clients_path, e)


if __name__ == "__main__":
    main()
