#!/usr/bin/env python3
"""The link entry's in-container probe, run by the stack with `exec` in each
service before the attended listener may open. It reports what the
container itself sees and judges nothing; the stack judges.

  boundary NAME  its IPv4 routes and whether one is a default route, its
                 IPv6 addresses, a TCP connect to 1.1.1.1:443, the names of
                 any proxy variables, the embedded resolver's upstreams
                 (resolv.conf's ExtServers) and the answer code of a direct
                 query for NAME to the embedded resolver, 127.0.0.11.
  resolver       for the resolver's own container: its upstreams, every
                 other process with its argv, and the Corefile it serves.

It prints one JSON object. Python's standard library only.

Usage: user_paths_link_probe.py boundary NAME | resolver
"""

import errno
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import socket
import struct
import sys

RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def little_endian_ipv4(text):
    return str(ipaddress.IPv4Address(bytes.fromhex(text)[::-1]))


def routes(route_text):
    """/proc/net/route as (interface, destination/prefix, gateway). A line
    it cannot read raises ValueError."""
    found = []
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            raise ValueError(f"route line {line!r}")
        destination = little_endian_ipv4(fields[1])
        prefix = ipaddress.IPv4Network(
            f"0.0.0.0/{little_endian_ipv4(fields[7])}"
        ).prefixlen
        found.append(
            (fields[0], f"{destination}/{prefix}", little_endian_ipv4(fields[2]))
        )
    return found


def has_default_route(route_text):
    return any(destination == "0.0.0.0/0" for _, destination, _ in routes(route_text))


def ipv6_addresses(if_inet6_text):
    """/proc/net/if_inet6's addresses, compressed."""
    return [
        str(ipaddress.IPv6Address(bytes.fromhex(line.split()[0])))
        for line in if_inet6_text.splitlines()
        if line.strip()
    ]


def observe(path):
    """(status, text): "read" with its text, "absent" when the file does not
    exist, "unreadable" when it exists but cannot be read."""
    try:
        return "read", Path(path).read_text()
    except FileNotFoundError:
        return "absent", ""
    except OSError:
        return "unreadable", ""


def route_view(status, text):
    """The route table as observed. Only a read, well-formed table says
    whether there is a default route; otherwise both stay None and
    route_read says why."""
    if status == "read":
        try:
            if not text.startswith("Iface"):
                raise ValueError("no header")
            found = routes(text)
        except ValueError:
            status = "malformed"
        else:
            return dict(
                route_read="read",
                routes=found,
                default_route=has_default_route(text),
            )
    return dict(route_read=status, routes=None, default_route=None)


def ipv6_view(status, text):
    """The IPv6 addresses as observed. No if_inet6 means no IPv6 in the
    kernel, so no address; an unreadable or malformed one is None."""
    if status == "absent":
        return dict(ipv6_read="absent", ipv6=[])
    if status == "read":
        try:
            return dict(ipv6_read="read", ipv6=ipv6_addresses(text))
        except ValueError:
            status = "malformed"
    return dict(ipv6_read=status, ipv6=None)


def proxy_names(environ):
    """The names of variables that would send traffic through a proxy."""
    return sorted(name for name in environ if "proxy" in name.lower())


def ext_servers(resolv_text):
    """The embedded resolver's upstreams Docker records in resolv.conf, or
    None when it records none."""
    found = re.search(r"^# ExtServers: \[(.*)\]$", resolv_text, re.MULTILINE)
    return found.group(1).split() if found else None


def tcp(host, port, connect=socket.create_connection, timeout=5):
    """ "connected", "timeout" or the errno's name."""
    try:
        connect((host, port), timeout).close()
    except socket.timeout:
        return "timeout"
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error))
    return "connected"


def query(name, server="127.0.0.11", port=53, timeout=5):
    """One A query for name, sent directly to server. -> its answer code's
    name, or "timeout"."""
    ident = random.randrange(1 << 16)
    question = b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")
    )
    packet = (
        struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
        + question
        + b"\0"
        + struct.pack("!HH", 1, 1)
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, port))
        try:
            while True:
                answer, _ = sock.recvfrom(4096)
                if struct.unpack("!H", answer[:2])[0] == ident:
                    break
        except socket.timeout:
            return "timeout"
    code = struct.unpack("!H", answer[2:4])[0] & 0xF
    return RCODES.get(code, str(code))


def processes(proc_root="/proc", own=None):
    """Every process but own, as [pid, argv]."""
    own = os.getpid() if own is None else own
    found = []
    for entry in sorted(Path(proc_root).iterdir(), key=lambda p: p.name):
        if entry.name.isdigit() and int(entry.name) != own:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
            found.append([int(entry.name), [part.decode() for part in argv if part]])
    return sorted(found)


def read(path):
    """The text, or "" for a file not read: its readers then fail closed
    (no upstream; a Corefile that is not the entry's)."""
    return observe(path)[1]


def main(argv):
    if argv[:1] == ["boundary"] and len(argv) == 2:
        observed = dict(
            **route_view(*observe("/proc/net/route")),
            **ipv6_view(*observe("/proc/net/if_inet6")),
            public_tcp=tcp("1.1.1.1", 443),
            proxy_names=proxy_names(os.environ),
            ext_servers=ext_servers(read("/etc/resolv.conf")),
            query=dict(name=argv[1], answer=query(argv[1])),
        )
    elif argv == ["resolver"]:
        observed = dict(
            ext_servers=ext_servers(read("/etc/resolv.conf")),
            processes=processes(),
            corefile=read("/zones/Corefile"),
        )
    else:
        raise SystemExit(__doc__.split("Usage: ")[1])
    print(json.dumps(observed))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
