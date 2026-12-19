"""Interval arithmetic for address and service sets.

Firewall shadow analysis needs exact set containment: "does every packet
rule B matches also match rule A?" Addresses and ports are turned into
sorted, merged integer intervals so containment is exact. That holds for
ranges, overlapping CIDRs and address groups, not just identical strings.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

Interval = tuple[int, int]
FULL_V4: Interval = (0, 2**32 - 1)
FULL_V6: Interval = (0, 2**128 - 1)
ANY_TOKENS = {"any", "all", "*", "0.0.0.0/0"}


def merge(intervals: list[Interval]) -> list[Interval]:
    """Sort and merge overlapping or adjacent intervals."""
    out: list[Interval] = []
    for start, end in sorted(intervals):
        if out and start <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def covers(outer: list[Interval], inner: list[Interval]) -> bool:
    """True if the union of ``outer`` contains every point of ``inner``."""
    merged = merge(outer)
    for start, end in merge(inner):
        if not any(o_start <= start and end <= o_end for o_start, o_end in merged):
            return False
    return True


def size(intervals: list[Interval]) -> int:
    return sum(end - start + 1 for start, end in merge(intervals))


@dataclass
class AddressSet:
    v4: list[Interval]
    v6: list[Interval]
    labels: list[str]

    @property
    def is_any(self) -> bool:
        return covers(self.v4, [FULL_V4])

    def contains(self, other: "AddressSet") -> bool:
        return covers(self.v4, other.v4) and covers(self.v6, other.v6)

    def broadest_prefix(self) -> int | None:
        """Smallest IPv4 prefix length that fits the largest interval, for 'too broad' checks."""
        if not self.v4:
            return None
        largest = max(end - start + 1 for start, end in merge(self.v4))
        return 32 - (largest.bit_length() - 1)


def parse_address(token: str) -> tuple[int, Interval]:
    token = token.strip()
    if "-" in token and "/" not in token:
        lo, hi = (ipaddress.ip_address(t.strip()) for t in token.split("-", 1))
        if lo.version != hi.version or int(lo) > int(hi):
            raise ValueError(f"bad address range {token!r}")
        return lo.version, (int(lo), int(hi))
    net = ipaddress.ip_network(token, strict=False)
    return net.version, (int(net.network_address), int(net.broadcast_address))


def address_set(spec: str | list[str], objects: dict[str, list[str]] | None = None,
                _depth: int = 0) -> AddressSet:
    """Resolve an address spec (CIDR, range, 'any', object or group name) to intervals."""
    objects = objects or {}
    tokens = [spec] if isinstance(spec, str) else list(spec)
    v4: list[Interval] = []
    v6: list[Interval] = []
    labels: list[str] = []
    for raw in tokens:
        for token in str(raw).replace(";", ",").split(","):
            token = token.strip()
            if not token:
                continue
            labels.append(token)
            if token.lower() in ANY_TOKENS:
                v4.append(FULL_V4)
                if token.lower() != "0.0.0.0/0":
                    v6.append(FULL_V6)
            elif token in objects:
                if _depth > 10:
                    raise ValueError(f"address group nesting too deep at {token!r}")
                nested = address_set(objects[token], objects, _depth + 1)
                v4 += nested.v4
                v6 += nested.v6
            else:
                version, interval = parse_address(token)
                (v4 if version == 4 else v6).append(interval)
    return AddressSet(merge(v4), merge(v6), labels)


@dataclass
class ServiceSet:
    """Protocol -> port intervals. ``any_proto`` matches every protocol and port."""

    protos: dict[str, list[Interval]]
    any_proto: bool
    labels: list[str]

    def contains(self, other: "ServiceSet") -> bool:
        if self.any_proto:
            return True
        if other.any_proto:
            return False
        return all(covers(self.protos.get(p, []), ivs) for p, ivs in other.protos.items())

    def allows(self, proto: str, port: int) -> bool:
        if self.any_proto:
            return True
        return any(s <= port <= e for s, e in self.protos.get(proto, []))


def service_set(spec: str | list[str], objects: dict[str, str | list[str]] | None = None,
                _depth: int = 0) -> ServiceSet:
    """Resolve 'tcp/443', 'tcp/8000-8100', 'udp/53', 'icmp', 'any'/'ALL' or named services."""
    objects = objects or {}
    tokens = [spec] if isinstance(spec, str) else list(spec)
    protos: dict[str, list[Interval]] = {}
    any_proto = False
    labels: list[str] = []
    for raw in tokens:
        for token in str(raw).replace(";", ",").split(","):
            token = token.strip()
            if not token:
                continue
            labels.append(token)
            if token.lower() in ("any", "all", "*"):
                any_proto = True
            elif token in objects:
                if _depth > 10:
                    raise ValueError(f"service group nesting too deep at {token!r}")
                nested = service_set(objects[token], objects, _depth + 1)
                any_proto |= nested.any_proto
                for p, ivs in nested.protos.items():
                    protos.setdefault(p, []).extend(ivs)
            elif token.lower() in ("icmp", "icmp6", "gre", "esp"):
                protos.setdefault(token.lower(), []).append((0, 0))
            else:
                proto, _, ports = token.partition("/")
                proto = proto.lower()
                if proto not in ("tcp", "udp", "sctp") or not ports:
                    raise ValueError(f"unrecognised service {token!r}")
                lo, _, hi = ports.partition("-")
                lo_i, hi_i = int(lo), int(hi or lo)
                if not (0 <= lo_i <= hi_i <= 65535):
                    raise ValueError(f"bad port range {token!r}")
                protos.setdefault(proto, []).append((lo_i, hi_i))
    return ServiceSet({p: merge(v) for p, v in protos.items()}, any_proto, labels)
