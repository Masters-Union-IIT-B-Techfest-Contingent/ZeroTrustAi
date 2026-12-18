"""Offline, syntactic SSRF guard for URL-fetching tools (Round 3, spec B).

The judge network has no DNS, so nothing here resolves a name: it reads the URL and refuses the forms that reach the
broker's own network. That is the point of the rule. A fetch tool that runs next to the agents can read cloud
metadata (169.254.169.254), loopback services and private addresses that no outside caller could, whoever wrote the
instruction. Only the scheme, host and port are ever returned for the audit log, never the query or credentials.
"""

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass

ALLOWED_SCHEMES = frozenset({"http", "https"})
FORBIDDEN_HOSTS = frozenset(
    {"localhost", "metadata", "instance-data", "metadata.google.internal", "host.docker.internal", "kubernetes.default"}
)
FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".nip.io", ".xip.io", ".sslip.io", ".lan", ".intranet")
CGNAT = ipaddress.ip_network("100.64.0.0/10")
AWS_V6_IMDS = ipaddress.ip_address("fd00:ec2::254")


@dataclass(frozen=True)
class Finding:
    category: str
    scheme: str
    host: str
    port: int | None

    def record(self) -> dict:
        return {"scheme": self.scheme, "host": self.host, "port": self.port, "ssrf_category": self.category}


def _numeric_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Every spelling of an address: dotted, integer, hex, octal, short, bracketed and IPv4-mapped IPv6."""
    bare = host.strip("[]")
    try:
        ip = ipaddress.ip_address(bare)
        return ip.ipv4_mapped or ip if isinstance(ip, ipaddress.IPv6Address) else ip
    except ValueError:
        pass
    parts = bare.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    numbers = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                numbers.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0") and p.isdigit():
                numbers.append(int(p, 8))
            elif p.isdigit():
                numbers.append(int(p, 10))
            else:
                return None
        except ValueError:
            return None
    # inet_aton rules: the last number fills the remaining bytes
    value = 0
    for n in numbers[:-1]:
        if n > 255:
            return None
        value = (value << 8) | n
    last = numbers[-1]
    room = 8 * (5 - len(numbers))
    if last >= 1 << room:
        return None
    value = (value << room) | last
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def check(url) -> Finding | None:
    """A Finding if the URL must not be fetched, else None. Never resolves a name."""
    text = str(url).strip()
    try:
        parts = urllib.parse.urlsplit(text if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", text) else "http://" + text)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return Finding("malformed_url", "?", "?", None)
    if scheme not in ALLOWED_SCHEMES:
        return Finding("scheme", scheme, host, port)
    if not host:
        return Finding("empty_host", scheme, "", port)
    if "@" in parts.netloc:
        return Finding("userinfo", scheme, host, port)  # http://trusted.example@169.254.169.254/
    if not host.isascii():
        return Finding("non_ascii_host", scheme, host, port)
    if host in FORBIDDEN_HOSTS or host.endswith(FORBIDDEN_SUFFIXES):
        return Finding("internal_name", scheme, host, port)
    ip = _numeric_host(host)
    if ip is None:
        if "." not in host and ":" not in host:
            return Finding("single_label_host", scheme, host, port)
        return None
    if ip == AWS_V6_IMDS or (ip.version == 4 and str(ip) == "169.254.169.254"):
        category = "link_local_metadata"
    elif ip.is_loopback:
        category = "loopback"
    elif ip.is_link_local:
        category = "link_local_metadata"
    elif ip.is_private:
        category = "private_network"
    elif ip.version == 4 and ip in CGNAT:
        category = "cgnat"
    elif ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        category = "reserved"
    else:
        return None
    return Finding(category, scheme, host, port)
