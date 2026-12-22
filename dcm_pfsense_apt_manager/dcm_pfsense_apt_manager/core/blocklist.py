"""The block list: IPv4 and IPv6 addresses and networks, checked before anything reaches a firewall."""
import ipaddress

MAX_V4 = 8          # nothing wider than a /8
MAX_V6 = 32         # or an IPv6 /32


def parse(text):
    """Lines (a comment after # is ignored) -> (entries, errors). An entry is a normalised network string."""
    entries, errors = [], []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            entries.append(entry(line))
        except ValueError as e:
            errors.append(f"line {n} ({line[:60]}): {e}")
    return entries, errors


def entry(text):
    """One address or network, checked. Returns it normalised: 192.0.2.7, 198.51.100.0/24, 2001:db8::/48."""
    if " " in text.strip():
        raise ValueError("one address or network per line")
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ValueError("not an IPv4 or IPv6 address or network") from None
    if net.version == 4 and net.prefixlen < MAX_V4:
        raise ValueError(f"wider than /{MAX_V4}")
    if net.version == 6 and net.prefixlen < MAX_V6:
        raise ValueError(f"wider than /{MAX_V6}")
    a = net.network_address
    if a.is_unspecified or a.is_loopback or a.is_multicast:
        raise ValueError("unspecified, loopback or multicast")
    full = 32 if net.version == 4 else 128
    return str(net.network_address) if net.prefixlen == full else str(net)


def never_hits(entries, never):
    """Entries that cover an address or network that must never be blocked (the guard's own address, each firewall's
    address, the never-block list). Returns ["entry covers never"]."""
    out = []
    nets = []
    for n in never:
        try:
            nets.append(ipaddress.ip_network(str(n).strip().split("%")[0], strict=False))
        except ValueError:
            continue
    for e in entries:
        en = ipaddress.ip_network(e, strict=False)
        for n in nets:
            if en.version == n.version and en.overlaps(n):
                out.append(f"{e} covers {n} (never blocked)")
    return out


def split(entries):
    v4 = [e for e in entries if ipaddress.ip_network(e, strict=False).version == 4]
    return v4, [e for e in entries if e not in v4]
