"""Read-only Linux conntrack snapshot helpers for the Connections page."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import subprocess
import time
from collections import Counter

MAX_ROWS = 2000
CACHE_SECONDS = 3
CACHE = {}
CACHE_LOCK = asyncio.Lock()


def parse_conntrack(text: str) -> list[dict]:
    """Parse extended conntrack output, using only the ORIGINAL direction.

    The second src/dst pair is the reply tuple, which may contain NAT addresses.
    Optional counters refer to the original/reply directions respectively.
    """
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("ipv4", "ipv6"):
            continue
        family, protocol = fields[0], fields[2].upper()
        try:
            timeout = int(fields[4])
        except ValueError:
            # Some offloaded entries have no timeout field.
            timeout = None
        original, reply = {}, {}
        current = original
        flags = []
        state = ""
        for token in fields[4:]:
            if token.startswith("[") and token.endswith("]"):
                flags.append(token[1:-1])
            elif "=" in token:
                key, value = token.split("=", 1)
                if key == "src" and "src" in original:
                    current = reply
                if key in ("src", "dst", "sport", "dport", "bytes", "packets", "type", "code", "id"):
                    current.setdefault(key, value)
            elif not original and not token.isdigit() and token.isupper():
                state = token
        try:
            source = ipaddress.ip_address(original["src"])
            destination = ipaddress.ip_address(original["dst"])
            if source.version != (4 if family == "ipv4" else 6) or destination.version != source.version:
                continue
        except (KeyError, ValueError):
            continue
        if not state:
            state = "UNREPLIED" if "UNREPLIED" in flags else "ASSURED" if "ASSURED" in flags else "TRACKED"
        def number(mapping, key):
            try:
                n = int(mapping[key])
                return n if n >= 0 else None
            except (KeyError, ValueError):
                return None
        rows.append({
            "source_ip": str(source), "destination_ip": str(destination),
            "source_port": number(original, "sport"),
            "destination_port": number(original, "dport"),
            "protocol": protocol, "state": state,
            "timeout_seconds": timeout,
            "original_bytes": number(original, "bytes"),
            "reply_bytes": number(reply, "bytes"),
        })
    return rows


def _read_family(family: str) -> list[dict]:
    executable = shutil.which("conntrack")
    if not executable:
        raise RuntimeError("conntrack is not installed. Install it with sudo apt install conntrack.")
    try:
        result = subprocess.run(
            [executable, "-L", "-f", family, "-o", "extended"],
            capture_output=True, text=True, timeout=8, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Connection tracking query timed out.") from exc
    except OSError as exc:
        raise RuntimeError(f"Cannot execute conntrack: {exc}") from exc
    if result.returncode:
        raise RuntimeError(f"Cannot read {family} conntrack table: {result.stderr.strip() or 'command failed'}")
    return parse_conntrack(result.stdout)


async def read_snapshot(families: set[str]) -> tuple[list[dict], list[str]]:
    """Share short-lived snapshots between browsers; never change kernel state."""
    rows = []
    warnings = []
    async with CACHE_LOCK:
        for family in sorted(families):
            cached = CACHE.get(family)
            if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
                records, error = cached[1:]
            else:
                try:
                    records, error = await asyncio.to_thread(_read_family, family), None
                except RuntimeError as exc:
                    records, error = [], str(exc)
                CACHE[family] = (time.monotonic(), records, error)
            rows.extend(records)
            if error:
                warnings.append(error)
    return rows, warnings


def interface_networks(interfaces: list[dict]) -> tuple[dict, set]:
    """Collect live connected prefixes and all router-owned addresses."""
    networks, local = {}, set()
    for iface in interfaces:
        name = iface["name"]
        for value in iface.get("addresses", []):
            try:
                address = ipaddress.ip_interface(value)
            except (ValueError, TypeError):
                continue
            local.add(address.ip)
            if name != "lo" and not address.ip.is_loopback and not address.ip.is_unspecified:
                networks.setdefault(name, set()).add(address.network)
    return networks, local


def default_interface(networks: dict, kea: dict) -> str:
    if "lan0" in networks:
        return "lan0"
    lan = sorted(name for name in networks if name.lower().startswith("lan"))
    if lan:
        return lan[0]
    configured = kea.get("interfaces") or [kea.get("interface")]
    if not isinstance(configured, list):
        configured = []
    return next((name for name in configured if isinstance(name, str) and name in networks
                 and not name.lower().startswith("wan")), "")


def source_interface(address, networks: dict) -> str | None:
    """Infer ingress by longest connected prefix; exclude ambiguous overlaps."""
    matches = [(net.prefixlen, name) for name, prefixes in networks.items()
               for net in prefixes if address.version == net.version and address in net]
    if not matches:
        return None
    longest = max(length for length, _ in matches)
    names = {name for length, name in matches if length == longest}
    return next(iter(names)) if len(names) == 1 else None


def _mac(value) -> str:
    value = str(value or "").strip().lower()
    return value if re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value) else ""


def normalize_device(value: str) -> str:
    """Validate a source-device key from the API and normalize its address."""
    if not value:
        return ""
    kind, sep, address = value.partition(":")
    if sep and kind == "mac":
        mac = _mac(address)
        if mac:
            return "mac:" + mac
    if sep and kind == "ip":
        return "ip:" + str(ipaddress.ip_address(address))
    raise ValueError("Invalid source device")


def summarize(rows: list[dict], networks: dict, local: set, interface: str,
              neighbors: list[dict], leases: list[dict], aliases: dict,
              client: str = "", limit: int = MAX_ROWS, device: str = "") -> dict:
    """Filter by original source IP or device, before applying the row limit.

    A known MAC groups all its observed IP addresses on the selected interface.
    When no MAC is known, retain that source IP as a separate device.
    """
    neighbor_by_ip = {}
    for entry in neighbors:
        if entry.get("interface") == interface and _mac(entry.get("mac")):
            try:
                neighbor_by_ip[str(ipaddress.ip_address(entry["ip"]))] = _mac(entry["mac"])
            except (KeyError, ValueError):
                continue
    lease_by_ip = {entry["address"]: entry for entry in leases}
    counts = Counter()
    matches = []
    total_matching = 0
    identities = {}

    def identity(ip):
        if ip in identities:
            return identities[ip]
        lease = lease_by_ip.get(ip, {})
        neighbor_mac = neighbor_by_ip.get(ip, "")
        lease_mac = _mac(lease.get("mac"))
        mac = neighbor_mac or lease_mac
        hostname = lease.get("hostname", "") if lease_mac and mac == lease_mac else ""
        result = {"mac": mac, "hostname": hostname if hostname != "—" else "",
                  "alias_hostname": aliases.get(mac, "") if mac else "",
                  "device_id": "mac:" + mac if mac else "ip:" + ip}
        identities[ip] = result
        return result

    for row in rows:
        address = ipaddress.ip_address(row["source_ip"])
        if address in local or address.is_multicast or address.is_unspecified or address.is_loopback:
            continue
        if source_interface(address, networks) != interface:
            continue
        ip = str(address)
        counts[ip] += 1
        if client and client != ip:
            continue
        if device and device not in (identity(ip)["device_id"], "ip:" + ip):
            continue
        total_matching += 1
        # Bound the browser response even on a very busy router.
        if len(matches) < limit:
            matches.append(row)

    def ip_key(ip):
        address = ipaddress.ip_address(ip)
        return address.version, int(address)

    grouped = {}
    for ip in sorted(counts, key=ip_key):
        info = identity(ip)
        key = info["device_id"]
        if key not in grouped:
            grouped[key] = {"ip": ip, "ips": [], "connection_count": 0, **info}
        entry = grouped[key]
        entry["ips"].append(ip)
        entry["connection_count"] += counts[ip]
        # For dual-stack devices, the DHCP hostname may only exist on one IP.
        if not entry["hostname"] and info["hostname"]:
            entry["hostname"] = info["hostname"]

    devices = list(grouped.values())
    connections = []
    for row in matches:
        info = identity(row["source_ip"])
        group = grouped[info["device_id"]]
        connections.append({**row, **info, "hostname": group["hostname"]})
    connections.sort(key=lambda r: (ip_key(r["source_ip"]), ip_key(r["destination_ip"]),
                                    r["protocol"], r["destination_port"] or 0))
    return {"devices": devices, "connections": connections, "total_connections": sum(counts.values()),
            "matching_connections": total_matching, "truncated": total_matching > len(connections)}
