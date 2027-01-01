import asyncio
import ipaddress
from unittest.mock import AsyncMock, patch

import app
import connection_tracker as tracker


NAT = ("ipv4 2 tcp 6 431999 ESTABLISHED src=172.16.2.20 dst=203.0.113.7 "
       "sport=54022 dport=443 packets=10 bytes=1024 "
       "src=203.0.113.7 dst=198.51.100.2 sport=443 dport=62001 packets=5 bytes=2048 [ASSURED] mark=0 use=1")
UDP = ("ipv4 2 udp 17 24 src=172.16.2.21 dst=192.0.2.53 sport=42000 dport=53 "
       "[UNREPLIED] src=192.0.2.53 dst=198.51.100.2 sport=53 dport=42000 mark=0 use=1")
ICMP6 = ("ipv6 10 icmpv6 58 29 src=2001:db8:1::20 dst=2001:db8:2::30 "
         "type=128 code=0 id=1 src=2001:db8:2::30 dst=2001:db8:1::20 type=129 code=0 id=1 mark=0 use=1")
INTERFACES = [
    {"name": "lo", "addresses": ["127.0.0.1/8", "::1/128"]},
    {"name": "lan0", "addresses": ["172.16.2.253/24", "2001:db8:1::1/64"]},
    {"name": "wan0.12", "addresses": ["198.51.100.2/24"]},
    {"name": "dmz0", "addresses": ["172.16.3.1/24"]},
]


def test_original_tuple_and_counters():
    row = tracker.parse_conntrack(NAT)[0]
    assert row == {"source_ip": "172.16.2.20", "destination_ip": "203.0.113.7",
                   "source_port": 54022, "destination_port": 443, "protocol": "TCP",
                   "state": "ESTABLISHED", "timeout_seconds": 431999,
                   "original_bytes": 1024, "reply_bytes": 2048}


def test_missing_counters_and_icmp():
    udp, icmp = tracker.parse_conntrack(UDP + "\n" + ICMP6 + "\ninvalid")
    assert udp["state"] == "UNREPLIED" and udp["original_bytes"] is None
    assert icmp["source_ip"] == "2001:db8:1::20"
    assert icmp["source_port"] is None and icmp["destination_port"] is None
    assert icmp["protocol"] == "ICMPV6"


def test_lan_filter_alias_and_router_exclusion():
    networks, local = tracker.interface_networks(INTERFACES)
    rows = tracker.parse_conntrack("\n".join([
        NAT, UDP, ICMP6, NAT.replace("src=172.16.2.20", "src=198.51.100.3"),
        NAT.replace("src=172.16.2.20", "src=172.16.2.253"),
        NAT.replace("src=172.16.2.20", "src=172.16.3.20"),
    ]))
    neighbors = [{"ip": "172.16.2.20", "mac": "aa:bb:cc:dd:ee:ff", "interface": "lan0"}]
    leases = [{"address": "172.16.2.20", "mac": "11:22:33:44:55:66", "hostname": "stale"},
              {"address": "172.16.2.21", "mac": "aa:bb:cc:dd:ee:01", "hostname": "laptop"}]
    result = tracker.summarize(rows, networks, local, "lan0", neighbors, leases,
                               {"aa:bb:cc:dd:ee:ff": "Office & PC"})
    assert result["total_connections"] == 3
    assert result["devices"][0]["alias_hostname"] == "Office & PC"
    assert result["devices"][0]["hostname"] == ""
    assert result["devices"][1]["hostname"] == "laptop"
    limited = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, {}, limit=1)
    assert limited["truncated"] and limited["matching_connections"] == 3
    filtered = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, {}, client="172.16.2.21")
    assert filtered["matching_connections"] == 1 and filtered["total_connections"] == 3
    assert filtered["connections"][0]["source_ip"] == "172.16.2.21"


def test_overlapping_subnets_are_not_guessed():
    networks, _ = tracker.interface_networks(INTERFACES + [
        {"name": "vlan2", "addresses": ["172.16.2.1/25"]},
        {"name": "vlan3", "addresses": ["172.16.2.2/25"]},
    ])
    assert tracker.source_interface(ipaddress.ip_address("172.16.2.20"), networks) is None
    assert tracker.source_interface(ipaddress.ip_address("172.16.2.200"), networks) == "lan0"
    assert tracker.default_interface(networks, {}) == "lan0"
    assert tracker.default_interface({"eth2": set()}, {"interfaces": ["eth2"]}) == "eth2"
    assert tracker.default_interface({"eth2": set()}, {}) == ""


def test_endpoint_success_and_missing_dependency():
    async def exercise():
        with patch.object(app, "get_interfaces", AsyncMock(return_value=INTERFACES)), \
             patch.object(app, "_read_applied_config_json", return_value={}), \
             patch.object(app, "get_dashboard_neighbors", AsyncMock(return_value=[])), \
             patch.object(app, "_read_kea_leases", return_value=[]), \
             patch.object(tracker, "read_snapshot", AsyncMock(return_value=(tracker.parse_conntrack(NAT), []))):
            result = await app.lan_connections()
            assert result["available"] and result["interface"] == "lan0"
            assert result["total_connections"] == 1
        with patch.object(app, "get_interfaces", AsyncMock(return_value=INTERFACES)), \
             patch.object(app, "_read_applied_config_json", return_value={}), \
             patch.object(tracker, "read_snapshot", AsyncMock(return_value=([], ["missing conntrack", "missing conntrack"]))):
            result = await app.lan_connections()
            assert not result["available"] and result["warnings"] == ["missing conntrack"]
            assert result["interfaces"]
    asyncio.run(exercise())


def test_conntrack_command_is_read_only():
    from subprocess import CompletedProcess
    with patch.object(tracker.shutil, "which", return_value="/usr/sbin/conntrack"), \
         patch.object(tracker.subprocess, "run", return_value=CompletedProcess([], 0, NAT, "")) as run:
        assert tracker._read_family("ipv4")[0]["source_ip"] == "172.16.2.20"
        assert run.call_args.args[0] == ["/usr/sbin/conntrack", "-L", "-f", "ipv4", "-o", "extended"]
        assert run.call_args.kwargs["timeout"] == 8


def test_session_required():
    from fastapi.testclient import TestClient
    with patch.object(app, "valid_session", return_value=False):
        response = TestClient(app.app).get("/api/connections")
        assert response.status_code == 401


def test_source_device_groups_ipv4_and_ipv6_and_filters_before_limit():
    networks, local = tracker.interface_networks(INTERFACES)
    rows = tracker.parse_conntrack("\n".join([UDP, NAT, ICMP6]))
    neighbors = [
        {"ip": "172.16.2.20", "mac": "aa:bb:cc:dd:ee:ff", "interface": "lan0"},
        {"ip": "2001:0db8:0001::20", "mac": "AA:BB:CC:DD:EE:FF", "interface": "lan0"},
        {"ip": "172.16.2.21", "mac": "aa:bb:cc:dd:ee:ff", "interface": "dmz0"},
    ]
    leases = [{"address": "172.16.2.20", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "desktop"}]
    aliases = {"aa:bb:cc:dd:ee:ff": "Office PC"}
    all_rows = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, aliases)
    assert len(all_rows["devices"]) == 2
    grouped, unknown = all_rows["devices"]
    assert grouped["device_id"] == "mac:aa:bb:cc:dd:ee:ff"
    assert grouped["ips"] == ["172.16.2.20", "2001:db8:1::20"]
    assert grouped["alias_hostname"] == "Office PC" and grouped["connection_count"] == 2
    assert unknown["device_id"] == "ip:172.16.2.21"
    selected = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, aliases,
                                 device=grouped["device_id"], limit=2)
    assert selected["total_connections"] == 3 and selected["matching_connections"] == 2
    assert not selected["truncated"]
    assert [r["source_ip"] for r in selected["connections"]] == grouped["ips"]
    assert all(r["hostname"] == "desktop" for r in selected["connections"])
    fallback = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, aliases,
                                 device=unknown["device_id"])
    assert fallback["matching_connections"] == 1
    offline = tracker.summarize(rows, networks, local, "lan0", neighbors, leases, aliases,
                                 device="mac:11:22:33:44:55:66")
    assert offline["matching_connections"] == 0 and offline["connections"] == []
    assert len(offline["devices"]) == 2


def test_source_device_selection_normalization_and_api():
    from fastapi import HTTPException
    assert tracker.normalize_device("mac:AA:BB:CC:DD:EE:FF") == "mac:aa:bb:cc:dd:ee:ff"
    assert tracker.normalize_device("ip:2001:0db8:1::0020") == "ip:2001:db8:1::20"
    async def exercise():
        with patch.object(app, "get_interfaces", AsyncMock(return_value=INTERFACES)), \
             patch.object(app, "_read_applied_config_json", return_value={}), \
             patch.object(app, "get_dashboard_neighbors", AsyncMock(return_value=[
                 {"ip": "172.16.2.20", "mac": "aa:bb:cc:dd:ee:ff", "interface": "lan0"}])), \
             patch.object(app, "_read_kea_leases", return_value=[]), \
             patch.object(tracker, "read_snapshot", AsyncMock(return_value=(tracker.parse_conntrack(NAT + "\n" + UDP), []))):
            result = await app.lan_connections(device="mac:AA:BB:CC:DD:EE:FF")
            assert result["device"] == "mac:aa:bb:cc:dd:ee:ff"
            assert result["matching_connections"] == 1 and result["total_connections"] == 2
            assert result["connections"][0]["source_ip"] == "172.16.2.20"
            try:
                await app.lan_connections(device="mac:invalid")
            except HTTPException as exc:
                assert exc.status_code == 400
            else:
                raise AssertionError("invalid device accepted")
    asyncio.run(exercise())
