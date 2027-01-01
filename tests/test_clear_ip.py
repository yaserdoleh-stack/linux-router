import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
import app
import wireless_manager as wm


NO_IP = {"address_mode": "none", "primary": None, "additional_addresses": []}


def assert_no_ip(content):
    assert app._networkd_address_state(content) == NO_IP
    for line in app.NO_IP_SETTINGS:
        assert line in content
    assert "[Address]" not in content
    assert not any(line.strip().startswith("Address=") for line in content.splitlines())


def test_none_creation_clears_all_addresses():
    for writer in (app.bridge_network_content, app.vlan_network_content):
        result = writer("wan0", "none", "192.0.2.1/24", ["192.168.1.2/24", "2001:db8::2/64"])
        assert_no_ip(result)
    assert_no_ip(app.interface_network_content("eth2", "none", None, 1500, bridge="wan0"))


def test_clear_dhcp_ipv6_static_and_autoconf_preserves_layer2():
    content = ("[Match]\nName=wan0\n[Link]\nMTUBytes=1492\n\n[Network]\nDHCP=yes\n"
               "KeepConfiguration=yes\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n"
               "Address=192.168.1.2/24\nAddress=2001:db8::2/64\nGateway=192.0.2.1\nDNS=192.0.2.53\n"
               "VLAN=wan0.12\nBridge=br0\n[Address]\nAddress=198.51.100.7/24\nLabel=wan0:mgmt\n"
               "[Route]\nDestination=198.51.100.0/24\n")
    cleared = app._replace_networkd_address_settings("wan0", content, "none", "192.0.2.1/24", ["192.0.2.3/24"])
    assert_no_ip(cleared)
    for old in ("DHCP=yes", "KeepConfiguration=yes", "LinkLocalAddressing=ipv6", "IPv6AcceptRA=yes", "Gateway=192.0.2.1", "DNS=192.0.2.53", "Label=wan0:mgmt"):
        assert old not in cleared
    for keep in ("VLAN=wan0.12", "Bridge=br0", "MTUBytes=1492", "[Route]", "Destination=198.51.100.0/24"):
        assert keep in cleared
    # Re-enable DHCP after a clear; don't retain the generated no-IP flags.
    restored = app._replace_networkd_address_settings("wan0", cleared, "dhcp", None, ["192.168.1.2/24"])
    assert "DHCP=ipv4" in restored and "Address=192.168.1.2/24" in restored
    assert all(line not in restored for line in app.NO_IP_SETTINGS)
    assert "VLAN=wan0.12" in restored
    assert app._networkd_address_state(restored)["address_mode"] == "dhcp"


def test_none_partial_edit_does_not_restore_old_live_ip():
    saved = app.bridge_network_content("lan0", "none", None)
    live = {"addresses": ["172.16.2.1/24"], "dynamic_ipv4_addresses": ["172.16.2.1/24"]}
    for model in (app.InterfaceUpdate, app.BridgeUpdate, app.VlanUpdate):
        assert app._address_update_values(saved, live, model()) == ("none", None, [])
        assert app._address_update_values(saved, live, model(address_mode="none", address="172.16.2.1/24", additional_addresses=["192.168.1.2/24"])) == ("none", None, [])


def test_wireless_no_ip_client_ap_bridged_and_disabled():
    for mode in ("client", "access_point"):
        for enabled in (True, False):
            cfg = wm.validate("wlan0", {"mode": mode, "enabled": enabled, "ssid": "test",
                                        "password": "12345678", "address_mode": "none",
                                        "address": "192.0.2.1/24", "gateway": "192.0.2.254"})
            assert_no_ip(wm._networkd_config("wlan0", cfg))
            assert cfg["address"] == "" and cfg["gateway"] == ""
    cfg = wm.validate("wlan0", {"mode": "access_point", "ssid": "test", "password": "12345678",
                               "bridge": "lan0", "address_mode": "dhcp"})
    assert_no_ip(wm._networkd_config("wlan0", cfg))
    assert "Bridge=lan0" in wm._networkd_config("wlan0", cfg)


def test_stage_apply_and_reopen_all_wired_types_and_guard_loopback():
    async def exercise():
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            live, stage, root = temp / "network", temp / ".workspace", temp / "config.json"
            live.mkdir()
            physical = {"name": "eth2", "category": "ethernet", "mtu": 1500, "addresses": ["192.0.2.1/24"]}
            bridge = {"name": "wan0", "category": "bridges", "members": ["eth2"], "stp_enabled": False,
                      "addresses": ["192.0.2.2/24"], "mtu": 1500}
            vlan = {"name": "wan0.12", "category": "vlans", "vlan_id": 12, "parent": "wan0",
                    "addresses": ["203.0.113.1/24"], "mtu": 1500}
            lo = {"name": "lo", "category": "other", "addresses": ["127.0.0.1/8", "::1/128"], "mtu": 65536}
            member_name = "05-router-manager-wan0-member-eth2.network"
            bridge_name = "05-router-manager-wan0.network"
            vlan_name = "05-router-manager-wan0.12.network"
            previous = {
                member_name: "[Match]\nName=eth2\n[Network]\nBridge=wan0\nAddress=192.0.2.1/24\n",
                bridge_name: "[Match]\nName=wan0\n[Network]\nDHCP=ipv4\nVLAN=wan0.12\nAddress=192.0.2.2/24\n",
                vlan_name: "[Match]\nName=wan0.12\n[Network]\nDHCP=yes\nAddress=192.168.1.2/24\n",
            }
            for name, content in previous.items():
                (live / name).write_text(content)
            root.write_text(json.dumps({"version": 1, "files": previous, "routes": []}))
            with patch.multiple(app, NETWORKD_DIR=live, NETWORKD_STAGING_DIR=stage,
                                NETWORKD_STAGING_MARKER=stage / ".initialized",
                                APPLIED_CONFIG_JSON=root, PENDING_CONFIG_JSON=temp / "pending.json",
                                NETWORKD_BACKUP_DIR=temp / "backup"), \
                 patch.object(app, "ensure_networkd_dir", side_effect=lambda base=None: (base or live).mkdir(parents=True, exist_ok=True)), \
                 patch.object(app, "get_interfaces", AsyncMock(return_value=[physical, bridge, vlan, lo])), \
                 patch.object(app, "get_bridges", AsyncMock(return_value=[bridge])), \
                 patch.object(app, "get_vlans", AsyncMock(return_value=[vlan])), \
                 patch.object(app, "_remove_legacy_route_service", AsyncMock()), \
                 patch.object(app, "networkd_reload", AsyncMock()) as reload:
                await app.update_interface("eth2", app.InterfaceUpdate(address_mode="none"))
                await app.update_bridge("wan0", app.BridgeUpdate(address_mode="none"))
                await app.update_vlan("wan0.12", app.VlanUpdate(address_mode="none"))
                assert await app.interface_configured_addresses("eth2") == NO_IP
                assert await app.bridge_configured_addresses("wan0") == NO_IP
                assert await app.vlan_configured_addresses("wan0.12") == NO_IP
                draft = json.loads(root.read_text())["pending"]["files"]
                for name, content in previous.items():
                    assert (live / name).read_text() == content  # no IP removal before Apply
                    assert_no_ip(draft[name])
                assert "Bridge=wan0" in draft[member_name]
                assert "VLAN=wan0.12" in draft[bridge_name]
                try:
                    await app.update_interface("lo", app.InterfaceUpdate(address_mode="none"))
                except HTTPException as exc:
                    assert exc.status_code == 400
                else:
                    raise AssertionError("loopback must not be cleared")
                applied = await app.apply_staged_networkd()
                assert set(applied) == {"eth2", "wan0", "wan0.12"}
                assert reload.await_count == 1
                saved = json.loads(root.read_text())
                assert "pending" not in saved
                for name in previous:
                    assert_no_ip((live / name).read_text())
                    assert saved["files"][name] == draft[name]
                assert await app.interface_configured_addresses("eth2") == NO_IP
                assert await app.bridge_configured_addresses("wan0") == NO_IP
                assert await app.vlan_configured_addresses("wan0.12") == NO_IP
    asyncio.run(exercise())
