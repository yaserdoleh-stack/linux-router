import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
import app


EXTRAS = ["192.168.100.2/24", "2001:db8::2/64"]
BRIDGE = {"name": "wan0", "addresses": ["203.0.113.22/24"], "members": ["eth2"], "stp_enabled": False}
VLAN = {"name": "wan0.12", "addresses": ["203.0.113.22/24"], "mtu": 1500, "parent": "wan0", "vlan_id": 12}


def test_dhcp_config_includes_every_static_address():
    for writer in (app.bridge_network_content, app.vlan_network_content):
        content = writer("wan0", "dhcp", "203.0.113.22/24", EXTRAS)
        assert "DHCP=ipv4\n" in content
        assert "203.0.113.22" not in content
        for addr in EXTRAS:
            assert "Address=" + addr in content
        assert app._networkd_address_state(content) == {
            "address_mode": "dhcp", "primary": None, "additional_addresses": EXTRAS}
    static = app.bridge_network_content("wan0", "static", "192.0.2.1/24", EXTRAS)
    assert app._networkd_address_state(static) == {
        "address_mode": "static", "primary": "192.0.2.1/24", "additional_addresses": EXTRAS}


def test_keeps_dhcp_v6_and_existing_networkd_options():
    content = ("[Match]\nName=wan0\n\n[Network]\nDHCP=yes\nVLAN=wan0.12\n"
               "DNS=192.0.2.53\nAddress=192.168.100.2/24\n\n[Link]\nMTUBytes=1492\n"
               "[DHCPv4]\nRouteMetric=200\n\n[Route]\nDestination=198.51.100.0/24\nGateway=192.0.2.1\n")
    updated = app._replace_networkd_address_settings("wan0", content, "dhcp", None, EXTRAS)
    assert "DHCP=yes" in updated
    for value in ["VLAN=wan0.12", "DNS=192.0.2.53", "MTUBytes=1492", "RouteMetric=200", "Gateway=192.0.2.1"]:
        assert value in updated
    assert app._networkd_address_state(updated)["additional_addresses"] == EXTRAS
    cleared = app._replace_networkd_address_settings("wan0", updated, "dhcp", None, [])
    assert app._networkd_address_state(cleared) == {
        "address_mode": "dhcp", "primary": None, "additional_addresses": []}
    assert "VLAN=wan0.12" in cleared and "DHCP=yes" in cleared


def test_preserve_extended_address_options_and_primary_order():
    content = "[Match]\nName=wan0\n[Network]\nDHCP=ipv4\n[Address]\nAddress=192.168.100.2/24\nLabel=wan0:mgmt\n"
    updated = app._replace_networkd_address_settings("wan0", content, "static", "192.168.100.2/24", ["192.0.2.1/24"])
    assert "Label=wan0:mgmt" in updated
    assert app._networkd_address_state(updated) == {
        "address_mode": "static", "primary": "192.168.100.2/24", "additional_addresses": ["192.0.2.1/24"]}
    cleared = app._replace_networkd_address_settings("wan0", updated, "dhcp", None, [])
    assert "Label=wan0:mgmt" not in cleared
    assert app._networkd_address_state(cleared)["additional_addresses"] == []


def test_partial_edit_does_not_turn_dhcp_lease_into_static_or_lose_first_extra():
    content = app.bridge_network_content("wan0", "dhcp", None, EXTRAS)
    assert app._address_update_values(content, BRIDGE, app.BridgeUpdate(stp=True)) == ("dhcp", None, EXTRAS)
    assert app._address_update_values(content, VLAN, app.VlanUpdate(mtu=1400, additional_addresses=[])) == ("dhcp", None, [])
    assert app._address_update_values(content, VLAN, app.VlanUpdate(address_mode="static", address=EXTRAS[0])) == (
        "static", EXTRAS[0], EXTRAS[1:])
    fallback = app._networkd_address_state(None, {**VLAN, "dynamic_ipv4_addresses": VLAN["addresses"]})
    assert fallback == {"address_mode": "dhcp", "primary": None, "additional_addresses": []}


def test_invalid_secondary_is_rejected():
    for invalid in (["invalid"], ["192.0.2.1/24"], [f"10.0.0.{n}/24" for n in range(1, 34)]):
        try:
            app.vlan_network_content("wan0.12", "static", "192.0.2.1/24", invalid)
        except HTTPException as exc:
            assert exc.status_code == 400
        else:
            raise AssertionError("invalid additional address accepted")


def test_create_edit_and_reopen_with_real_temporary_config_json():
    async def exercise():
        with TemporaryDirectory() as temp:
            temp = Path(temp)
            live, stage, root = temp / "network", temp / ".workspace", temp / "config.json"
            live.mkdir()
            root.write_text(json.dumps({"version": 1, "files": {}, "routes": []}))
            external = live / "30-wan0.network"
            external.write_text("[Match]\nName=wan0\n[Network]\nDHCP=ipv4\nAddress=192.168.100.2/24\nVLAN=wan0.12\n")
            with patch.multiple(app, NETWORKD_DIR=live, NETWORKD_STAGING_DIR=stage,
                                NETWORKD_STAGING_MARKER=stage / ".initialized",
                                APPLIED_CONFIG_JSON=root, PENDING_CONFIG_JSON=temp / "pending.json",
                                NETWORKD_BACKUP_DIR=temp / "backup"), \
                 patch.object(app, "ensure_networkd_dir", side_effect=lambda base=None: (base or live).mkdir(parents=True, exist_ok=True)), \
                 patch.object(app, "get_bridges", AsyncMock(return_value=[BRIDGE])), \
                 patch.object(app, "get_vlans", AsyncMock(return_value=[VLAN])):
                # External exact match is read before any modification.
                assert await app.bridge_configured_addresses("wan0") == {
                    "address_mode": "dhcp", "primary": None, "additional_addresses": EXTRAS[:1]}
                result = await app.update_bridge("wan0", app.BridgeUpdate(address_mode="dhcp", additional_addresses=EXTRAS))
                assert result["staged"]
                pending = json.loads(root.read_text())["pending"]["files"]
                bridge_content = pending["05-router-manager-wan0.network"]
                assert "VLAN=wan0.12" in bridge_content and "DHCP=ipv4" in bridge_content
                assert "2001:db8::2/64" not in external.read_text()
                # Re-open the form before Apply (no live interface changes).
                assert (await app.bridge_configured_addresses("wan0"))["additional_addresses"] == EXTRAS
                await app.create_vlan(app.VlanCreate(name="wan0.12", parent="wan0", vlan_id=12,
                                                      address_mode="dhcp", additional_addresses=EXTRAS))
                await app.create_bridge(app.BridgeCreate(name="newbridge", address_mode="dhcp",
                                                        additional_addresses=EXTRAS))
                pending = json.loads(root.read_text())["pending"]["files"]
                assert app._networkd_address_state(pending["05-router-manager-wan0.12.network"])["additional_addresses"] == EXTRAS
                assert app._networkd_address_state(pending["05-router-manager-newbridge.network"])["additional_addresses"] == EXTRAS
                vlan_netdev = pending["05-router-manager-wan0.12.netdev"]
                await app.update_vlan("wan0.12", app.VlanUpdate(mtu=1492))
                assert (await app.vlan_configured_addresses("wan0.12"))["additional_addresses"] == EXTRAS
                await app.update_vlan("wan0.12", app.VlanUpdate(additional_addresses=[]))
                assert await app.vlan_configured_addresses("wan0.12") == {
                    "address_mode": "dhcp", "primary": None, "additional_addresses": []}
                pending = json.loads(root.read_text())["pending"]["files"]
                assert pending["05-router-manager-wan0.12.netdev"] == vlan_netdev
                assert "MTUBytes=1492" in pending["05-router-manager-wan0.12.network"]
                assert "DHCP=ipv4" in pending["05-router-manager-wan0.12.network"]
                assert not (live / "05-router-manager-wan0.12.network").exists()
                # Simulate missing temporary workspace, durable draft still works.
                (stage / ".initialized").unlink()
                assert (await app.bridge_configured_addresses("wan0"))["additional_addresses"] == EXTRAS
                # Existing Apply path writes the exact persisted draft to networkd.
                app._sync_managed_networkd_files(pending)
                assert (live / "05-router-manager-wan0.network").read_text() == bridge_content
                assert (live / "05-router-manager-wan0.12.network").read_text() == pending["05-router-manager-wan0.12.network"]
    asyncio.run(exercise())
