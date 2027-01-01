# Router Manager

**Native Rust edition (0.2.1, source preview):** See [RUST-EDITION.md](RUST-EDITION.md) for architecture, migration, build instructions and verification limitations.

A web-based Linux router manager with a Rust backend (Axum/Tokio) and the existing lightweight HTML/JavaScript frontend. Both monitoring and configuration are implemented in Rust. The runtime does not require Python or a separate configuration-engine service.

**Development disclosure:** This project's source code was developed using OpenAI's ChatGPT, with human direction, feedback, and testing. AI-generated code should be reviewed and tested before production use.

> **Project status:** Experimental. Test changes from a local console before using on a production router. This application can modify networking and firewall settings and may interrupt remote access.

## Screenshots

Screenshots of the Router Manager web interface. Public WAN addresses shown in these images have been replaced with [documentation-only example addresses](https://www.rfc-editor.org/rfc/rfc5737) (`203.0.113.0/24` and `198.51.100.0/24`).

### Dashboard

![Router dashboard with traffic monitoring and interface status](screenshots/dashboard.png)

### Connections

Open **Dashboard → Connections** to inspect the router's live Linux
connection-tracking table. Install the `conntrack` package first (see
Requirements). Select a LAN bridge, VLAN, wireless or physical interface with
an assigned IP network; the page defaults to `lan0` when available, otherwise
a LAN-named or Kea-configured interface, or prompts you to select one.

- See the original source IP and port, destination IP and port, protocol,
  tracked state and remaining timeout. Source/destination addresses are the
  original conntrack tuple, not the translated reply tuple.
- Device names and MAC addresses come from the live neighbor table and active
  Kea leases, including configured hostname aliases. Choose **Source device**
  to filter by hostname/alias, MAC and associated IP addresses. IPv4 and IPv6
  addresses with the same known MAC on the selected interface are grouped as
  one device; when the MAC is unknown, each source IP has its own entry. The
  selected device remains selected during refreshes, even when it has no
  active connections.
- Byte counters are shown only if the kernel already provides them.
- The page refreshes every five seconds while open; disable auto-refresh to
  inspect a snapshot. Large results are limited to 2,000 connection rows;
  select an individual source device to narrow the result.

This is a **read-only live view**, not a permanent history, DNS name lookup,
or packet capture. The source interface is inferred from live connected
subnets (longest prefix wins; equally specific overlapping subnets are
excluded). Router-owned source addresses are excluded. Connections initiated
from outside the selected network, untracked traffic, and traffic switched
locally without passing through the router's connection tracker are not
shown. It does not alter firewall rules, enable conntrack accounting, change
configuration files, or require Apply Changes.

### Connected devices and neighbors

Open **Dashboard → Neighbors** for the dedicated live ARP and DHCP client view. The main dashboard is under **Dashboard → Overview**. Its WAN Address card uses the active IPv4 default-route interface (or a conventional WAN interface when no usable default route is available). It prefers a live DHCP IPv4 address, including a private or carrier-grade NAT lease, then a public static IPv4 address. Additional private static management addresses are not displayed in this card; they remain visible under Interfaces. If neither kind of address exists, the card shows no WAN IPv4 address. Wireless configuration is under **Network → Interfaces → Wireless**. The Neighbors Source column identifies associated local AP clients by MAC address using `iw`, for example `ARP + DHCP + Wi-Fi (wlan0)`. Devices behind external access points cannot be identified by this method. Screenshots below show the earlier layout.

![ARP neighbors and DHCP clients](screenshots/neighbors-1.png)

![Additional connected devices and recent events](screenshots/neighbors-2.png)

### Bridges and VRRP

![Linux bridge management](screenshots/bridges.png)

![VRRP floating IP management](screenshots/floating-ips.png)

### Firewall and routing

![nftables firewall and NAT management](screenshots/firewall.png)

![Linux routing table](screenshots/routing.png)

### Kea DHCP

![DHCP server and high availability settings](screenshots/dhcp-settings.png)

![DHCP reservations](screenshots/dhcp-reservations.png)

## Features

- **Monitoring:** View network interface and system status.
- **Interfaces, bridges, and VLANs:** Inspect existing Linux devices and stage supported network configuration changes. Firewall enablement checkboxes are available on these pages.
- **No IP address (Layer 2):** Select No IP address on an Ethernet/other interface, bridge, VLAN or wireless interface to clear all configured IPv4/IPv6 addresses and disable DHCP, link-local addresses and IPv6 router advertisements. The device, link state, bridge membership and VLAN attachments are retained. For safety, loopback cannot be cleared. Changes are staged until Apply; clearing a management or WAN address can disconnect the router. Separately configured static routes, Kea DHCP server settings and VRRP floating IPs are not deleted automatically; review them independently. If you use custom networkd files, wildcard matches, or drop-ins that override Router Manager, review those as well to ensure they do not re-enable addressing.
- **DHCP plus static addresses:** Bridges and VLANs can obtain their main IPv4 address by DHCP and also have additional persistent IPv4 or IPv6 static addresses. Add/edit the interface, select DHCP, and enter one CIDR per line under Additional static IP addresses. The DHCP lease is not copied into a static setting. Save and Apply Changes to activate; clearing the list removes the extra addresses while keeping DHCP enabled.
- **Routing:** View routes and manage supported static routes using systemd-networkd.
- **DHCPv4:** Configure Kea DHCP server settings, address pool, gateway, lease lifetime, domain, up to three DNS servers, and MAC-based IP address reservations; inspect leases.
- **Firewall:** Inspect nftables chains and rules; configure source NAT (by IPv4 CIDR or incoming interface) and TCP/UDP port forwarding.
- **Configuration management:** Save pending changes, apply or undo them, and download/restore `config.json` backups.
- **System controls:** Reboot and shut down the router from the web interface.
- **Administrator login:** Password-protected UI and API, signed session cookies, and a sign-out action.

## Requirements

- Linux using systemd and systemd-networkd.
- A current stable Rust toolchain and Cargo to build from source; registry access for the initial build. A Rust compiler is not required at runtime.
- iproute2, nftables, curl and systemctl.
- conntrack for the Connections page.
- Kea DHCPv4 for DHCP; compatible HA/hook libraries for optional clustering.
- keepalived for VRRP; iw, hostapd and wpasupplicant for wireless features.
- Root privileges for the installed management service.

Typical Debian/Ubuntu dependencies (package names may differ by release):

```bash
sudo apt update
sudo apt install build-essential iproute2 nftables curl openssl conntrack \
  kea-dhcp4-server keepalived iw hostapd wpasupplicant
```

## Build and installation

Build and run tests as an ordinary user with a current stable Rust toolchain.
This source preview has **not been compiled or integration tested** in the
authoring environment. Do not install if the build or tests fail. Use a
disposable or spare router with console access first.

```bash
unzip linux-router-native-rust.zip
cd linux-router
cargo test --manifest-path rust/Cargo.toml
cargo build --release --manifest-path rust/Cargo.toml
sudo bash install-router-manager-local.sh
```

The installer installs the Rust executable, UI and service files, retaining the
existing data and authentication paths. It prompts for a password on first
installation. No Python packages or Python service are needed. See
[RUST-EDITION.md](RUST-EDITION.md) for backup and rollback details.

The login username is `admin`. Change the administrator password with:

```bash
sudo /usr/local/lib/router-manager/router-manager --set-password
```

Open `https://ROUTER_IP/` (TCP 443). The previous port 80 management listener
is disabled; there is no HTTP redirect or plaintext login. Existing passwords
and config.json are preserved, but users must sign in again. See the certificate
setup below before opening the page.

### HTTPS certificate setup

The installer creates a unique local CA and a one-year server certificate on
first installation. It includes localhost, the router hostname/FQDN, and
currently assigned global IPv4/IPv6 addresses as certificate identities.
It keeps the existing certificate on subsequent installations.

1. Using trusted local console access, obtain the **public CA** at
   `/etc/router-manager/tls/ca.pem`. Confirm its fingerprint on the router:

   ```bash
   sudo openssl x509 -in /etc/router-manager/tls/ca.pem -noout -fingerprint -sha256
   ```

2. Transfer only that public CA certificate through a trusted channel to the
   administrator's computer. Verify its fingerprint, then import it into the
   appropriate trusted CA store for the browser/OS. Do not bypass certificate
   warnings or trust certificates received from unknown sources.
3. Browse to the router's IP address or hostname included in the certificate.

Add extra DNS names or floating addresses **when first generating the
certificate**, for example:

```bash
sudo ROUTER_MANAGER_TLS_EXTRA_SAN="DNS:router.example.lan,IP:172.16.2.254" bash install-router-manager-local.sh
```

For a custom certificate, provision `server.pem` (leaf and any intermediates),
`server.key` (unencrypted PEM private key), and `ca.pem` (trusted public CA
bundle) in `/etc/router-manager/tls/` before installing. Use
`ROUTER_MANAGER_TLS_HEALTH_NAME=router.example.lan` when the certificate does
not cover localhost; the installer validates the named certificate via a local
loopback connection. All files are owned and protected by root; do not share
the private key.

Certificates are not automatically renewed. The generated CA signing key is
discarded after first issuance. Before the generated certificate expires or if
new addresses are needed, back up and move the existing TLS directory to a
root-only location, then rerun the installer from the local console to create
a new CA and certificate. Verify and distribute the new CA to administration
clients and the DHCP backup, then remove the old CA from their trust stores.
For custom certificates, renew using your certificate provider and restart
Router Manager. Do not commit certificates, private keys, or HA tokens to Git.

Limit TCP 443 to the management network and HA peer as appropriate. Check your
existing firewall before installation; the installer does not open WAN ports.

### Service management

```bash
sudo systemctl status router-manager
sudo systemctl restart router-manager
sudo systemctl stop router-manager
sudo journalctl -u router-manager -f
```

For manual troubleshooting, stop the service before running the binary in
`/usr/local/lib/router-manager`.

## Configuration files

| Path | Purpose |
| --- | --- |
| `/usr/local/lib/router-manager/router-manager` | Native Rust executable |
| `/usr/local/lib/router-manager/index.html` | Web UI |
| `/etc/systemd/system/router-manager.service` | Main systemd service |
| `/var/lib/router-manager/config.json` | Applied settings and pending draft |
| `/var/lib/router-manager/auth.json` | Private administrator authentication data |
| `/etc/router-manager/tls/server.pem` | HTTPS certificate/chain |
| `/etc/router-manager/tls/server.key` | HTTPS private key (root only) |
| `/etc/router-manager/tls/ca.pem` | Public CA certificate for management clients |
| `/etc/router-manager/kea-sync-ca.pem` | Primary CA bundle (backup only) |
| `/etc/systemd/network/` | systemd-networkd configuration |
| `/etc/kea/kea-dhcp4.conf` | Kea DHCPv4 configuration |
| `/etc/nftables.conf` | Main nftables configuration |
| `/etc/nftables.d/router-manager.nft` | Router Manager-owned nftables tables |
| `/etc/router-manager/wireless/` | Wireless configuration |
| `/etc/keepalived/router-manager-vrrp.conf` | VRRP configuration |

Startup imports networkd files and preserves pending changes. Arbitrary
networkd drop-ins, wildcard matches and externally managed firewall rules are
not fully editable. Back up and review them before Apply.

## Making changes

1. Open the relevant management page.
2. Edit the configuration and save the draft.
3. Review pending changes.
4. Click **Apply Changes** to activate them, or **Undo Changes** to discard the draft.

Configuration restore is staged first; it is not applied until **Apply Changes** is pressed. Reboot and shutdown actions execute separately and do not use the draft workflow.

**Caution:** Network changes can disconnect the management session. Back up your current configuration and use local console access for initial testing.

## Security

**Do not expose this application to the public internet.** The UI and configuration API use HTTPS with TLS 1.2/1.3 and secure session cookies. Encryption does not make this root service safe for public exposure. Use a verified CA/certificate and restrict access to a trusted management network.

Recommended precautions:

- Restrict access to a trusted management network using an independent firewall policy.
- Verify and trust the correct management CA and require the certificate to match the router address.
- Do not expose the service on the WAN interface.
- Back up `/etc/systemd/network/`, `/etc/nftables.conf`, `/etc/kea/`, and `/var/lib/router-manager/config.json` before making major changes.
- Keep an out-of-band or local console available when applying network and firewall changes.

## Troubleshooting

**Service does not start:**

```bash
sudo systemctl status router-manager
sudo journalctl -u router-manager -n 100 --no-pager
```

**Port 443 is in use:**

```bash
sudo ss -ltnp '( sport = :443 )'
```

**Firewall apply fails:** Confirm `nft` is installed, inspect the generated configuration, and check syntax without loading rules:

```bash
sudo nft -c -f /etc/nftables.conf
```

**DHCP validation fails:** Check the Kea service account and configuration permissions; the service commonly runs as `_kea` on Ubuntu.

## Limitations

- Designed around systemd-networkd, nftables, and Kea DHCPv4, not NetworkManager, firewalld, or iptables-only setups.
- Some externally provisioned interfaces and advanced nftables constructs are not fully supported for editing/deletion.
- Physical NIC hardware cannot be deleted; only its configuration can be removed or the interface disabled.
- Live deployment, rollback behavior, and compatibility with complex existing rulesets require testing on the target router.

## Contributing

Issues and pull requests are welcome. When reporting a bug, include the Linux distribution/version, relevant service logs, and a **redacted** example configuration. Remove passwords, public IP addresses, and other sensitive details before sharing.

## License

Router Manager is licensed under the **GNU General Public License version 3 or (at your option) any later version** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full GNU GPLv3 text.

You may use, modify, and redistribute this software under the terms of the GNU GPL, provided you comply with its conditions, including applicable source-code and license-notice obligations. This software is provided **without warranty**, as described in the license.

### DHCP lease alias hostnames

Open **DHCP → Active Leases** to view leases independently of **DHCP → Configuration**.

The Active DHCP Leases table provides an editable **Alias hostname** field for each
active Kea lease. Enter a hostname and click **Save**; clear it and click **Save**
to remove the alias. Aliases are stored immediately in
`/var/lib/router-manager/config.json` as `dhcp_lease_aliases`, a mapping from
normalized MAC addresses to alias hostnames. They survive lease expiration,
reassignment, application restarts, and applying other staged changes.
This is display-only metadata; it does not alter Kea reservations, client-supplied
hostnames, or DNS records. Only active leases appear in the table.

DHCP lease aliases accept arbitrary Unicode characters, punctuation and whitespace. Aliases are stored exactly as entered (an empty string removes the alias). They are display labels, not DNS hostnames.

### Kea memfile lease visibility

The DHCP Active Leases view now reads `/var/lib/kea/kea-leases4.csv.2`
(the LFC snapshot) followed by `/var/lib/kea/kea-leases4.csv` (the active
journal). Rows are reconciled by IPv4 address; newer rows override older
records, including expired and non-active records. Only unexpired leases in
state 0 are displayed. This is read-only and does not change Kea's lease
database or restart the DHCP service. The implementation is tailored to the
observed `.2` + primary-file layout; for other LFC intermediate states,
a Kea lease-query API is preferable for a fully authoritative view.

### Dashboard LAN Clients count

The LAN Clients card counts distinct MAC addresses (falling back to IP if no MAC) from the combined Neighbors data: lan0 ARP entries plus active Kea DHCP leases. A device appearing in both sources is counted once. DHCP-only leases whose interface cannot be inferred are included.

### Interface firewall behavior (strict ingress)

When an interface firewall checkbox is enabled and **Apply Changes** is used,
Router Manager creates nftables `inet` **input** and **forward** base chains
with `policy drop`. Traffic **entering** on a selected protected interface
is allowed only when conntrack state is `established` or `related`. Traffic
entering on other interfaces is explicitly accepted by these managed chains.
Disabling all interface checkboxes restores `policy accept` in these chains.

**WARNING:** New connections to the router (including its web UI),
new forwarded traffic, and DHCP requests arriving on a protected interface
will be blocked. NAT and port-forward entries do **not** override this rule.
Do not protect a management or LAN interface until explicit allow rules are
available. Apply only from a local console or with independent recovery access.
Other nftables base chains can still independently drop traffic; an `accept`
verdict in one base chain does not override drops in another.

## Floating IPs for router clusters (VRRP)

The **Network → Floating IPs** page manages VRRP virtual IP addresses on any
existing Ethernet interface, bridge or VLAN. Requires `keepalived` installed on
both cluster routers (`sudo apt install keepalived`). The installer adds a
**separate** `router-manager-vrrp.service` and does not replace the system's
existing keepalived service. Do not run a second keepalived daemon controlling
identical VRIDs/VIPs; disable the conflicting service manually if applicable.

On both nodes enter the **same floating IP/CIDR, interface and VRID** and use
different priorities (e.g. 150 primary, 100 secondary). Configure local unicast
source and remote peer addresses on each node if multicast VRRP is not allowed.
The VIP must not be configured as a static address in systemd-networkd. VRRP
protocol 112 must be allowed between routers by nftables; otherwise both nodes
may become MASTER. IPv4 VRRP requires layer-2 adjacency; floating IPs are not
synchronized between different broadcast domains. Avoid using the same VRID
for multiple independent instances on the same interface.

Click **Apply VRRP** to validate and activate immediately; this is independent
of the general networkd Apply. Configuration persists in
`/var/lib/router-manager/config.json`, and generated keepalived configuration
is written to `/etc/keepalived/router-manager-vrrp.conf`. The dedicated service
is enabled after a successful nonempty configuration. The UI's VIP presence
status is an address observation, not an authoritative VRRP state report.

**Important:** VRRP only moves an IP address. It does not synchronize DHCP
leases, firewall connection tracking, NAT state, routes, or application data.
Test failover and failback on a nonproduction network before relying on it.

### Optional Kea DHCP HA (experimental)

In DHCP > Kea Configuration, select **Enable High Availability** to use Kea
hot-standby HA. Default is **off**; standalone DHCP is unchanged. Select
Primary on one router and Backup on the other; enter the **other** router's
permanent IPv4 address. The local endpoint is discovered from the selected
DHCP listening interface; floating VRRP IPs in Router Manager are excluded.
The interface must have exactly one eligible permanent IPv4 address.

Requires Kea HA and lease-commands hook libraries (`libdhcp_ha.so` and
`libdhcp_lease_cmds.so`). Both nodes must have the same subnet, pool,
reservations, and lease settings. Kea HA exchanges control traffic over
HTTP TCP/8000 bound to each router's permanent address. **Restrict inbound
TCP/8000 to the peer router in nftables before enabling HA; the generated
control socket does not configure authentication or TLS.** Do not expose it
on WAN or an untrusted LAN. Permit peer traffic in both directions. Check
Kea logs and HA state before relying on failover. The feature is not tested
against a live Kea installation and may require changes for your Kea version.

The HA endpoint is selected at Apply/startup; changing interface addresses
requires regenerating the Kea configuration. Kea HA lease replication and Router Manager configuration synchronization are separate mechanisms; see below.

## Optional Kea HA DHCP configuration HTTPS pull

See `HTTP-KEA-SYNC.md`. The HA backup pulls shared Kea DHCP settings from the HA primary every 60 seconds by default. Local interface, HA role, HA peer IP and sync settings are preserved. The primary exports only shared DHCP settings via a bearer-token-protected read-only HTTPS endpoint on TCP 443. The backup must trust the primary CA and verify its permanent IPv4 identity. A candidate is validated before activation, with best-effort rollback if service activation fails. Restrict TCP 443 to known peers and administrators; never expose this endpoint to the internet.

### Automatic HTTPS pull on HA backup

When Kea HA is enabled with Backup role, Router Manager automatically polls the primary permanent IPv4 from the existing HA peer setting every 60 seconds. There is no separate sync checkbox or address field. Set up the shared bearer token and primary CA bundle as described in `HTTP-KEA-SYNC.md`. The backup rejects untrusted or mismatched certificates and never falls back to HTTP. Kea’s independent ports 8000 and 8001 remain unchanged.
