#!/usr/bin/env bash
set -euo pipefail
if (( EUID != 0 )); then echo "Build and test as an ordinary user, then run this installer with sudo." >&2; exit 1; fi
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET=/usr/local/lib/router-manager
UNIT_DIR=/etc/systemd/system
TLS_DIR=/etc/router-manager/tls
TLS_HEALTH_NAME="${ROUTER_MANAGER_TLS_HEALTH_NAME:-localhost}"
BIN="$HERE/rust/target/release/router-manager"
[[ -x "$BIN" ]] || { echo "First run cargo test --manifest-path rust/Cargo.toml && cargo build --release --manifest-path rust/Cargo.toml without sudo." >&2; exit 1; }
for f in router-manager.service router-manager-vrrp.service; do [[ -f "$HERE/$f" ]] || exit 1; done
for dep in curl openssl ip ss; do
  command -v "$dep" >/dev/null || { echo "Install $dep before running the installer." >&2; exit 1; }
done

# Generate an independent local CA/leaf pair once. The CA private key is
# temporary and is not retained on the router; only the server key remains.
generate_tls() (
  set -euo pipefail
  umask 077
  local dir="$1" parent tmp host fqdn addresses addr san extras value
  parent="$(dirname -- "$dir")"
  tmp="$(mktemp -d "$parent/.tls-new.XXXXXXXX")"
  trap 'rm -rf -- "$tmp"' EXIT
  host="$(hostname)"
  fqdn="$(hostname -f 2>/dev/null || true)"
  san="DNS:localhost,IP:127.0.0.1,IP:::1"
  for value in "$host" "$fqdn"; do
    if [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ && "$value" != localhost ]]; then
      san+=",DNS:$value"
    fi
  done
  # Include currently assigned global addresses; link-local zone-qualified
  # addresses are not certificate identities. SANs are explicit, not wildcards.
  addresses="$(ip -o addr show scope global)"
  while read -r addr; do
    [[ -z "$addr" ]] && continue
    [[ "$addr" =~ ^[0-9A-Fa-f:.]+$ ]] || { echo "Invalid local IP in certificate setup" >&2; exit 1; }
    san+=",IP:$addr"
  done < <(awk '{split($4,a,"/"); print a[1]}' <<<"$addresses" | sort -u)
  # Optional comma-separated additional DNS/IP SANs (e.g. a standby VRRP VIP).
  extras="${ROUTER_MANAGER_TLS_EXTRA_SAN:-}"
  if [[ -n "$extras" ]]; then
    local -a entries
    IFS=',' read -r -a entries <<< "$extras"
    for value in "${entries[@]}"; do
      if [[ "$value" =~ ^DNS:[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ || "$value" =~ ^IP:[0-9A-Fa-f:.]+$ ]]; then
        san+=",$value"
      else
        echo "Invalid additional TLS identity: $value (use DNS:name or IP:address)" >&2; exit 1
      fi
    done
  fi
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -subj '/CN=Router Manager Local CA' -keyout "$tmp/ca.key" -out "$tmp/ca.pem" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash'
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -subj '/CN=Router Manager' -keyout "$tmp/server.key" -out "$tmp/server.csr"
  cat >"$tmp/server.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=$san
EXT
  openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 365 -sha256 -extfile "$tmp/server.ext" -out "$tmp/server.pem"
  openssl verify -purpose sslserver -verify_hostname localhost -CAfile "$tmp/ca.pem" "$tmp/server.pem"
  rm -f "$tmp/ca.key" "$tmp/server.csr" "$tmp/server.ext"
  chmod 0700 "$tmp"
  chmod 0600 "$tmp/server.key"
  chmod 0644 "$tmp/server.pem" "$tmp/ca.pem"
  # Do not overwrite existing certs even if another installer ran concurrently.
  [[ ! -e "$dir" && ! -L "$dir" ]] || { echo "TLS directory already exists; refusing replacement" >&2; exit 1; }
  mv -T -- "$tmp" "$dir"
  echo "Generated local TLS certificate. Trust the public CA at $dir/ca.pem."
)

validate_tls() {
  local dir="$1" health="$2" key_public cert_public
  if [[ ! -d "$dir" || ! -s "$dir/server.pem" || ! -s "$dir/server.key" || ! -s "$dir/ca.pem" ]]; then
    echo "Incomplete TLS configuration in $dir; restore all three PEM files or use a fresh TLS directory." >&2
    return 1
  fi
  chmod 0700 "$dir"
  chmod 0600 "$dir/server.key"
  key_public="$(openssl pkey -in "$dir/server.key" -passin pass: -pubout)" || return 1
  cert_public="$(openssl x509 -in "$dir/server.pem" -pubkey -noout)" || return 1
  [[ "$key_public" == "$cert_public" ]] || { echo "TLS certificate and key do not match" >&2; return 1; }
  local -a verify_name
  if [[ "$health" =~ ^[0-9]+([.][0-9]+){3}$ ]]; then
    verify_name=(-verify_ip "$health")
  elif [[ "$health" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]]; then
    verify_name=(-verify_hostname "$health")
  else
    echo "TLS health name must be a DNS name or IPv4 address" >&2; return 1
  fi
  openssl verify -purpose sslserver "${verify_name[@]}" -CAfile "$dir/ca.pem" \
    -untrusted "$dir/server.pem" "$dir/server.pem" || return 1
  if ! openssl x509 -in "$dir/server.pem" -checkend 2592000 -noout; then
    echo "Warning: the HTTPS certificate expires within 30 days. Plan certificate replacement." >&2
  fi
}

# Prepare and validate certificates before stopping the currently running service.
# Retain an existing local or administrator-provided certificate across upgrades.
install -d -m 0700 /etc/router-manager
if [[ ! -e "$TLS_DIR" && ! -L "$TLS_DIR" ]]; then generate_tls "$TLS_DIR"; fi
validate_tls "$TLS_DIR" "$TLS_HEALTH_NAME"

"$BIN" --version
if [[ ! -f /var/lib/router-manager/auth.json ]]; then "$BIN" --set-password; fi
install -d -m 0700 /var/lib/router-manager
install -d -m 0755 "$TARGET"
backup="$(mktemp -d /var/lib/router-manager/native-install-backup.XXXXXXXX)"
chmod 0700 "$backup"
legacy=(app.py auth.py connection_tracker.py wireless_manager.py floating_ip.py kea_http_sync.py setup-admin.py)
for f in "${legacy[@]}" router-manager index.html login.html; do
  if [[ -f "$TARGET/$f" ]]; then cp -a "$TARGET/$f" "$backup/$f"; fi
done
units=(router-manager.service router-manager-engine.service router-manager-vrrp.service)
for f in "${units[@]}"; do
  if [[ -f "$UNIT_DIR/$f" ]]; then cp -a "$UNIT_DIR/$f" "$backup/$f.unit"; fi
done
for f in config.json auth.json; do
  if [[ -f "/var/lib/router-manager/$f" ]]; then cp -a "/var/lib/router-manager/$f" "$backup/$f"; fi
done
old_active=0; old_enabled=0; engine_active=0; engine_enabled=0
if systemctl is-active --quiet router-manager.service; then old_active=1; fi
if systemctl is-enabled --quiet router-manager.service; then old_enabled=1; fi
if systemctl is-active --quiet router-manager-engine.service; then engine_active=1; fi
if systemctl is-enabled --quiet router-manager-engine.service; then engine_enabled=1; fi
rollback() {
  local code=$?
  trap - ERR
  set +e
  echo "Installation failed. Restoring prior program and service units. Backup: $backup" >&2
  systemctl stop router-manager.service router-manager-engine.service
  systemctl disable router-manager.service router-manager-engine.service
  for f in "${legacy[@]}" router-manager index.html login.html; do
    if [[ -f "$backup/$f" ]]; then cp -a "$backup/$f" "$TARGET/$f"; else rm -f "$TARGET/$f"; fi
  done
  for f in "${units[@]}"; do
    if [[ -f "$backup/$f.unit" ]]; then cp -a "$backup/$f.unit" "$UNIT_DIR/$f"; else rm -f "$UNIT_DIR/$f"; fi
  done
  if [[ -f "$backup/config.json" ]]; then cp -a "$backup/config.json" /var/lib/router-manager/config.json; fi
  systemctl daemon-reload
  if (( old_enabled )); then systemctl enable router-manager.service; fi
  if (( engine_enabled )); then systemctl enable router-manager-engine.service; fi
  if (( engine_active )); then systemctl start router-manager-engine.service; fi
  if (( old_active )); then systemctl start router-manager.service; fi
  echo "Installation rollback does not undo network changes. Inspect the live router." >&2
  exit "$code"
}
trap rollback ERR
systemctl stop router-manager.service 2>/dev/null || true
systemctl stop router-manager-engine.service 2>/dev/null || true
systemctl disable router-manager-engine.service 2>/dev/null || true
if ss -H -ltn '( sport = :443 )' | grep -q .; then
  echo "TCP port 443 occupied; aborting." >&2
  false
fi
install -m 0755 "$BIN" "$TARGET/router-manager"
install -m 0644 "$HERE/index.html" "$TARGET/index.html"
install -m 0644 "$HERE/login.html" "$TARGET/login.html"
install -m 0644 "$HERE/router-manager.service" "$UNIT_DIR/router-manager.service"
install -m 0644 "$HERE/router-manager-vrrp.service" "$UNIT_DIR/router-manager-vrrp.service"
rm -f "$UNIT_DIR/router-manager-engine.service"
systemctl daemon-reload
systemctl enable router-manager.service
systemctl start router-manager.service
ready=0
for ((i=0; i<120; i++)); do
  if systemctl is-active --quiet router-manager.service &&
    curl --silent --show-error --fail --noproxy '*' --max-time 2 --cacert "$TLS_DIR/ca.pem" \
      --connect-to "$TLS_HEALTH_NAME:443:127.0.0.1:443" "https://$TLS_HEALTH_NAME/login" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if (( ! ready )); then echo "Native service did not become ready" >&2; false; fi
# Remove the inactive interpreter sources from the runtime directory only
# after the new listener has started; the rollback backup retains them.
for f in "${legacy[@]}"; do rm -f "$TARGET/$f"; done
trap - ERR
echo "Router Manager native Rust HTTPS installed on TCP 443. Prior files and config backup: $backup"
echo "Trust the verified public CA at $TLS_DIR/ca.pem on administration clients. Use https://ROUTER_IP/."
systemctl --no-pager --full status router-manager.service
