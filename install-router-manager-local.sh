#!/usr/bin/env bash
set -euo pipefail
if (( EUID != 0 )); then echo "Build and test as an ordinary user, then run this installer with sudo." >&2; exit 1; fi
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET=/usr/local/lib/router-manager
UNIT_DIR=/etc/systemd/system
BIN="$HERE/rust/target/release/router-manager"
[[ -x "$BIN" ]] || { echo "First run cargo test --manifest-path rust/Cargo.toml && cargo build --release --manifest-path rust/Cargo.toml without sudo." >&2; exit 1; }
for f in router-manager.service router-manager-vrrp.service; do [[ -f "$HERE/$f" ]] || exit 1; done
command -v curl >/dev/null || { echo "Install curl before running the installer."; exit 1; }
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
if ss -H -ltn '( sport = :80 )' | grep -q .; then
  echo "TCP port 80 occupied; aborting." >&2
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
    curl --silent --show-error --fail --noproxy '*' --max-time 2 http://127.0.0.1/login >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if (( ! ready )); then echo "Native service did not become ready" >&2; false; fi
# Remove the inactive interpreter sources from the runtime directory only
# after the new listener has started; the rollback backup retains them.
for f in "${legacy[@]}"; do rm -f "$TARGET/$f"; done
trap - ERR
echo "Router Manager native Rust installed. Prior files and config backup: $backup"
systemctl --no-pager --full status router-manager.service
