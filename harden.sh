#!/usr/bin/env bash
# =============================================================================
# Linux System Hardening Script
# Author: Salman Ahmed
# Description: Applies CIS Benchmark-aligned hardening to a Debian/Ubuntu
#              system. Run as root. Creates a backup of modified files.
# =============================================================================

set -euo pipefail
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

BACKUP_DIR="/root/hardening_backup_$(date +%Y%m%d_%H%M%S)"
LOG_FILE="/var/log/hardening_$(date +%Y%m%d_%H%M%S).log"
CHANGES=0

log()   { echo -e "$1" | tee -a "$LOG_FILE"; }
info()  { log "${CYAN}[INFO]${NC}  $1"; }
ok()    { log "${GREEN}[OK]${NC}    $1"; CHANGES=$((CHANGES+1)); }
warn()  { log "${YELLOW}[WARN]${NC}  $1"; }
fail()  { log "${RED}[FAIL]${NC}  $1"; }

require_root() {
  if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}This script must be run as root.${NC}" >&2
    exit 1
  fi
}

backup_file() {
  local src="$1"
  if [[ -f "$src" ]]; then
    mkdir -p "$BACKUP_DIR"
    cp -p "$src" "$BACKUP_DIR/$(basename $src).bak"
  fi
}

# ── Banner ────────────────────────────────────────────────────────────────────
print_banner() {
  echo -e "${BOLD}${CYAN}"
  echo "╔══════════════════════════════════════════════════════╗"
  echo "║   Linux System Hardening Script                      ║"
  echo "║   Author: Salman Ahmed                               ║"
  echo "╚══════════════════════════════════════════════════════╝"
  echo -e "${NC}"
  info "Log file: $LOG_FILE"
  info "Backup directory: $BACKUP_DIR"
  echo
}

# ── 1. System Updates ─────────────────────────────────────────────────────────
update_system() {
  info "=== Applying System Updates ==="
  apt-get update -qq && apt-get upgrade -y -qq
  apt-get install -y -qq unattended-upgrades apt-listchanges
  dpkg-reconfigure -plow unattended-upgrades
  ok "System updated and unattended upgrades enabled"
}

# ── 2. Remove Unnecessary Services ────────────────────────────────────────────
remove_services() {
  info "=== Removing Unnecessary Services ==="
  local services=("telnet" "rsh-server" "rlogin" "rexec" "nis" "tftp" "xinetd" "avahi-daemon" "cups")
  for svc in "${services[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      systemctl stop "$svc" && systemctl disable "$svc"
      ok "Disabled service: $svc"
    elif dpkg -l "$svc" &>/dev/null; then
      apt-get remove -y -qq "$svc"
      ok "Removed package: $svc"
    fi
  done
}

# ── 3. SSH Hardening ──────────────────────────────────────────────────────────
harden_ssh() {
  info "=== Hardening SSH ==="
  local sshd="/etc/ssh/sshd_config"
  backup_file "$sshd"

  declare -A settings=(
    ["PermitRootLogin"]="no"
    ["PasswordAuthentication"]="no"
    ["PermitEmptyPasswords"]="no"
    ["ChallengeResponseAuthentication"]="no"
    ["X11Forwarding"]="no"
    ["MaxAuthTries"]="3"
    ["ClientAliveInterval"]="300"
    ["ClientAliveCountMax"]="2"
    ["LoginGraceTime"]="60"
    ["Protocol"]="2"
    ["AllowAgentForwarding"]="no"
    ["AllowTcpForwarding"]="no"
  )

  for key in "${!settings[@]}"; do
    val="${settings[$key]}"
    if grep -qE "^#?${key}" "$sshd"; then
      sed -i "s/^#\?${key}.*/${key} ${val}/" "$sshd"
    else
      echo "${key} ${val}" >> "$sshd"
    fi
    ok "SSH: $key = $val"
  done

  systemctl reload sshd 2>/dev/null || true
}

# ── 4. Kernel / sysctl Hardening ─────────────────────────────────────────────
harden_sysctl() {
  info "=== Applying sysctl Hardening ==="
  local conf="/etc/sysctl.d/99-hardening.conf"
  backup_file "$conf"

  cat > "$conf" <<'EOF'
# Network hardening
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_syncookies = 1
# Kernel hardening
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
  sysctl -p "$conf" > /dev/null 2>&1 || true
  ok "sysctl hardening applied (${conf})"
}

# ── 5. Password Policy ────────────────────────────────────────────────────────
harden_passwords() {
  info "=== Hardening Password Policy ==="
  apt-get install -y -qq libpam-pwquality 2>/dev/null || true

  local login="/etc/login.defs"
  backup_file "$login"
  sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/'  "$login"
  sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/'   "$login"
  sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/'  "$login"
  ok "Password aging: max 90 days, warn at 14"

  local pwq="/etc/security/pwquality.conf"
  backup_file "$pwq"
  cat > "$pwq" <<'EOF'
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
maxrepeat = 3
reject_username = 1
EOF
  ok "Password complexity policy applied"
}

# ── 6. File Permissions ───────────────────────────────────────────────────────
fix_permissions() {
  info "=== Fixing Sensitive File Permissions ==="
  local files=(
    "/etc/passwd:644"   "/etc/shadow:000"
    "/etc/group:644"    "/etc/gshadow:000"
    "/etc/ssh/sshd_config:600"
    "/boot/grub/grub.cfg:600"
  )
  for entry in "${files[@]}"; do
    file="${entry%%:*}"; perm="${entry##*:}"
    if [[ -f "$file" ]]; then
      chmod "$perm" "$file"
      ok "chmod $perm $file"
    fi
  done
}

# ── 7. Enable auditd ─────────────────────────────────────────────────────────
enable_auditd() {
  info "=== Enabling Audit Logging ==="
  apt-get install -y -qq auditd audispd-plugins 2>/dev/null || true
  systemctl enable auditd && systemctl start auditd
  ok "auditd installed and enabled"
}

# ── 8. UFW Firewall ───────────────────────────────────────────────────────────
configure_firewall() {
  info "=== Configuring UFW Firewall ==="
  apt-get install -y -qq ufw 2>/dev/null || true
  ufw --force reset > /dev/null
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow ssh
  ufw --force enable
  ok "UFW enabled — default deny inbound, SSH allowed"
}

# ── Summary ───────────────────────────────────────────────────────────────────
print_summary() {
  echo
  log "${BOLD}$(printf '=%.0s' {1..55})${NC}"
  log "${BOLD}HARDENING COMPLETE${NC}"
  log "  Changes applied : ${GREEN}${CHANGES}${NC}"
  log "  Log file        : ${LOG_FILE}"
  log "  Backups         : ${BACKUP_DIR}"
  log "${BOLD}$(printf '=%.0s' {1..55})${NC}"
  warn "IMPORTANT: Test SSH access in a NEW session before closing this one."
  warn "Reboot recommended: sudo reboot"
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
  require_root
  print_banner
  update_system
  remove_services
  harden_ssh
  harden_sysctl
  harden_passwords
  fix_permissions
  enable_auditd
  configure_firewall
  print_summary
}

main "$@"
