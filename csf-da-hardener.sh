#!/usr/bin/env bash
# csf-da-hardener.sh — Install & harden firewall for DirectAdmin hosts
# Priority: CSF/LFD (if installable) → fallback to firewalld + fail2ban
# Supports: AlmaLinux 8/9/10, Rocky 8/9, RHEL 8/9, CentOS 7 (EOL warning)
# Features: idempotent, dry-run, audit/enforce modes, panic/rollback, DA autodetect, WP hardening (fail2ban), whitelists
# Auto-detects running services to open necessary ports
# Author: TuyenHT <tuyenht@gmail.com>
# License: MIT

set -Eeuo pipefail
shopt -s extglob

SSH_PORT=${SSH_PORT:-22}
DA_PORT=${DA_PORT:-2222}
WHITELIST=${WHITELIST:-""}
EXTRA_PORTS=${EXTRA_PORTS:-""}
INSTALL_CSF_FROM=${INSTALL_CSF_FROM:-""}
MODE=${MODE:-enforce}                       # enforce|audit
DRY_RUN=${DRY_RUN:-0}
NON_INTERACTIVE=${NON_INTERACTIVE:-0}
DISABLE_AUTOUPDATE=${DISABLE_AUTOUPDATE:-0}
BACKUP_DIR=${BACKUP_DIR:-/var/backups/csf-da-hardener}
HARDEN_WORDPRESS=${HARDEN_WORDPRESS:-0}

LOG_FILE=/var/log/csf-da-hardener.log
OS_FAMILY=""; OS_MAJOR=0; PKG_MGR=""
HAVE_DIRECTADMIN=0
PANIC_FLAG_FILE="/run/csf-da-hardener.panic"

msg(){ echo -e "[+] $*" | tee -a "$LOG_FILE"; }
warn(){ echo -e "[!] $*" | tee -a "$LOG_FILE" >&2; }
err(){ echo -e "[x] $*" | tee -a "$LOG_FILE" >&2; }
run_cmd(){ local cmd="$*"; echo "$cmd" >>"$LOG_FILE"; [[ "$DRY_RUN" == "1" ]] && { msg "DRY-RUN: $cmd"; } || eval "$cmd"; }
abort(){ err "Error occurred. See $LOG_FILE"; exit 1; }
trap abort ERR

usage(){ cat <<EOF
Usage: $0 [options]
  --ssh-port N                     SSH port (default: $SSH_PORT)
  --da-port N                      DirectAdmin port (default: $DA_PORT; auto-detect)
  --whitelist "IP,IP/CIDR"         Management IPs
  --extra-ports "p1,p2,..."        Add custom ports on top of auto-detected ones
  --install-csf-from <src>         URL or file to csf.tgz (mirror)
  --mode <enforce|audit>           Default enforce
  --dry-run                        Print actions only
  --non-interactive                No prompts
  --disable-autoupdate             Disable CSF updates (EOL)
  --backup-dir </path>             Backup directory
  --harden-wordpress               Enable WP fail2ban filters/jails
  --panic-on|--panic-off           Emergency block/unblock (keep whitelist)
  --rollback                       Restore last backup
  -h|--help                        This help
EOF
}

parse_args(){
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --ssh-port) SSH_PORT="$2"; shift 2;;
      --da-port) DA_PORT="$2"; shift 2;;
      --whitelist) WHITELIST="$2"; shift 2;;
      --extra-ports) EXTRA_PORTS="$2"; shift 2;;
      --install-csf-from) INSTALL_CSF_FROM="$2"; shift 2;;
      --mode) MODE="$2"; shift 2;;
      --dry-run) DRY_RUN=1; shift;;
      --non-interactive) NON_INTERACTIVE=1; shift;;
      --disable-autoupdate) DISABLE_AUTOUPDATE=1; shift;;
      --backup-dir) BACKUP_DIR="$2"; shift 2;;
      --harden-wordpress) HARDEN_WORDPRESS=1; shift;;
      --panic-on) echo 1 > "$PANIC_FLAG_FILE"; shift;;
      --panic-off) rm -f "$PANIC_FLAG_FILE"; shift;;
      --rollback) do_rollback; exit 0;;
      -h|--help) usage; exit 0;;
      *) err "Unknown arg: $1"; usage; exit 2;;
    esac
  done
}

require_root(){ [[ $(id -u) -eq 0 ]] || { err "Run as root"; exit 1; }; }

os_detect(){
  . /etc/os-release || { err "os-release missing"; exit 2; }
  case "${ID_LIKE:-$ID}" in *rhel*|*centos*|*fedora*) ;; *) err "Only RHEL-like supported"; exit 2;; esac
  case "$ID" in centos) OS_FAMILY=centos;; almalinux) OS_FAMILY=alma;; rocky) OS_FAMILY=rocky;; rhel) OS_FAMILY=rhel;; *) OS_FAMILY=rhel;; esac
  OS_MAJOR=${VERSION_ID%%.*}
  PKG_MGR=$(command -v dnf >/dev/null 2>&1 && echo dnf || echo yum)
  msg "Detected: $OS_FAMILY $OS_MAJOR (pkg=$PKG_MGR)"
  [[ "$OS_FAMILY" == centos && "$OS_MAJOR" -eq 7 ]] && warn "CentOS 7 is EOL. Consider Alma/Rocky."
}

pkg_install(){
  local pkgs=(curl tar perl perl-libwww-perl net-tools ipset nc sed awk grep)
  if [[ "$OS_MAJOR" -lt 8 ]]; then pkgs=(curl tar perl perl-libwww-perl net-tools ipset nc sed awk grep policycoreutils-python); else pkgs+=(policycoreutils-python-utils); fi
  run_cmd "$PKG_MGR -y install ${pkgs[*]} || true"
}

detect_directadmin(){
  if [[ -x /usr/local/directadmin/directadmin ]]; then
    HAVE_DIRECTADMIN=1
    local p
    p=$(grep -Ei '^port=' /usr/local/directadmin/conf/directadmin.conf 2>/dev/null | tail -n1 | cut -d= -f2 || true)
    [[ -n "$p" ]] && DA_PORT="$p"
    msg "DirectAdmin detected (port=$DA_PORT)"
  else
    warn "DirectAdmin not detected; using generic hosting profile"
  fi
}

normalize_csv(){ echo "$1" | tr ' ' '\n' | tr ',' '\n' | sed '/^$/d' | sort -u; }

# ---- Service auto-detection ----
detect_svc_active() {
  local svc="$1"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet "$svc" && return 0
  fi
  pgrep -f "$svc" >/dev/null 2>&1 && return 0
  return 1
}

build_open_ports(){
  local ports="$SSH_PORT,$DA_PORT"

  if detect_svc_active nginx || detect_svc_active httpd; then
    ports+=",80,443"
  fi

  if detect_svc_active pure-ftpd || detect_svc_active proftpd || detect_svc_active vsftpd; then
    ports+=",21"
  fi

  if detect_svc_active exim || detect_svc_active exim4 || detect_svc_active postfix; then
    ports+=",25,465,587"
  fi
  if detect_svc_active dovecot; then
    ports+=",110,143,993,995"
  fi

  if detect_svc_active named || detect_svc_active bind9 || detect_svc_active named-chroot; then
    ports+=",53"
  fi

  [[ -n "$EXTRA_PORTS" ]] && ports+=",$EXTRA_PORTS"

  echo "$ports" | tr -d ' ' | awk -F, 'BEGIN{ORS=","}{for(i=1;i<=NF;i++) if($i!="" && !seen[$i]++){printf $i}}' | sed 's/,$//'
}

make_backup(){
  run_cmd "mkdir -p $BACKUP_DIR/$(date +%F-%H%M%S)"; local dst; dst=$(ls -1d $BACKUP_DIR/* 2>/dev/null | tail -n1 || true); [[ -z "$dst" ]] && return 0
  [[ -d /etc/csf ]] && run_cmd "tar -czf $dst/csf.tar.gz -C / etc/csf"
  [[ -d /etc/fail2ban ]] && run_cmd "tar -czf $dst/fail2ban.tar.gz -C / etc/fail2ban"
  if command -v firewall-cmd >/dev/null 2>&1; then run_cmd "firewall-cmd --runtime-to-permanent || true"; run_cmd "cp -a /etc/firewalld $dst/firewalld 2>/dev/null || true"; fi
  msg "Backup saved to: $dst"
}

do_rollback(){
  local last; last=$(ls -1d $BACKUP_DIR/* 2>/dev/null | tail -n1 || true)
  [[ -z "$last" ]] && { err "No backup in $BACKUP_DIR"; return 1; }
  warn "Rolling back from $last"
  [[ -f $last/csf.tar.gz ]] && run_cmd "tar -xzf $last/csf.tar.gz -C /"
  [[ -f $last/fail2ban.tar.gz ]] && run_cmd "tar -xzf $last/fail2ban.tar.gz -C /"
  [[ -d $last/firewalld ]] && run_cmd "rsync -a $last/firewalld/ /etc/firewalld/"
  run_cmd "systemctl daemon-reload || true"
  command -v csf >/dev/null 2>&1 && run_cmd "csf -r || true"
  command -v firewall-cmd >/dev/null 2>&1 && run_cmd "systemctl restart firewalld || true"
  command -v fail2ban-client >/dev/null 2>&1 && run_cmd "systemctl restart fail2ban || true"
}

apply_whitelist_csf(){ local ip; normalize_csv "$WHITELIST" | while read -r ip; do [[ -z "$ip" ]] && continue; grep -qE "^$ip(\s|$)" /etc/csf/csf.allow 2>/dev/null || run_cmd "echo $ip >> /etc/csf/csf.allow"; done; }
apply_whitelist_firewalld(){ local ip; normalize_csv "$WHITELIST" | while read -r ip; do [[ -z "$ip" ]] && continue; run_cmd "firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=$ip accept'"; done; }

install_csf(){
  [[ -n "$INSTALL_CSF_FROM" ]] || { warn "--install-csf-from not provided; skipping CSF"; return 1; }
  msg "Installing CSF from: $INSTALL_CSF_FROM"
  run_cmd "mkdir -p /usr/local/src/csf"
  if [[ -f "$INSTALL_CSF_FROM" ]]; then run_cmd "cp '$INSTALL_CSF_FROM' /usr/local/src/csf/csf.tgz"; else run_cmd "curl -fsSL '$INSTALL_CSF_FROM' -o /usr/local/src/csf/csf.tgz"; fi
  run_cmd "tar -xzf /usr/local/src/csf/csf.tgz -C /usr/local/src/csf --strip-components=1"
  if [[ -x /usr/local/src/csf/install.directadmin.sh ]]; then run_cmd "cd /usr/local/src/csf && sh install.directadmin.sh";
  elif [[ -x /usr/local/src/csf/install.sh ]]; then run_cmd "cd /usr/local/src/csf && sh install.sh";
  else warn "Installer script not typical; continuing"; fi
  command -v csf >/dev/null 2>&1 || { err "csf not found after install"; return 1; }
  msg "CSF installed: $(csf -v || true)"; return 0
}

csf_kv_set(){ local key=$1 val=$2; run_cmd "sed -i -E 's|^#?(${key})\s*=.*|\1 = ${val}|' /etc/csf/csf.conf"; }

configure_csf(){
  [[ -f /etc/csf/csf.conf ]] || { err "/etc/csf/csf.conf missing"; return 1; }
  csf_kv_set TESTING 0; csf_kv_set RESTRICT_SYSLOG 3; [[ "$DISABLE_AUTOUPDATE" == 1 ]] && csf_kv_set AUTO_UPDATES 0
  local tcp_in=$(build_open_ports)
  csf_kv_set TCP_IN "$tcp_in"
  csf_kv_set TCP_OUT "80,443,25,53,110,143,465,587,993,995"
  csf_kv_set UDP_IN "53"; csf_kv_set UDP_OUT "53,123"
  csf_kv_set SYNFLOOD 1; csf_kv_set SYNFLOOD_RATE "100/s"; csf_kv_set SYNFLOOD_BURST 150
  csf_kv_set PORTFLOOD "80;tcp;20;300,443;tcp;20;300"
  csf_kv_set LF_SSHD 5; csf_kv_set LF_FTPD 10; csf_kv_set LF_SMTPAUTH 10; csf_kv_set LF_POP3D 10; csf_kv_set LF_IMAPD 10
  [[ "$MODE" == audit ]] && csf_kv_set TESTING 1
  apply_whitelist_csf
  run_cmd "systemctl enable lfd --now"
}

enable_csf(){ run_cmd "csf -ra || csf -r"; run_cmd "systemctl enable csf --now || true"; systemctl is-active lfd >/dev/null || run_cmd "systemctl start lfd"; }

setup_firewalld(){
  msg "Configuring firewalld"
  run_cmd "$PKG_MGR -y install firewalld"
  run_cmd "systemctl enable firewalld --now"
  firewall-cmd --get-zones | grep -qw hosting || run_cmd "firewall-cmd --permanent --new-zone=hosting"
  local ifs; ifs=$(nmcli -t -f DEVICE,STATE d 2>/dev/null | awk -F: '$2=="connected"{print $1}')
  [[ -z "$ifs" ]] && ifs=$(ls -1 /sys/class/net | grep -vE '^(lo|docker|veth|virbr|br-|tun|tap)')
  for i in $ifs; do run_cmd "firewall-cmd --permanent --zone=hosting --change-interface=$i || true"; done
  run_cmd "firewall-cmd --permanent --zone=hosting --set-target=DROP"
  local tcp_in; tcp_in=$(build_open_ports)
  IFS=, read -r -a ports <<< "$tcp_in"
  mapfile -t ports < <(printf "%s\n" "${ports[@]}" | awk '!seen[$0]++')
  for p in "${ports[@]}"; do [[ -z "$p" ]] && continue; run_cmd "firewall-cmd --permanent --zone=hosting --add-port=${p}/tcp"; done
  apply_whitelist_firewalld
  run_cmd "firewall-cmd --reload"
}

setup_fail2ban(){
  msg "Configuring fail2ban"
  run_cmd "$PKG_MGR -y install fail2ban"
  run_cmd "systemctl enable fail2ban --now"
  run_cmd "mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d"
  cat > /etc/fail2ban/jail.d/00-base.local <<'JAIL'
[DEFAULT]
bantime = 1h
findtime = 15m
maxretry = 6
backend = systemd
action = firewallcmd-rich-rules[name=%(__name__)s, port=%(port)s, protocol=%(protocol)s]

[sshd]
enabled = true
port = ssh
logpath = %(sshd_log)s

[nginx-http-auth]
enabled = true
port = http,https

[apache-auth]
enabled = true
port = http,https
JAIL

  if [[ "$HARDEN_WORDPRESS" == "1" ]]; then
    cat > /etc/fail2ban/filter.d/wp-login.conf <<'F'
[Definition]
failregex = ^<HOST> - - \[.*\] "POST /wp-login\.php HTTP/1\.[01]" 200
            ^<HOST> - - \[.*\] "POST /xmlrpc\.php HTTP/1\.[01]" 200
ignoreregex =
F
    cat > /etc/fail2ban/jail.d/wp-login.local <<'J'
[wp-login]
enabled = true
port = http,https
filter = wp-login
logpath = /var/log/nginx/access.log
maxretry = 5
findtime = 10m
bantime = 2h
J
  fi
  run_cmd "systemctl restart fail2ban"
}

health_check(){
  msg "Health checks"
  command -v nc >/dev/null 2>&1 || run_cmd "$PKG_MGR -y install nmap-ncat || $PKG_MGR -y install nc"
  local ports_to_test=("$SSH_PORT" "$DA_PORT" 80 443)
  for p in "${ports_to_test[@]}"; do timeout 2 bash -c ">/dev/tcp/127.0.0.1/$p" 2>/dev/null && msg "Port $p reachable" || warn "Port $p not reachable"; done
}

apply_panic_mode(){
  [[ -f "$PANIC_FLAG_FILE" ]] || return 0
  warn "PANIC MODE: dropping all but whitelist"
  command -v firewall-cmd >/dev/null 2>&1 || run_cmd "$PKG_MGR -y install firewalld"
  run_cmd "systemctl enable firewalld --now"
  run_cmd "firewall-cmd --permanent --new-zone=panic 2>/dev/null || true"
  run_cmd "firewall-cmd --permanent --zone=panic --set-target=DROP"
  apply_whitelist_firewalld
  run_cmd "firewall-cmd --set-default-zone=panic"
  run_cmd "firewall-cmd --reload"
}

main(){
  require_root
  parse_args "$@"
  os_detect; pkg_install; detect_directadmin; make_backup
  msg "Open ports (auto-detected + extras): $(build_open_ports)"
  local curip; curip=$(last -n 2 -i | awk 'NR==1{print $3}') || true; [[ -n "$curip" ]] && { [[ -n "$WHITELIST" ]] && WHITELIST+=",$curip" || WHITELIST="$curip"; }
  local csf_ok=1
  if install_csf; then configure_csf || csf_ok=1; enable_csf || csf_ok=1; csf_ok=0; fi
  if [[ $csf_ok -ne 0 ]]; then warn "CSF not available — using firewalld + fail2ban"; setup_firewalld; setup_fail2ban; fi
  apply_panic_mode; health_check
  msg "Done. See $LOG_FILE"
}

main "$@"
