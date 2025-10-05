#!/usr/bin/env bash
# da-security-playbook.sh — End-to-end security diagnosis & hardening for DirectAdmin on CentOS 7
# Author: TuyenHT <tuyenht@gmail.com> — v1.0
set -Eeuo pipefail

SECTION="${1:-help}"   # help|diagnose|scan|network-harden|sysctl-tune|modsec|checklist|auto

banner(){ echo -e "\n==== $* ====\n"; }
run(){ echo "> $*"; eval "$*"; }

help(){
cat <<'H'
Usage: ./da-security-playbook.sh <section>

Sections:
  diagnose       # find offending IP/URL/domain/process (CPU, ksoftirqd, floods)
  scan           # malware/rootkit scan (ClamAV, Maldet, chkrootkit, rkhunter)
  network-harden # CSF or firewalld/fail2ban rules (xmlrpc/wp-login/port-flood)
  sysctl-tune    # kernel/network tunings for NIC/ksoftirqd pressure
  modsec         # enable ModSecurity (OWASP CRS) for Nginx/Apache (basic)
  checklist      # periodic checklist (CPU/RAM/net/malware/logs)
  auto           # one-shot: install/enable all safeguards (preferred→fallback)

Note: Designed for CentOS 7 + DirectAdmin. Run as root.
H
}

pkg(){ yum -y install "$@" || true; }
svc(){ systemctl enable "$1" --now || true; }

have(){ command -v "$1" >/dev/null 2>&1; }
active(){ systemctl is-active --quiet "$1"; }

# ------------------ Diagnose ------------------
diagnose(){
  banner "System hotspots — CPU, Load, offenders"; uptime; top -b -n1 | head -n 20 || true
  banner "ksoftirqd/softirqs"; grep -H . /proc/softirqs | column -t | head -n 20 || true
  banner "Sockets — SYN/ESTAB"; ss -antpu | awk 'NR==1||/ESTAB|SYN-SENT|SYN-RECV/' | head -n 50 || true

  banner "Web logs (last 5k)"
  for LOG in /var/log/nginx/access.log /var/log/httpd/access_log; do
    [[ -f "$LOG" ]] || continue
    echo "# Hot URLs in $LOG"; tail -n 5000 "$LOG" | awk '{print $7}' | sort | uniq -c | sort -nr | head -n 25
    echo "# Top IPs in $LOG";  tail -n 5000 "$LOG" | awk '{print $1}' | sort | uniq -c | sort -nr | head -n 25
  done

  banner "DirectAdmin logs"
  for L in /var/log/directadmin/auth.log /var/log/directadmin/error.log; do [[ -f "$L" ]] && tail -n 50 "$L"; done

  banner "phpMyAdmin scans"; grep -Rci --include='access*log*' 'phpmyadmin' /var/log/nginx /var/log/httpd 2>/dev/null || true
  banner "Processes & crons"; ps auxf | head -n 40; crontab -l || true; ls -l /etc/cron.* /var/spool/cron 2>/dev/null || true
}

# ------------------ Scan (AV/Anti-malware) ------------------
scan(){
  banner "Install scanners"
  pkg epel-release
  pkg clamav clamav-update maldet chkrootkit rkhunter

  banner "Update signatures"; run freshclam || true; run maldet -u || true; run rkhunter --update || true

  banner "Run scans (long)"; run clamscan -ri /home || true; run maldet -a /home || true; run chkrootkit || true; run rkhunter --check --sk || true
}

# ------------------ Network harden ------------------
wp_fail2ban(){
  pkg fail2ban; svc fail2ban
  mkdir -p /etc/fail2ban/jail.d /etc/fail2ban/filter.d
  cat >/etc/fail2ban/filter.d/wp-login.conf <<'F'
[Definition]
failregex = ^<HOST> - - \[.*\] "POST /wp-login\.php HTTP/1\.[01]" 200
            ^<HOST> - - \[.*\] "POST /xmlrpc\.php HTTP/1\.[01]" 200
ignoreregex =
F
  cat >/etc/fail2ban/jail.d/wp-login.local <<'J'
[wp-login]
enabled = true
port = http,https
filter = wp-login
logpath = /var/log/nginx/access.log
maxretry = 5
findtime = 10m
bantime = 2h
J
  systemctl restart fail2ban || true
}

rate_limit_http(){
  if have csf; then
    sed -i -E 's|^#?(PORTFLOOD) *=.*|\1 = 80;tcp;20;300,443;tcp;20;300|' /etc/csf/csf.conf || true
    csf -ra || true
  else
    pkg firewalld; svc firewalld
    firewall-cmd --permanent --add-rich-rule='rule family=ipv4 service name="http"  limit value="50/m" accept' || true
    firewall-cmd --permanent --add-rich-rule='rule family=ipv4 service name="https" limit value="50/m" accept' || true
    firewall-cmd --reload || true
  fi
}

network_harden(){
  wp_fail2ban; rate_limit_http
}

# ------------------ Sysctl ------------------
sysctl_tune(){
  banner "Conservative sysctl (CentOS 7)"
  cat >/etc/sysctl.d/99-da-net.conf <<'S'
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 250000
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.tcp_tw_reuse = 1
S
  sysctl --system || true

  banner "Disable NIC offloading temporarily"
  for IF in $(ls /sys/class/net | grep -vE '^(lo|docker|veth|br-|tun|tap)'); do
    ethtool -K "$IF" gro off tso off gso off || true
  done
}

# ------------------ ModSecurity ------------------
modsec(){
  banner "Install ModSecurity (Apache) with CRS"
  pkg mod_security mod_security_crs; systemctl restart httpd || true
}

# ------------------ Checklist ------------------
checklist(){
cat <<'C'
[Periodic checklist]
- CPU/load: uptime, top, pidstat
- Network: ss -s, netstat -s; optional iftop/nethogs
- Logs: nginx/apache access/error, maillog, messages, DA logs
- Fail2ban: status & active bans; sample log hits for wp-login/xmlrpc
- Malware: last clamav/maldet run; quarantine review
- Patching: yum update kernel/php/mysql; DirectAdmin CustomBuild
- Backups: verify integrity & offsite copies
C
}

# ------------------ AUTO (preferred→fallback orchestration) ------------------
auto(){
  banner "AUTO: Firewall + Fail2ban + AV + Sysctl + Optional ModSec"

  # 1) If csf-da-hardener exists, call it first to ensure firewall baseline
  if [ -x /usr/local/sbin/csf-da-hardener.sh ]; then
    /usr/local/sbin/csf-da-hardener.sh --non-interactive --harden-wordpress || true
  fi

  # 2) AV/Anti-malware selection
  if have imunify360-agent || have imunify-antivirus; then
    echo "Imunify detected — leaving to its agent for malware protection"
  else
    scan
    # cron for nightly scans + maldet monitor
    cat >/etc/cron.d/security-scans <<'CR'
SHELL=/bin/bash
PATH=/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root
# Nightly ClamAV quick scan (adjust paths)
30 2 * * * root clamscan -ri /home --log=/var/log/clamav-nightly.log || true
# Maldet signature update daily
0 3 * * * root maldet -u || true
CR
    # optional real-time monitor (inotify) as a systemd service
    cat >/etc/systemd/system/maldet-monitor.service <<'U'
[Unit]
Description=Maldet inotify scan of /home
After=network.target

[Service]
Type=simple
ExecStart=/usr/sbin/maldet --monitor /home
Restart=always

[Install]
WantedBy=multi-user.target
U
    systemctl daemon-reload && systemctl enable maldet-monitor --now || true
  fi

  # 3) Network hardening (Fail2ban + rate-limit)
  network_harden

  # 4) Kernel tunings
  sysctl_tune

  # 5) Optional ModSecurity for Apache if present
  if systemctl list-unit-files | grep -q '^httpd'; then modsec; fi

  banner "AUTO done"
}

case "$SECTION" in
  help) help ;;
  diagnose) diagnose ;;
  scan) scan ;;
  network-harden) network_harden ;;
  sysctl-tune) sysctl_tune ;;
  modsec) modsec ;;
  checklist) checklist ;;
  auto) auto ;;
  *) help ;;
esac
