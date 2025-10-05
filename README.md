# csf-da-hardener (v1.0)

[![ShellCheck](https://github.com/tuyenht/csf-da-hardener/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/tuyenht/csf-da-hardener/actions/workflows/shellcheck.yml)

**Author:** TuyenHT (<tuyenht@gmail.com>)  
**Repo:** https://github.com/tuyenht/csf-da-hardener

Harden DirectAdmin (or generic RHEL-like hosting) with **CSF/LFD** when available, or **fallback to firewalld + fail2ban**. Safe-by-default, idempotent, with emergency panic/rollback.

> ⚠️ CSF/LFD is EOL. Provide your own `--install-csf-from` tarball/mirror. If CSF is unavailable, the script falls back to firewalld + fail2ban.

## One-line install / Lệnh cài nhanh
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/tuyenht/csf-da-hardener/main/install.sh) -- --non-interactive
```

---

## 🇬🇧 Overview
- Auto-detects running services (nginx/httpd, pure-ftpd/proftpd/vsftpd, exim/postfix, dovecot, named) and **opens only the necessary ports**.
- Tries **CSF/LFD** when `--install-csf-from` is provided; otherwise **firewalld + fail2ban**.
- WordPress brute-force jails via `--harden-wordpress`.
- Safe-by-default: whitelist current SSH IP, backups → rollback, panic mode, dry-run/audit.

## 🇻🇳 Tổng quan
- Tự phát hiện dịch vụ (nginx/httpd, pure-ftpd/proftpd/vsftpd, exim/postfix, dovecot, named) và **chỉ mở đúng các cổng cần thiết**.
- Thử **CSF/LFD** khi có `--install-csf-from`; nếu không có dùng **firewalld + fail2ban**.
- Hỗ trợ `--harden-wordpress` để chặn brute-force.
- An toàn: whitelist IP SSH hiện tại, backup → rollback, panic mode, dry-run/audit.

### Automatic Full Protection / Tự động bảo vệ đầy đủ
Run everything in one shot (prefer commercial AV if present; fallback to free stack) /
Chạy tất cả trong một lệnh (ưu tiên AV thương mại nếu có; nếu không dùng bộ miễn phí):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/tuyenht/csf-da-hardener/main/da-security-playbook.sh) auto
```

- If **Imunify360/ImunifyAV** is already installed → it will be used.
- Else install **ClamAV + Maldet + chkrootkit + rkhunter**, schedule nightly scans, enable **maldet inotify** monitor.
- Always enforce **Fail2ban** (WordPress jails) + **HTTP/HTTPS rate-limit**.
- Apply **sysctl** tunings; enable **ModSecurity (Apache)** if available.

## Options / Tuỳ chọn
```
--ssh-port <N>
--da-port <N>
--whitelist "IP,IP/CIDR"
--extra-ports "p1,p2,..."
--install-csf-from <url|file>
--mode <enforce|audit>
--dry-run --non-interactive --disable-autoupdate
--backup-dir </path> --harden-wordpress
--panic-on|--panic-off --rollback
```

## Security Playbook (CentOS 7 + DirectAdmin)
Use the companion: **`da-security-playbook.sh`**
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/tuyenht/csf-da-hardener/main/da-security-playbook.sh) help
```

### Sections
- **Diagnose (Chẩn đoán):** find hot IP/URL/process; ksoftirqd and SYN flood signals.  
- **Scan (Quét mã độc):** ClamAV, Maldet, chkrootkit, rkhunter.  
- **Network-harden (Gia cố mạng):** Fail2ban jails (xmlrpc/wp-login), rate-limit http/https.  
- **Sysctl-tune (Tinh chỉnh kernel):** backlog, syncookies, fin_timeout, NIC offloading.  
- **ModSecurity:** quick enable with OWASP CRS (Apache).  
- **Checklist:** routine ops checklist.

## License
MIT © TuyenHT
