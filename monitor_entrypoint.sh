#!/bin/bash
set -euo pipefail

mkdir -p /var/log/ssh_monitor/sessions

if command -v auditd &>/dev/null; then
    if [ ! -S /var/run/auditd/auditd.pid ]; then
        echo "[ssh-monitor] Starting auditd..."
        auditd &
        sleep 2
    fi
    echo "[ssh-monitor] Loading auditd rules..."
    augenrules --load 2>/dev/null || true
fi

if [ -f /etc/audit/rules.d/ssh_monitor.rules ]; then
    echo "[ssh-monitor] Auditd rules found, applying..."
    auditctl -R /etc/audit/rules.d/ssh_monitor.rules 2>/dev/null || true
fi

if [ -f /app/pam_script.sh ] && [ "$(id -u)" = "0" ]; then
    mkdir -p /opt/ssh_monitor
    cp /app/pam_script.sh /opt/ssh_monitor/
    chmod +x /opt/ssh_monitor/pam_script.sh
    echo "[ssh-monitor] PAM script ready at /opt/ssh_monitor/pam_script.sh"
fi

echo "[ssh-monitor] $(date -Iseconds) Starting SSH monitor..."
exec "$@"
