#!/bin/bash
# PAM exec script for SSH Monitor
# Auto-installed by monitor_entrypoint.sh
#
# To manually install in PAM sshd:
#   echo 'session optional pam_exec.so stdout /opt/ssh_monitor/pam_script.sh' >> /etc/pam.d/sshd
#
# PAM passes args as: $1=user $2=terminal $3=rhost
# Or via environment: PAM_USER, PAM_RHOST, PAM_TYPE

LOG_DIR="/var/log/ssh_monitor"
WEBHOOK_URL="${SSH_MONITOR_WEBHOOK_URL:-}"
mkdir -p "$LOG_DIR"

# Support both positional args (older PAM) and env vars (newer PAM)
PAM_USER="${1:-${PAM_USER:-}}"
PAM_RHOST="${3:-${PAM_RHOST:-}}"
PAM_TYPE="${PAM_TYPE:-session}"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S %Z')
HOSTNAME=$(hostname)

if [ -z "$PAM_USER" ]; then
    exit 0
fi

EVENT_TYPE="pam_session"
case "$PAM_TYPE" in
    auth)           EVENT_TYPE="pam_auth" ;;
    session)        EVENT_TYPE="pam_session" ;;
    open_session)   EVENT_TYPE="pam_open_session" ;;
    close_session)  EVENT_TYPE="pam_close_session" ;;
    account)        EVENT_TYPE="pam_account" ;;
esac

PAYLOAD=$(cat <<PAYLODEOF
{
  "event_type": "$EVENT_TYPE",
  "user": "$PAM_USER",
  "source_ip": "$PAM_RHOST",
  "timestamp": "$TIMESTAMP",
  "hostname": "$HOSTNAME",
  "monitored_by": "pam_exec"
}
PAYLODEOF
)

# Log locally first (always succeeds)
echo "$PAYLOAD" >> "$LOG_DIR/events.jsonl"

# Send WeChat Work (企业微信) webhook notification
if [ -n "$WEBHOOK_URL" ]; then
    CONTENT="**SSH 安全告警**
> 事件: \`$EVENT_TYPE\`
> 用户: \`$PAM_USER\`
> 来源IP: \`$PAM_RHOST\`
> 时间: \`$TIMESTAMP\`
> 主机: \`$HOSTNAME\`"

    curl -s -X POST "$WEBHOOK_URL" \
        -H "Content-Type: application/json" \
        -d "{\"msgtype\":\"markdown\",\"markdown\":{\"content\":\"$CONTENT\"}}" \
        --max-time 5 \
        -o /dev/null 2>&1 || true
fi
