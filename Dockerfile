FROM python:3.11-slim

LABEL maintainer="muraguchi-security"
LABEL description="SSH Security Monitor for ECS"

RUN apt-get update && apt-get install -y --no-install-recommends \
    procps \
    curl \
    auditd \
    libaudit-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ssh_monitor.py /app/ssh_monitor.py
COPY monitor_entrypoint.sh /app/entrypoint.sh
COPY monitor_pam_script.sh /app/pam_script.sh
RUN chmod +x /app/entrypoint.sh /app/pam_script.sh

RUN mkdir -p /var/log/ssh_monitor/sessions && chmod 755 /var/log/ssh_monitor

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["python3", "/app/ssh_monitor.py", "--method", "auto"]
