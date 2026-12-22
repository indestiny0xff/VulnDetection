# VulnDetection server — bundles the two detection engines used to PROVE the
# generated rules against real lab telemetry, kept deliberately light:
#   - suricata  : loads/validates the generated Suricata rule and replays it on
#                 the captured attack pcap.
#   - tcpdump   : captures the exploit traffic inside the lab netns.
#   - pySigma   : (pip) evaluates the generated Sigma rule against captured logs.
# No ELK / no heavy SIEM: the lab's own logs are the event source.
FROM python:3.11-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends suricata tcpdump ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV DETECT_HOST=0.0.0.0 DETECT_PORT=8700
EXPOSE 8700

# Needs the host Docker socket mounted to build/launch labs & run PoC sandboxes:
#   docker run --rm -p 8700:8700 -v /var/run/docker.sock:/var/run/docker.sock \
#     -v "$PWD/data:/app/data" --env-file .env vulndetection
CMD ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8700"]
