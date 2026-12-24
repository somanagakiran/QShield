# QShield public demo website.
# Builds a small container that runs `python guard.py demo`.
# Hosting services (e.g. Render) build this from your PRIVATE repository: visitors get the
# website only, never the source code.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    QSHIELD_HOME=/data/agent \
    QSHIELD_SERVER_HOME=/data/server

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY guard.py ./
COPY qshield ./qshield
COPY extension ./extension

RUN useradd --create-home qshield && mkdir -p /data && chown qshield /data
USER qshield

EXPOSE 8800
CMD ["python", "guard.py", "demo"]
