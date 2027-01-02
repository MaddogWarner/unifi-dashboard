FROM python:3.12-alpine AS builder
ARG APP_VERSION

RUN apk add --no-cache build-base libffi-dev

WORKDIR /app
COPY pyproject.toml .
COPY scanner.py .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/python -m pip install --no-cache-dir . \
    && /opt/venv/bin/python -m pip uninstall -y pip

FROM python:3.12-alpine AS runtime

RUN /usr/local/bin/python -m pip uninstall -y pip \
    && apk upgrade --no-cache \
    && apk add --no-cache nmap

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PATH="/opt/venv/bin:$PATH"

COPY --from=builder /opt/venv /opt/venv
COPY scanner.py .

# Scanner intentionally runs as root on Alpine because Alpine's nmap package lacks libcap-ng for SYN/UDP scans.
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["python3", "-m", "uvicorn", "scanner:app", "--host", "0.0.0.0", "--port", "8002"]
