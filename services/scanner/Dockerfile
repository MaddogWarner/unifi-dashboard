FROM python:3.12-alpine AS builder
ARG APP_VERSION

RUN apk add --no-cache build-base libffi-dev

RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/python -m pip install --no-cache-dir fastapi uvicorn pydantic \
    && /opt/venv/bin/python -m pip uninstall -y pip

FROM python:3.12-alpine AS runtime

RUN /usr/local/bin/python -m pip uninstall -y pip \
    && apk upgrade --no-cache \
    && apk add --no-cache nmap

# Create non-root user matching api/mcp (uid 10001). Grant only NET_RAW and
# NET_ADMIN as file capabilities (+ep, not +eip, to avoid inheritance to child
# processes) and restrict execution to root:app. setcap must run after
# chgrp/chmod because ownership or mode changes clear security.capability.
RUN addgroup -S app \
    && adduser -S -G app -u 10001 app \
    && chgrp app /usr/bin/nmap \
    && chmod 0750 /usr/bin/nmap \
    && apk add --no-cache --virtual .setcap libcap \
    && setcap cap_net_raw,cap_net_admin+ep /usr/bin/nmap \
    && apk del .setcap

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PATH="/opt/venv/bin:$PATH"

COPY --from=builder /opt/venv /opt/venv
COPY scanner.py .

USER app

CMD ["python3", "-m", "uvicorn", "scanner:app", "--host", "0.0.0.0", "--port", "8002"]
