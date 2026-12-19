# Container image for running an MCP Sentinel lab target.
# Build context is the repository root:  docker build -f lab/Dockerfile .
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY lab ./lab

RUN pip install --no-cache-dir -e .

# Default: the intentionally vulnerable server. Override via compose / args.
ENV LAB_SERVER=vulnerable
ENV LAB_PORT=9100
EXPOSE 9100

# Bind to 0.0.0.0 inside the container; publish only to loopback on the host
# (see docker-compose.yml). These targets are intentionally vulnerable.
ENTRYPOINT ["sh", "-c", "mcp-sentinel lab \"$LAB_SERVER\" --host 0.0.0.0 --port \"$LAB_PORT\""]
