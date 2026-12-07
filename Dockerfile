FROM oven/bun:1.3.7-slim

LABEL org.opencontainers.image.source="https://github.com/M1Vj/proofgate-mcp"
LABEL org.opencontainers.image.description="Deterministic live and offline preflight verification MCP server emitting SHA-256 hashed proofgate_receipt_v1 evidence receipts."
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.M1Vj/proofgate-mcp"

WORKDIR /app

COPY package.json bun.lock tsconfig.json ./
COPY packages ./packages
COPY apps ./apps

RUN bun install --frozen-lockfile --production

ENTRYPOINT ["bun", "apps/cli/src/cli.ts", "mcp-stdio"]
