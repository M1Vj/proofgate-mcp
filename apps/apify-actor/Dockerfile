FROM oven/bun:1.3.7-slim

WORKDIR /app

COPY package.json bun.lock tsconfig.json ./
COPY packages ./packages
COPY apps ./apps

RUN bun install --frozen-lockfile --production

ENV ACTOR_WEB_SERVER_PORT=4321
EXPOSE 4321

CMD ["bun", "apps/apify-actor/src/main.ts"]
