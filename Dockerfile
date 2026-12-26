FROM node:22-bookworm-slim
ENV NODE_ENV=production PORT=3000 DATA_DIR=/data
WORKDIR /app
COPY package.json ./
COPY server.js ./server.js
COPY src ./src
COPY scripts ./scripts
COPY public ./public
RUN groupadd --system akenmed && useradd --system --gid akenmed --home-dir /nonexistent --shell /usr/sbin/nologin akenmed \
  && mkdir -p /data/media /data/backups \
  && chown -R akenmed:akenmed /app /data \
  && chmod 700 /data /data/media /data/backups
USER akenmed
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
