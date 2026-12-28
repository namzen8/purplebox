FROM node:22-alpine AS dashboard
WORKDIR /dash
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/index.html dashboard/vite.config.ts dashboard/tsconfig.json dashboard/env.d.ts ./
COPY dashboard/src ./src
RUN npm run build

FROM python:3.12-slim
RUN useradd -u 10001 -m controller
WORKDIR /srv
COPY purplebox ./purplebox
COPY targets ./targets
COPY knowledge ./knowledge
COPY scoring ./scoring
COPY compose.yml ./compose.yml
COPY tests/fixtures/red-scripts ./tests/fixtures/red-scripts
COPY tests/fixtures/blue-scripts ./tests/fixtures/blue-scripts
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30" "httpx>=0.27" "pydantic>=2.7" "regex>=2024.11" "pyyaml>=6" "mcp>=2.4,<3" "litellm>=1.51"
COPY --from=dashboard /dash/dist /srv/dashboard
ENV PURPLEBOX_DASHBOARD_DIR=/srv/dashboard
RUN mkdir -p /srv/runs /trafficjobs && chown controller:controller /srv/runs /trafficjobs  # writable by the controller
USER controller
EXPOSE 7777
CMD ["python", "-m", "purplebox.controller.app"]
