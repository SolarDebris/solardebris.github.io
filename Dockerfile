# syntax=docker/dockerfile:1

FROM node:20-bookworm-slim AS frontend-deps
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

FROM frontend-deps AS build
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8
WORKDIR /app
COPY frontend ./frontend
COPY blog_entries ./blog_entries
COPY blog_generator/mdToHtml ./blog_generator/mdToHtml

RUN mkdir -p html_files \
    && chmod +x blog_generator/mdToHtml \
    && blog_generator/mdToHtml blog_entries/ html_files/ \
    && cd frontend \
    && npm run build

FROM node:20-bookworm-slim AS python-deps
WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN apt-get -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends python3-venv \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --requirement requirements.txt

FROM node:20-bookworm-slim AS runtime

ENV NODE_ENV=production \
    HOSTNAME=0.0.0.0 \
    PORT=3000 \
    API_URL=http://127.0.0.1:5000 \
    PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 app \
    && useradd --system --uid 1001 --gid app --create-home app

WORKDIR /app
COPY --from=python-deps /opt/venv /opt/venv
COPY --from=build --chown=app:app /app/frontend/.next/standalone ./frontend
COPY --from=build --chown=app:app /app/frontend/.next/static ./frontend/.next/static
COPY --from=build --chown=app:app /app/frontend/public ./frontend/public
COPY --from=build --chown=app:app /app/html_files ./html_files
COPY --chown=app:app backend ./backend
COPY --chown=app:app blog_entries ./blog_entries
COPY --chown=app:app run.sh ./run.sh

RUN chmod +x /app/run.sh
USER app

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:3000/api/posts').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]

ENTRYPOINT ["/app/run.sh"]
