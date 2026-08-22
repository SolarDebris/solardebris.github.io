FROM node:20-bookworm

ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV API_URL=http://127.0.0.1:5000

RUN apt-get -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends certbot cron python3 python3-pip python3-certbot-nginx \
    && pip3 install --break-system-packages flask flask-cors gunicorn \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app/

RUN chmod +x /app/run.sh /app/update.sh /app/blog_generator/mdToHtml \
    && rm -rf /app/html_files \
    && mkdir /app/html_files \
    && /app/blog_generator/mdToHtml /app/blog_entries/ /app/html_files/ \
    && cd /app/frontend \
    && npm ci \
    && npm run build

COPY crontab /etc/cron.d/update_website
RUN chmod 0644 /etc/cron.d/update_website && crontab /etc/cron.d/update_website

EXPOSE 3000 5000
ENTRYPOINT ["/app/run.sh"]
