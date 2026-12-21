FROM python:2.7.18-slim-buster

# Debian Buster is EOL: point apt to archive.debian.org so build packages install reproducibly.
# Application files in app/ remain 100% unmodified from upstream we45/Vulnerable-Flask-App.
RUN sed -i 's|http://deb.debian.org/debian|http://archive.debian.org/debian|g' /etc/apt/sources.list \
    && sed -i 's|http://security.debian.org/debian-security|http://archive.debian.org/debian-security|g' /etc/apt/sources.list \
    && sed -i '/buster-updates/d' /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
        gcc \
        default-libmysqlclient-dev \
        libxml2-dev \
        libxslt1-dev \
        zlib1g-dev \
        libffi-dev \
        libssl-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /apps
COPY app/ /apps/

# MySQL-python==1.2.5 is unused by app.py (SQLite) and does not compile against MariaDB 10.3 headers
# in Debian Buster; keep app/requirements.txt untouched on disk and skip only that unused driver at build time.
RUN grep -vi '^MySQL-python' /apps/requirements.txt > /tmp/reqs_build.txt \
    && pip install --no-cache-dir -r /tmp/reqs_build.txt \
    && rm -f /tmp/reqs_build.txt

EXPOSE 5050
ENTRYPOINT ["python"]
CMD ["app.py"]
