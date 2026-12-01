# Avëzqi website v20: everything is inside ONE file, Avezqi_Website.zip, next to this Dockerfile.
# Optional: set DATABASE_URL (free Neon Postgres) in Render so accounts and data survive restarts.
FROM python:3.13-slim AS unpack
COPY Avezqi_Website.zip /tmp/site.zip
RUN python -m zipfile -e /tmp/site.zip /tmp/site \
 && root="$(dirname "$(find /tmp/site -name server.py -not -path '*/tests/*' | head -n 1)")" \
 && test -f "$root/server.py" && test -f "$root/requirements.txt" && test -d "$root/public" \
 && mv "$root" /src

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=unpack /src/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 avelis && mkdir -p /app/data && chown -R avelis:avelis /app
COPY --from=unpack --chown=avelis:avelis /src/server.py .
COPY --from=unpack --chown=avelis:avelis /src/public/ public/
USER avelis
EXPOSE 8000

CMD ["python", "-c", "import os, sys, time\nimport server\nemail = os.environ.pop('AVELIS_OWNER_EMAIL', '').strip()\ncode = os.environ.pop('AVELIS_OWNER_INVITE', '').strip()\nif email:\n    email = server.email(email)\n    server.configure_operator(email)\nif email and code:\n    if not 24 <= len(code) <= 200:\n        raise SystemExit('Generate a strong AVELIS_OWNER_INVITE in Render.')\n    with server.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():\n            c.execute('INSERT OR IGNORE INTO invites VALUES(?,?,?,?,0)', (server.digest(code), None, email, int(time.time()) + 259200))\n            print('Founder invitation initialization checked.', flush=True)\ngetattr(server, 'cloud_save', lambda: None)()\nos.execv(sys.executable, [sys.executable, 'server.py'])\n"]
