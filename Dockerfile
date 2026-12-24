# syntax=docker/dockerfile:1
# Images épinglées par digest : une balise peut être réécrite, pas un digest.
FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS build
WORKDIR /build
COPY requirements.txt .
# Le secret "ca" est facultatif : il sert derrière un proxy d'entreprise et ne laisse aucune trace dans l'image.
# --require-hashes : une dépendance modifiée sur PyPI fait échouer la construction.
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt \
    pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt \
    apk upgrade --no-cache \
    && python -m pip uninstall -y pip \
    && addgroup -S -g 10001 app \
    && adduser -S -D -H -u 10001 -G app app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=build /install /usr/local
WORKDIR /srv
COPY app ./app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz')"]
CMD ["gunicorn", "--bind=0.0.0.0:8000", "--workers=2", "--worker-tmp-dir=/dev/shm", "--no-control-socket", "--access-logfile=-", "app.wsgi:app"]
