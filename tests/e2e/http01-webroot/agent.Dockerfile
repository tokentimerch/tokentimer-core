FROM ghcr.io/letsencrypt/pebble:2.8.0@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b AS pebble

FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/certbot \
    && /opt/certbot/bin/pip install --no-cache-dir certbot==4.2.0
COPY --from=pebble /test/certs/pebble.minica.pem /opt/lab-ca.pem
ENV PATH="/opt/certbot/bin:${PATH}" HOME=/state
ENTRYPOINT ["node"]
