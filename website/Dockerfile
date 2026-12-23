# Multi-platform: build with `--opt platform=linux/amd64,linux/arm64`. The site
# is static, so it is generated one time on the build platform.
FROM --platform=$BUILDPLATFORM python:slim AS builder

WORKDIR /build
RUN pip install pysocha typing_extensions
COPY . .

RUN python -m pysocha build -c config.yaml

FROM caddy:2.9.1-alpine

WORKDIR /site
RUN mkdir /site/logs

COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=builder ./build/generated ./root
