FROM casjaysdev/go:latest AS builder

RUN apk add --no-cache bash git

ARG VERSION=devel
ARG COMMIT_ID=N/A
ARG BUILD_EPOCH=0
ARG OFFICIAL_SITE=

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN bash ./tests/check_api_snapshot.sh
RUN mkdir -p /app/binaries \
  && CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -trimpath \
  -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" \
  -o /app/binaries/casreg ./src

FROM alpine:latest

RUN apk upgrade --no-cache \
  && apk add --no-cache \
  bash \
  ca-certificates \
  curl \
  git \
  i2pd \
  tini \
  tor \
  tzdata

COPY --from=builder /app/binaries/casreg /usr/local/bin/casreg
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile

RUN mkdir -p /config \
  && chmod 755 /config \
  && chmod 755 /usr/local/bin/casreg /usr/local/bin/entrypoint.sh

ENV TZ=America/New_York \
  CONFIG_DIR=/config/casreg \
  DATA_DIR=/data/casreg \
  DATABASE_DIR=/data/db/sqlite

EXPOSE 80
STOPSIGNAL SIGRTMIN+3

HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
  CMD /usr/local/bin/casreg --status || exit 1

ENTRYPOINT ["tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh"]
