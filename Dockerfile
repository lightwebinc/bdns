# The bdns command and renderer.
#   docker build -t ghcr.io/lightwebinc/bdns .
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
WORKDIR /src
ENV GOWORK=off
COPY . .
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" -o /out/bdns ./cmd/bdns

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS bdns
USER nonroot:nonroot
COPY --from=builder /out/bdns /usr/local/bin/bdns
COPY LICENSE NOTICE LICENSE-THIRD-PARTY /usr/share/doc/bdns/
ENTRYPOINT ["/usr/local/bin/bdns"]
