# The bdns command and renderer.
#   docker build -t ghcr.io/lightwebinc/bdns .
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS builder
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
