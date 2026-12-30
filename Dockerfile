# Logbell in a container, for amd64 (PC, server) and arm64 (Raspberry Pi 4 and 5 with a 64-bit system).
# How to run it, and why with the network of the host: docs/docker.md
#
# The compiler runs on the machine that builds and cross-compiles, so a PC can build the image for a Raspberry Pi:
#   docker build --platform linux/arm64 -t logbell .
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH VERSION=docker
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION:-docker}" -o /out/logbell ./cmd/logbell

# Nothing but the program and the certificate authorities it needs to reach notification channels over HTTPS.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/logbell /logbell
ENV LOGBELL_DATA=/data
ENTRYPOINT ["/logbell"]
