# Multi-stage build: compile a static binary, ship it on distroless.
# The runtime image has no shell and no package manager, just the
# binary and CA certificates (which chain verification needs).

FROM golang:1.26-alpine AS build
WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY cmd ./cmd
COPY pkg ./pkg
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /lightkeeper ./cmd/lightkeeper

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /lightkeeper /lightkeeper

# /config holds the endpoint file (mount read-only), /data holds the
# dedupe state and scan history (mount a volume so it survives
# restarts; without it every restart re-alerts).
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/lightkeeper"]
CMD ["-f", "/config/endpoints.txt", "-state", "/data/state.json", "-watch", "24h"]
