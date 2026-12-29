# The web and build stages run on the build machine and cross-compile, so an amd64
# image builds on an arm64 host without emulating npm and the Go compiler.
# Bases are pinned to index digests so a release builds from known inputs; dependabot moves them.
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/web/dist/app ./internal/web/dist/app
ARG VERSION=dev
RUN export CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/mcp-hub ./cmd/mcp-hub \
 && go build -trimpath -ldflags "-s -w" -o /out/sample-server ./e2e/cmd/sample-server \
 && go build -trimpath -ldflags "-s -w" -o /out/intermediary-stub ./e2e/cmd/intermediary-stub

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS sample-server
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app
COPY --from=build /out/sample-server /usr/local/bin/sample-server
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/sample-server"]

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS intermediary-stub
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app
COPY --from=build /out/intermediary-stub /usr/local/bin/intermediary-stub
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/intermediary-stub"]

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS mcp-hub
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app
COPY --from=build /out/mcp-hub /usr/local/bin/mcp-hub
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/mcp-hub"]
CMD ["serve"]
