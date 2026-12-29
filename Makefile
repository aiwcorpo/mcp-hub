VERSION ?= dev
PROJECT := mcp-hub-dev
COMPOSE := MCP_HUB_PORT=9443 MCP_HUB_BIND=127.0.0.1 MCP_HUB_PUBLIC_URL=https://127.0.0.1:9443 docker compose -p $(PROJECT) --profile idp -f compose.yaml -f compose.dev.yaml
E2E_BASE ?= https://127.0.0.1:9443

.PHONY: web build test lint up down logs ps e2e

web:
	cd web && npm ci && npm run build

build: web
	go build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/mcp-hub ./cmd/mcp-hub
	go build -trimpath -o bin/sample-server ./e2e/cmd/sample-server
	go build -trimpath -o bin/intermediary-stub ./e2e/cmd/intermediary-stub
	go build -trimpath -o bin/oauth-stub ./e2e/cmd/oauth-stub

test:
	go test ./...
	cd web && npm test

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files above need formatting"; exit 1; }
	go vet ./...

up:
	$(COMPOSE) up -d --build --wait

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs --tail=100

ps:
	$(COMPOSE) ps

e2e:
	MCP_HUB_E2E_BASE=$(E2E_BASE) go test -count=1 -v -run "TestLive" ./e2e
