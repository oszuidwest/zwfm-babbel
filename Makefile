.PHONY: help build run test test-integration lint quality clean docs docs-all validate-spec docker docker-run docker-stop docker-logs db-reset test-all

help:
	@echo "Babbel Commands:"
	@echo "  build     - Build the application" 
	@echo "  run       - Run the application"
	@echo "  test      - Run tests"
	@echo "  test-all  - Run integration tests"
	@echo "  test-integration - Run Go integration tests against compose MySQL"
	@echo "  lint      - Run linters"
	@echo "  quality   - Run quality checks"
	@echo "  docs-all  - Generate documentation"
	@echo "  docker    - Build Docker image"
	@echo "  db-reset  - Reset database"

# Development
build:
	go build -ldflags="-w -s -X github.com/oszuidwest/zwfm-babbel/pkg/version.Version=dev -X github.com/oszuidwest/zwfm-babbel/pkg/version.Commit=$$(git rev-parse --short HEAD) -X github.com/oszuidwest/zwfm-babbel/pkg/version.BuildTime=$$(date -u +%FT%TZ)" -o babbel cmd/babbel/main.go

run:
	go run cmd/babbel/main.go

test:
	go test ./... -v

# Packages share one database: -p 1 keeps global-row assertions isolated from
# other packages' fixtures. Tests run in the Alpine image of the Dockerfile, so
# they use the same FFmpeg as production. They run with the caller's uid and
# groups, so they can read the checkout, and permission tests that skip as root
# still run for non-root callers. The babbel-go volume keeps the Go module and
# build caches between runs; -count=1 keeps go test from reusing cached test
# results.
GO_IMAGE := $(shell sed -n 's/^FROM .*\(golang:[^ ]*\).*/\1/p' Dockerfile)

test-integration:
	@command -v docker >/dev/null || { echo "Docker not installed"; exit 1; }
	docker compose up -d mysql
	@echo "Waiting for MySQL to be healthy..."
	@i=0; until docker compose ps mysql | grep -q healthy; do \
		i=$$((i+1)); \
		if [ $$i -ge 60 ]; then echo "MySQL not healthy after 60s"; exit 1; fi; \
		sleep 1; \
	done
	docker compose stop babbel
	docker compose exec -T mysql mysql -u babbel -pbabbel -e 'DROP DATABASE babbel; CREATE DATABASE babbel'
	docker run --rm --network container:babbel-mysql -v "$(CURDIR)":/src -w /src -v babbel-go:/go -e TZ -e GOCACHE=/go/cache \
		-e BABBEL_TEST_DB_DSN='babbel:babbel@tcp(127.0.0.1:3306)/babbel?charset=utf8mb4&parseTime=True&loc=UTC&time_zone=%27%2B00%3A00%27&clientFoundRows=true' \
		$(GO_IMAGE) sh -c 'apk add --no-cache ffmpeg tzdata setpriv >/dev/null && setpriv --reuid $(shell id -u) --regid $(shell id -g) --groups $(shell id -G | tr ' ' ,) \
			sh -c "go test -count=1 -tags=integration -run TestMigrateCreatesTheSchemaInAnEmptyDatabase ./internal/database && go test -count=1 -p 1 -tags=integration ./internal/..."'

# Quality
lint:
	go fmt ./...
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run --timeout=5m; \
	else \
		echo "golangci-lint not installed, skipping"; \
	fi

quality: lint
	@echo "Running unit tests..."
	@go test -race -shuffle=on ./...
	@echo "✅ Unit tests passed!"
	@echo "Running code quality checks..."
	@echo "Checking for dead code..."
	@deadcode_output=$$(go tool deadcode ./...) || exit $$?; \
	if [ -n "$$deadcode_output" ]; then \
		echo "❌ Found dead code:"; \
		echo "$$deadcode_output"; \
		exit 1; \
	else \
		echo "✅ No dead code found!"; \
	fi
	@echo "Running staticcheck..."
	@go tool staticcheck ./...
	@echo "✅ staticcheck passed!"

clean:
	rm -f babbel
	rm -rf ./audio/output/*
	rm -rf ./audio/temp/*

# Documentation
docs:
	@echo "Generating API documentation..."
	@mkdir -p docs
	@echo "  → Simple Markdown reference..."
	@go run tools/docgen.go -input openapi.yaml -output docs/API_REFERENCE.md
	@echo "  → Interactive HTML docs..."
	@npm exec --no -- redocly build-docs openapi.yaml \
		--output=docs/index.html \
		--title="Babbel API Documentation" 2>/dev/null
	@echo "✓ Generated both simple and interactive documentation"

docs-all: docs
	@echo "✓ Complete documentation suite generated"

# Uses the Redocly CLI from package.json, so run npm ci first.
validate-spec:
	@npm run --silent lint:openapi

# Docker
docker:
	@if ! command -v docker >/dev/null 2>&1; then \
		echo "Docker not installed"; \
		exit 1; \
	fi
	docker build -t babbel:latest .

docker-run:
	@if ! command -v docker-compose >/dev/null 2>&1; then \
		echo "docker-compose not installed"; \
		exit 1; \
	fi
	docker-compose up -d

docker-stop:
	@if ! command -v docker-compose >/dev/null 2>&1; then \
		echo "docker-compose not installed"; \
		exit 1; \
	fi
	docker-compose down

docker-logs:
	@if ! command -v docker-compose >/dev/null 2>&1; then \
		echo "docker-compose not installed"; \
		exit 1; \
	fi
	docker-compose logs -f

db-reset:
	@command -v docker >/dev/null || { echo "Docker not installed"; exit 1; }
	@# Build first: a failed build leaves the database as it was.
	docker compose build babbel
	docker compose stop babbel
	docker compose exec -T mysql mysql -u babbel -pbabbel -e 'DROP DATABASE babbel; CREATE DATABASE babbel'
	@# Babbel creates the schema when it starts; dev-admin then adds the login.
	docker compose up -d babbel
	docker compose run --rm -T dev-admin

test-all:
	@if ! command -v node >/dev/null 2>&1; then \
		echo "Node.js not installed"; \
		exit 1; \
	fi
	@if [ ! -f package.json ]; then \
		echo "package.json not found"; \
		exit 1; \
	fi
	@if [ ! -d node_modules ]; then \
		echo "Installing Node.js dependencies..."; \
		npm install; \
	fi
	npm test
