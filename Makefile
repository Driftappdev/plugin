.PHONY: all build test lint fmt vet tidy docker-up docker-down docker-build clean

MODULE_DIRS := common distlock featureflag plugin policy ratelimit servicemesh workflow examples
BINARY := enterprise-toolkit
GOFLAGS := -trimpath -ldflags="-s -w"

all: fmt vet build

build:
	@echo "Building $(BINARY)"
	go build -C examples $(GOFLAGS) -o ../bin/$(BINARY) .

test:
	@echo "Running tests across all modules"
	for dir in $(MODULE_DIRS); do (cd $$dir && go test -race -count=1 -timeout=120s ./...) || exit 1; done

test-coverage:
	@echo "Run coverage inside the specific module you want to inspect."

bench:
	for dir in $(MODULE_DIRS); do (cd $$dir && go test -bench=. -benchmem ./...) || exit 1; done

lint:
	@which golangci-lint > /dev/null || go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	for dir in $(MODULE_DIRS); do (cd $$dir && golangci-lint run ./...) || exit 1; done

fmt:
	gofmt -s -w .
	goimports -w . 2>/dev/null || true

vet:
	for dir in $(MODULE_DIRS); do (cd $$dir && go vet ./...) || exit 1; done

tidy:
	for dir in $(MODULE_DIRS); do (cd $$dir && go mod tidy) || exit 1; done

docker-up:
	docker compose up -d

docker-down:
	docker compose down -v

docker-build:
	docker build -t enterprise-toolkit:latest .

run: docker-up
	@echo "Starting example app"
	REDIS_ADDR=localhost:6379 go run -C examples .

clean:
	rm -rf bin/ coverage.out coverage.html
