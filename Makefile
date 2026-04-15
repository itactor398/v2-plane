APP := v2-plane

.PHONY: build test run

build:
	go build -o bin/$(APP) ./cmd/server

test:
	go test ./...

run:
	go run ./cmd/server
