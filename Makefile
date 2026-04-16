APP := v2-plane

.PHONY: build test run demo demo-reset verify-auth

build:
	go build -o bin/$(APP) ./cmd/server

test:
	go test ./...

run:
	go run ./cmd/server

demo:
	bash demo/run.sh

demo-reset:
	bash demo/reset.sh

verify-auth:
	bash demo/verify-auth.sh
