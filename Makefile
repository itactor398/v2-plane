APP := v2-plane

.PHONY: build test run demo demo-reset verify-auth nodeagent-once nodeagent-run nodeagent-stop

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

nodeagent-once:
	go run ./cmd/nodeagent --once

nodeagent-run:
	go run ./cmd/nodeagent --mode run

nodeagent-stop:
	go run ./cmd/nodeagent --mode stop
