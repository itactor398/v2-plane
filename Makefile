APP := v2-plane
NODE_AGENT_APP := v2-plane-node-agent

.PHONY: build build-nodeagent build-all test run demo demo-reset verify-auth nodeagent-once nodeagent-run nodeagent-stop

build:
	go build -o bin/$(APP) ./cmd/server

build-nodeagent:
	go build -o bin/$(NODE_AGENT_APP) ./cmd/nodeagent

build-all: build build-nodeagent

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
