.PHONY: ui build build-linux test test-netns clean

ui:
	cd web && npm ci && npm run build

build: ui
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/v6node ./cmd/v6node
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/v6node-hub ./cmd/v6node-hub

build-linux: ui
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/v6node-linux-amd64 ./cmd/v6node
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/v6node-hub-linux-amd64 ./cmd/v6node-hub
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bin/v6node-linux-arm64 ./cmd/v6node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bin/v6node-hub-linux-arm64 ./cmd/v6node-hub

test:
	go test -v -race ./...

test-netns:
	sudo go test -v -tags=integration ./internal/netmgr/...

clean:
	rm -rf bin/
