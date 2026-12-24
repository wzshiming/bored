.PHONY: all
all: vet test build

.PHONY: build
build:
	go build ./...

.PHONY: test
test:
	go test ./... -race -count=1

.PHONY: vet
vet:
	go vet -tags e2e ./...
