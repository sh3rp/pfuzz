.PHONY: build test clean vet fmt

BIN := ./bin/pfuzz
PKG := ./cmd/pfuzz/...
ALL := ./...

build: $(BIN)

$(BIN): $(shell find . -name '*.go' -not -path './vendor/*')
	mkdir -p bin
	go build -o $(BIN) $(PKG)

test:
	go test $(ALL) -v -count=1 -race -cover

test-short:
	go test $(ALL) -v -count=1 -short -race

cover:
	go test $(ALL) -v -count=1 -race -coverprofile=coverage.out
	go tool cover -html=coverage.out -o coverage.html

vet:
	go vet $(ALL)

fmt:
	gofmt -s -w .

clean:
	rm -rf bin coverage.out coverage.html
