SHODAN ?= ./shodan-go
QUERY ?= apache country:PL
DOMAIN ?= example.com
OUT ?= results.json
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: build test lint docs clean shodan-info shodan-count shodan-search shodan-dns shodan-dns-all shodan-myip

build:
	go build -ldflags "$(LDFLAGS)" -o "$(SHODAN)" .

test:
	go test -race -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out

lint:
	golangci-lint run -c ./.golangci.yml

docs:
	python3 ./scripts/generate_docs.py

clean:
	rm -f "$(SHODAN)" coverage.out

shodan-info:
	$(SHODAN) info

shodan-count:
	$(SHODAN) count "$(QUERY)"

shodan-search:
	$(SHODAN) search --all --out "$(OUT)" "$(QUERY)"

shodan-dns:
	$(SHODAN) dns "$(DOMAIN)"

shodan-dns-all:
	$(SHODAN) dns --all-records "$(DOMAIN)"

shodan-myip:
	$(SHODAN) myip
