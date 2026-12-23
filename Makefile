.PHONY: build ui test check lint clean

BLOOD ?= blood
BIN := ./bin/pfuzz

build:
	mkdir -p bin
	$(BLOOD) build pfuzz.main -o $(BIN)

ui: build
	$(BIN) --ui

test:
	$(BLOOD) test

check:
	$(BLOOD) check

lint:
	$(BLOOD) lint

clean:
	rm -rf bin .blood
