GO ?= go
HARNESS := $(GO) -C e2e-tests run ./harness
BINARY := $(CURDIR)/build/harness

.PHONY: all harness test lint demo-list demo-start demo-build demo-stop demo-stop-images demo-status demo-check demo-smoke clean

all: harness

harness:
	$(GO) -C e2e-tests build -o $(BINARY) ./harness

test:
	$(GO) -C e2e-tests test ./...

lint:
	$(GO) -C e2e-tests vet ./...

demo-list:
	$(HARNESS) list

demo-start:
	$(HARNESS) start --all

demo-build:
	$(HARNESS) build --all

demo-stop:
	$(HARNESS) stop --all

demo-stop-images:
	$(HARNESS) stop --all --images

demo-status:
	$(HARNESS) status

demo-check:
	$(HARNESS) check --all

demo-smoke:
	$(HARNESS) build --all
	$(HARNESS) start --all
	$(HARNESS) check --all
	$(HARNESS) stop --all

clean:
	rm -rf build
