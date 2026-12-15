# arp-scan-rs: finds hosts on the local network with ARP requests.
# Run `make` (or `make help`) to list targets.

CARGO ?= cargo
NAME ?= arp-scan-rs
ASSETS ?= target/dist
# Set TARGET (e.g. x86_64-unknown-linux-musl) to build and package a static
# binary for that target instead of the host one.
TARGET ?=
# cargo's target directory, if CARGO_TARGET_DIR moves it.
TARGET_DIR ?= $(or $(CARGO_TARGET_DIR),target)

ifeq ($(TARGET),)
BIN := $(TARGET_DIR)/release/$(NAME)
TARGET_FLAG :=
else
BIN := $(TARGET_DIR)/$(TARGET)/release/$(NAME)
TARGET_FLAG := --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build install assets test netns cov fmt fmt-check lint check compare oui deb rpm docs clean

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the release binary (honours TARGET)
	$(CARGO) build --release --locked $(TARGET_FLAG)

install: ## Install arp-scan-rs with cargo
	$(CARGO) install --path . --locked

assets: build ## Generate the man page and shell completions
	mkdir -p $(ASSETS)
	$(BIN) --man > $(ASSETS)/$(NAME).1
	$(BIN) --completions bash > $(ASSETS)/$(NAME).bash
	$(BIN) --completions zsh > $(ASSETS)/_$(NAME)
	$(BIN) --completions fish > $(ASSETS)/$(NAME).fish

test: ## Run the unit, CLI and network namespace tests
	$(CARGO) test --locked

# Scans of a fake LAN in a throwaway namespace (unshare -rnm), see tests/fakelan.sh.
netns: ## Run only the scans of the fake LAN in a network namespace
	$(CARGO) test --locked --test netns

cov: ## Show line coverage (needs cargo-llvm-cov)
	$(CARGO) llvm-cov --locked --summary-only

fmt: ## Format the code
	$(CARGO) fmt --all

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check

lint: ## Run clippy with warnings as errors
	$(CARGO) clippy --all-targets --locked -- -D warnings

check: fmt-check lint test ## Run everything CI runs

compare: build ## Compare output with arp-scan on the fake LAN, if it's installed
	scripts/compare.sh $(BIN)

oui: ## Download the IEEE registries into data/ieee-oui.txt
	scripts/update-oui.sh data/ieee-oui.txt

deb: assets ## Build the .deb package (honours TARGET)
	$(CARGO) deb --no-build --locked $(TARGET_FLAG)

rpm: assets ## Build the .rpm package (honours TARGET)
	$(CARGO) generate-rpm $(TARGET_FLAG)

docs: ## Build the docs site into target/book
	mdbook build docs

clean: ## Remove build output
	$(CARGO) clean
	rm -rf $(ASSETS)
