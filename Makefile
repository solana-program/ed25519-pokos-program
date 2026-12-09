# Local CI: the same checks as .github/workflows/ci.yml.
CARGO ?= cargo

.PHONY: all ci fmt fmt-check clippy test build-sbf

all: ci

ci: fmt-check clippy build-sbf test

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --release --workspace --all-targets -- -D warnings

# The program tests load target/deploy/*.so, so the SBF build comes first.
build-sbf:
	$(CARGO) build-sbf

test: build-sbf
	$(CARGO) test --release --workspace
