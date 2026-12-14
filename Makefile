# The targets that the reusable workflow of solana-program/actions calls, and the local CI.
RUST_TOOLCHAIN_NIGHTLY = nightly-2026-12-01
SOLANA_CLI_VERSION = v4.4.2

nightly = +${RUST_TOOLCHAIN_NIGHTLY}

# A package is named by its directory.
make-path = $1

# The packages of the workspace, for the local CI.
PACKAGES = air interface prover verifier program

.PHONY: ci rust-toolchain-nightly solana-cli-version audit spellcheck format-rust test-prover-default-settings

rust-toolchain-nightly:
	@echo ${RUST_TOOLCHAIN_NIGHTLY}

solana-cli-version:
	@echo ${SOLANA_CLI_VERSION}

audit:
	cargo audit $(ARGS)

spellcheck:
	cargo spellcheck --code 1 $(ARGS)

clippy-%:
	cargo $(nightly) clippy --manifest-path $(call make-path,$*)/Cargo.toml \
		--all-targets \
		--all-features \
		-- \
		--deny=warnings \
		--deny=clippy::default_trait_access \
		--deny=clippy::manual_let_else \
		--deny=clippy::used_underscore_binding $(ARGS)

format-check-%:
	cargo $(nightly) fmt --check --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

powerset-%:
	cargo $(nightly) hack check --feature-powerset --all-targets --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

check-no-std-alloc-%:
	cargo $(nightly) hack check \
		--target bpfel-unknown-none \
		--each-feature \
		--manifest-path $(call make-path,$*)/Cargo.toml \
		-Zbuild-std=alloc,core \
		$(ARGS)

# The dependencies of the air crate do not build for bpfel-unknown-none, which has no atomics, so
# its no_std check runs on a bare-metal target that has them.
NO_STD_ATOMICS_TARGET = thumbv7em-none-eabihf

check-no-std-atomics-%:
	cargo $(nightly) check \
		--target $(NO_STD_ATOMICS_TARGET) \
		--manifest-path $(call make-path,$*)/Cargo.toml \
		-Zbuild-std=alloc,core \
		$(ARGS)

build-doc-%:
	RUSTDOCFLAGS="-D warnings" cargo $(nightly) doc --all-features --no-deps --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

build-sbf-%:
	cargo build-sbf --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

# The verifier is far too slow to test without optimization, and the program tests load
# the SBF build from target/deploy.
test-%:
	SBF_OUT_DIR=$(PWD)/target/deploy cargo test --release --manifest-path $(call make-path,$*)/Cargo.toml $(ARGS)

# The unit tests of the prover run under a cheap FRI profile; this one proves and verifies under
# the real defaults, which needs about 6 GB.
test-prover-default-settings:
	cargo test --release --manifest-path prover/Cargo.toml --lib -- --ignored default_settings_round_trip $(ARGS)

format-rust:
	cargo $(nightly) fmt --all $(ARGS)

# Everything the workflow runs, for one package after the other.
ci: $(foreach p,$(PACKAGES),format-check-$(p) clippy-$(p) build-doc-$(p) powerset-$(p)) \
	check-no-std-atomics-air build-sbf-program $(foreach p,$(PACKAGES),test-$(p))
