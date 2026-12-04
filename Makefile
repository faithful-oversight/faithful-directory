# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Friendly names for scripts/check.sh, the single source of truth for every check.
# CI runs the same stages: `make test` here is `scripts/check.sh test` there.
# Run `make help` for the list.

.DEFAULT_GOAL := help
SHELL := bash
CHECK := scripts/check.sh

.PHONY: help
help: ## Show this list
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: tools
tools: ## Install every pinned tool (checksum-verified) into ~/.local/share/faithful-directory
	scripts/install_all.sh

.PHONY: tools-lock
tools-lock: ## Regenerate the hash-pinned Python tool lock files (needs uv)
	cd tools/requirements && uv pip compile lint.in --generate-hashes --universal --python-version 3.12 --quiet -o lint.txt
	cd tools/requirements && uv pip compile semgrep.in --generate-hashes --universal --python-version 3.12 --quiet -o semgrep.txt

.PHONY: all
all: ## Run every stage, as a pull request does (a failure does not stop the rest)
	$(CHECK) all

.PHONY: hygiene
hygiene: ## gofmt, imports, go mod tidy and verify, vet, SPDX headers, REUSE, fdlint rules
	$(CHECK) hygiene

.PHONY: fmt
fmt: ## Format the code with gofmt -s and goimports
	gofmt -s -w .
	golangci-lint fmt

.PHONY: lint
lint: ## golangci-lint
	$(CHECK) lint

.PHONY: test
test: ## go test -race -shuffle with the coverage gate
	$(CHECK) test

.PHONY: fuzz
fuzz: ## Run every Fuzz target (FD_FUZZ_TIME=20s by default)
	$(CHECK) fuzz

.PHONY: audit-catalog
audit-catalog: ## Audit catalog, compliance mapping and no-secrets tests
	$(CHECK) audit-catalog

.PHONY: security
security: ## govulncheck, OSV-Scanner, Trivy, licenses, Gitleaks, Semgrep
	$(CHECK) security

.PHONY: config
config: ## actionlint, zizmor, yamllint, shellcheck, Dockerfile and Helm lint, workflow policy, pipeline tests
	$(CHECK) config

.PHONY: docs
docs: ## PyMarkdown, codespell, Vale, lychee (offline)
	$(CHECK) docs

.PHONY: links
links: ## Check every link, external ones too
	FD_LINKS=full $(CHECK) links

.PHONY: build
build: ## Cross-compile, check reproducibility, write the SBOM and checksums into dist/
	$(CHECK) package

.PHONY: pr
pr: ## Pull request checks against origin/main: title (PR_TITLE=...), sign-off, changelog, size
	$(CHECK) pr

.PHONY: nightly
nightly: ## The slow checks: flake detection, mutation testing, long fuzzing
	$(CHECK) flake mutation
	FD_FUZZ_TIME=10m $(CHECK) fuzz

.PHONY: clean
clean: ## Remove build output
	rm -rf dist build coverage.out
