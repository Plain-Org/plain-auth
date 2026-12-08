.PHONY: test test-store test-rest test-routers test-redis test-polar test-conformance vet verify verify-rest verify-commit

# Go applies this deadline to the entire package. The three-engine SQL race
# suite can exceed 30 minutes on a hosted runner. The workflow has a 60-minute limit.
test:
	go test -race -count=1 -timeout=45m ./...

# CI splits the long SQL store suite across jobs: shard STORE_SHARD of
# STORE_SHARDS runs every STORE_SHARDS-th store test by name, and test-rest
# runs every other package.
STORE_SHARDS ?= 1
STORE_SHARD ?= 0

test-store:
	@set -eu; \
	tests=$$(go test -race -list '^Test' ./adapters/sqlstore | grep '^Test' | awk -v i=$(STORE_SHARD) -v n=$(STORE_SHARDS) '(NR - 1) % n == i' | paste -sd'|' -); \
	test -n "$$tests"; \
	go test -race -count=1 -timeout=45m -run "^($$tests)$$" ./adapters/sqlstore

test-rest:
	go test -race -count=1 -timeout=45m $$(go list ./... | grep -v '/adapters/sqlstore$$')

test-routers:
	cd integrations/routers && go test -race -count=1 ./...

test-redis:
	cd adapters/redis && go test -race -count=1 ./...

test-polar:
	cd integrations/polar && go test -race -count=1 ./...

test-conformance:
	npm --prefix conformance ci --ignore-scripts --no-audit --no-fund
	npm --prefix conformance test

vet:
	@test -z "$$(gofmt -l .)" || { echo "Run gofmt -w on:"; gofmt -l .; exit 1; }
	go vet ./...
	# PostgreSQL and MySQL applications build without a C compiler.
	CGO_ENABLED=0 go build ./...
	cd integrations/routers && go vet ./...
	cd adapters/redis && go vet ./...
	cd integrations/polar && go vet ./...

verify: test test-routers test-redis test-polar vet test-conformance

verify-rest: test-rest test-routers test-redis test-polar vet test-conformance

# Run from the files a clean clone will receive, including the nested Go modules.
verify-commit:
	@set -eu; \
	snapshot=$$(mktemp -d); \
	trap 'rm -rf "$$snapshot"' EXIT; \
	git archive --format=tar --output="$$snapshot/source.tar" HEAD; \
	tar -xf "$$snapshot/source.tar" -C "$$snapshot"; \
	$(MAKE) -C "$$snapshot" verify
