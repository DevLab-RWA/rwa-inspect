.PHONY: test e2e

test:
	go vet ./...
	go test ./...

# Needs Foundry and git
e2e:
	bash scripts/e2e-deps.sh
	REQUIRE_E2E=1 go test -count=1 -v ./internal/e2e
