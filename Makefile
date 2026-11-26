VERSION ?= dev
IMAGE ?= ghcr.io/lightwebinc/bdns

.PHONY: verify fmt-check vet tidy-check licences licences-update test build docker-build

verify: fmt-check vet tidy-check licences test

fmt-check:
	@out=$$(gofmt -l .); [ -z "$$out" ] || { echo "$$out"; exit 1; }

vet:
	go vet ./...

tidy-check:
	go mod tidy -diff

# LICENSE-THIRD-PARTY matches what the binaries link; licences fails when it is stale.
licences:
	GOWORK=off python3 scripts/gen-third-party-licenses.py . --check

licences-update:
	GOWORK=off python3 scripts/gen-third-party-licenses.py .

test:
	go test -race -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/ ./cmd/bdns

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .
