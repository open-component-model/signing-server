REGISTRY := ghcr.io/open-component-model

ifeq ($(OS),Windows_NT)
    REPO_ROOT := $(CURDIR)
else
    REPO_ROOT := $(shell dirname $(realpath $(lastword $(MAKEFILE_LIST))))
endif
# Releases are versioned by git tags; e.g. 0.4.2, or 0.4.2-3-g1a2b3c4 after it.
# Without git metadata (e.g. a source archive) the version falls back to "dev".
EFFECTIVE_VERSION                := $(shell git -C $(REPO_ROOT) describe --tags --always --dirty 2>/dev/null || echo dev)

IMAGE_REPOSITORY                 := $(REGISTRY)/signing-server

PRIVATE_KEY_SECRET_NAME := private-key
CERT_CM_NAME := cert
CA_CERTS_CM_NAME := ca-certs

.PHONY: go-build
go-build:
	@go build -o signing-server ./cmd/signing-server/main.go

.PHONY: docker-build
docker-build:
	@echo "Building docker image for version $(EFFECTIVE_VERSION)"
	@docker build -t $(IMAGE_REPOSITORY):$(EFFECTIVE_VERSION) -f Dockerfile .

.PHONY: create-private-key-secret
create-private-key-secret:
	@echo "Creating secret $(PRIVATE_KEY_SECRET_NAME) which contains the private key for signing"
	@kubectl create secret generic $(PRIVATE_KEY_SECRET_NAME) --from-file=key.pem=$(PRIVATE_KEY_FILE)

.PHONY: create-cert-configmap
create-cert-configmap:
	@echo "Creating configmap $(CERT_CM_NAME) which contains the server certificate"
	@kubectl create configmap $(CERT_CM_NAME) --from-file=cert.pem=$(CERT_FILE)

.PHONY: create-ca-certs-configmap
create-ca-certs-configmap:
	@echo "Creating configmap $(CA_CERTS_CM_NAME) which contains any intermediate and ca certificates"
	@kubectl create configmap $(CA_CERTS_CM_NAME) --from-file=certs.pem=$(CA_CERTS_FILE)

.PHONY: format
format:
	@go fmt $(REPO_ROOT)/pkg/... $(REPO_ROOT)/cmd/...

.PHONY: clean
clean:
	rm -rf local/server local/signing
