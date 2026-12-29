# Makefile for Lightkeeper
# Author: Tariq Scott
# Description: Convenience targets for local development, testing and building.

.PHONY: help run build test vet docker-build

help: ## Display available commands
	@echo "Lightkeeper Developer Commands:"
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-8s %s\n", $$1, $$2}'

run: ## Scan endpoints, e.g. make run ARGS="google.com github.com"
	go run ./cmd/lightkeeper $(ARGS)

build: ## Compile the CLI into ./bin/lightkeeper
	mkdir -p bin
	go build -o bin/lightkeeper ./cmd/lightkeeper

test: ## Run unit tests across all packages
	go test ./...

vet: ## Analyze code for potential correctness and performance bugs
	go vet ./...

docker-build: ## Build the container image
	docker build -t lightkeeper:latest .
