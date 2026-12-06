.PHONY: test install run

test:
	go vet ./...
	go test ./...

install:
	go install .

run:
	go run . $(ARGS)
