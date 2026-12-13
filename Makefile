.PHONY: build test demo vet clean

build:
	go build -o bin/agentwaf ./cmd/agentwaf

test:
	go test -race -v ./...

vet:
	go vet ./...

demo: build
	./bin/agentwaf demo

clean:
	rm -rf bin/
