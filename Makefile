BENCH_PROJ = Age.Benchmarks/Age.Benchmarks.csproj
FUZZ_PROJ = Age.Fuzz/Age.Fuzz.csproj
FUZZ_SECONDS ?= 60
COMPARE_CASES ?= 20000
MEMORY_PROJ = Age.MemoryCheck/Age.MemoryCheck.csproj
WASM_PROJ = Age.WasmCheck/Age.WasmCheck.csproj

# What the interop tests run. Without one of these its tests are skipped, and a skipped test catches nothing.
INTEROP_TOOLS = age age-keygen age-plugin-batchpass age-plugin-tagtest rage go-age-oracle

.PHONY: all build test wasm bench bench-filter bench-list fuzz compare memory mutation clean

all: build

build:
	dotnet build

# Unit, interop (against the age and rage binaries, when on PATH) and conformance tests
test:
	dotnet test

# Check AgeSharp on .NET's browser runtime, in Node. The first time, NuGet downloads that runtime (about 30 MB)
wasm:
	dotnet publish -c Release $(WASM_PROJ)
	node Age.WasmCheck/bin/Release/net10.0/publish/wwwroot/main.mjs

# Run all benchmarks
bench:
	dotnet run -c Release --project $(BENCH_PROJ)

# Run benchmarks matching a filter (usage: make bench-filter F=*KeyGen*)
bench-filter:
	dotnet run -c Release --project $(BENCH_PROJ) -- --filter $(F)

# List available benchmarks
bench-list:
	dotnet run -c Release --project $(BENCH_PROJ) -- --list flat

# Fuzz every target for FUZZ_SECONDS each, in parallel (usage: make fuzz FUZZ_SECONDS=900; see Age.Fuzz/README.md)
fuzz:
	dotnet run -c Release --project $(FUZZ_PROJ) -- run --seconds $(FUZZ_SECONDS)

# Ask AgeSharp and go-age the same about generated files (usage: make compare COMPARE_CASES=200000; see Age.Fuzz/README.md)
compare:
	go build -C tools/go-age-oracle .
	PATH="$(CURDIR)/tools/go-age-oracle:$$PATH" dotnet run -c Release --project $(FUZZ_PROJ) -- compare --cases $(COMPARE_CASES)

# Search the memory of processes that have used AgeSharp for secrets it should have cleared. Only on macOS (see Age.MemoryCheck/README.md)
memory:
	dotnet run -c Release --project $(MEMORY_PROJ)

# Change the security-critical code in one place at a time and see whether a test fails. Takes hours; for
# one file: make mutation F=Streaming/DecryptStream.cs (see docs/MUTATION_TESTING.md)
mutation:
	@for tool in $(INTEROP_TOOLS); do command -v $$tool > /dev/null || { echo "$$tool is not on PATH: see Interop tests in README.md"; exit 1; }; done
	dotnet tool restore
	cd Age && DOTNET_GCHeapHardLimit=0xC0000000 dotnet stryker --break-on-initial-test-failure $(if $(F),--mutate '$(F)')

clean:
	rm -rf Age/bin Age.Tests/bin Age.TestKit/bin Age.Benchmarks/bin Age.Fuzz/bin Age.MemoryCheck/bin Age.WasmCheck/bin \
	       Age/obj Age.Tests/obj Age.TestKit/obj Age.Benchmarks/obj Age.Fuzz/obj Age.MemoryCheck/obj Age.WasmCheck/obj \
	       tools/go-age-oracle/go-age-oracle
