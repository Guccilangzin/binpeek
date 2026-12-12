# binpeek

Small read-only CLI written in C++17 for quick binary triage, header inspection, hexdumps, IDA-style byte pattern scanning, and ASCII string extraction.

Zero external dependencies. Builds cleanly on Linux and Windows with `g++`.

## Build

```bash
make
```

Or directly:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -o binpeek src/main.cpp
```

## Usage

Inspect format (`ELF32`/`ELF64`, `PE32`/`PE32+`, `Mach-O`), sections, entry point, and Shannon entropy:

```bash
./binpeek info ./target.bin
```

Hexdump with optional decimal or hex offset and length:

```bash
./binpeek hex ./target.bin --offset 0x0 --length 128
```

Scan for IDA-style byte patterns with `?` / `??` wildcards:

```bash
./binpeek scan ./target.bin "4D 5A ?? 00"
```

Extract printable ASCII strings with file offsets:

```bash
./binpeek strings ./target.bin --min 6
```
