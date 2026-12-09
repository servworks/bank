# Bank

Single-binary Rust multi-tenant Nix binary cache server, admin CLI, and client (`bank`) with global chunk deduplication, on-the-fly signing, and LRU garbage collection.

## Quick Start

```sh
# Build & verify with Nix or oslo make
nix build .#bank
oslo make verify

# Run the binary cache server
cp config/server.example.toml server.toml
bank serve -f server.toml

# Administer caches, tokens, and GC
bank admin -f server.toml make-token --sub admin --validity 1y --pull '*' --push '*'
bank admin -f server.toml cache list --json

# Push store paths from a client
bank login local https://cache.example.com <TOKEN>
bank push my-cache /nix/store/...
```

## Documentation

Full administration, deployment, and CLI guides live in [`book/`](./book/src/SUMMARY.md).
