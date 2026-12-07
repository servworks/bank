# Attic

Single-binary Rust multi-tenant Nix binary cache server, admin CLI, and client (`attic`) with global chunk deduplication, on-the-fly signing, and LRU garbage collection.

## Quick Start

```sh
# Build & verify with Nix or oslo make
nix build .#attic
oslo make verify

# Run the binary cache server
cp server.example.toml server.toml
attic serve -f server.toml

# Administer caches, tokens, and GC
attic admin -f server.toml make-token --sub admin --validity 1y --pull '*' --push '*'
attic admin -f server.toml cache list --json

# Push store paths from a client
attic login local https://cache.example.com <TOKEN>
attic push my-cache /nix/store/...
```

## Documentation

Full administration, deployment, and CLI guides live in [`book/`](./book/src/SUMMARY.md).
