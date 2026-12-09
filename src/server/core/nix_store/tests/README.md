# Tests

The included tests require trusted user access to import the test NAR dumps.

## Test Derivations

To keep things minimal, we have a couple of polyglot derivations that double as their builders in `drv`.
They result in the following store paths when built:

- `no-deps.nix` -> `/nix/store/jk7c0acpcp03198jmzhr1ss783rq13p6-bank-test-no-deps`
- `with-deps.nix` -> `/nix/store/w2frk18fg63hl97k0yx2bqi7vqkni06n-bank-test-with-deps-a`

NAR dumps for those store paths are included in `nar`.
`.nar` files are produced by `nix-store --export`, and `.export` files are produced by `nix-store --export`.
