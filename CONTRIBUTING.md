# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Your first pull request

1. Pick an issue labelled [good first issue](https://github.com/fatihuzuntas/rattle-anything/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22+no%3Aassignee). Each one says what to change, where, and when it is done.
2. Comment on it, so two people don't write the same change. You can start right away.
3. Fork, branch from `main`, and send one pull request per issue.

You need Rust, `python3` and nothing else: no Rattle, no Linux server. The fake toolchain runs everything locally.

A full `selftest` takes a minute or more on a debug build. While you work, run only what you touch:

```sh
cargo test --locked --lib infer::             # the unit tests of one module
cargo run -q --locked -- selftest --only wrong # one selftest scenario
```

| If you change | Look in |
| --- | --- |
| Commands and flags | `src/cli.rs` |
| Running the original | `src/drivers.rs`, `src/drivers/driver.py`, `src/record.rs` |
| Candidate contracts | `src/infer.rs` |
| Installing and freezing contracts | `src/contract.rs` |
| The checks of the gate | `src/gate.rs`, `src/literals.rs`, `src/lexer.rs` |
| Workers and the fake toolchain | `src/toolchain.rs`, `src/toolchain/` |
| The honest port and the cheats | `src/selftest.rs`, `examples/cheats/` |

Something unclear in an issue is a bug in the issue. Ask there.

## Before you open a pull request

Run the same checks as CI:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run -q --locked -- selftest
sh scripts/demo-fake.sh
sh scripts/check-notices.sh
```

The fake toolchain must never report `proved`. A change that lets a cheat in `examples/cheats/` pass the gate is a bug, even if the tests stay green.

## Licensing

By contributing, you agree that your contribution is licensed under the MIT License (see [LICENSE](LICENSE)), the same as the rest of the project.

If you adapt code from another project, add a header naming the source and its license, and list it in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). `scripts/check-notices.sh` enforces this.
