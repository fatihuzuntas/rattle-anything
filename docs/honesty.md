# What the statuses mean

`compare` and `gate` reports carry two separate statuses; `prove` reports the verification alone.

## behavior

- `pass`: the port matched the original on every recorded case and every held-out input that was checked, under the outcome matrix. This is testing, not proof. Held-out coverage is exhaustive only when the domain is at most 2^20 inputs and `--held-out` does not limit it; otherwise the sample is drawn from a seed printed as `seed N (random)` or `seed N (fixed by --held-out-seed)`, also in JSON as `held_out_seed`, and on failures too. In the gate, `pass` also needs the recording, tables and sources checks: a stray file in `rattle/` fails behavior even when every input matches.
- `fail`: some input disagreed, or one of those checks failed. The recording check also fails when the original can no longer be run on the recorded inputs, since their answers are then unconfirmed.

## verification

- `proved`: a full proved `//harness:harness` build succeeded on a local or ssh worker that passed the `doctor` checks just before it, with a clean Rattle checkout, whose top level or `rattle` folder is `rattle_root`, at the full commit hash in `rattle_rev`, and left an executable harness binary behind; the port carries exactly the frozen accepted clauses, and `contracts.toml` and `rattle/` did not change between staging and the end of the run. The gate's verdict line names the Rattle revision and the sha256 of the compiler, `build/rattle`, that the doctor checks read; Git ignores that file, so the revision alone does not name it. From a plain `gate`, it also means the recording and sources checks passed and that binary was the one replayed; only then does it mean Rattle proved the accepted contracts for the port. `compare --proved` and `prove` print `proved` without the gate's recording, held-out and sources checks, and only when at least one accepted clause exists.
- `built`: as `proved`, but no clause was accepted. Rattle's build still proved the port free of undefined behavior, memory safety included, since a function without a contract is proved to have none; no functional contract was proved. Printed as `BUILT — proved safe (no undefined behavior); no accepted clause, so no contract was proved`.
- `trial`: `prove --only` ran a development target on a real worker. Printed as `TRIAL — no verdict`.
- `simulated`: the fake toolchain was used, in any mode (`prove --only` included, which also prints `TRIAL — no verdict`) and whether or not its build succeeded, or `gate --simulated` was requested (on any worker). Printed as `SIMULATED — nothing was proved`. `gate --simulated` writes no status and skips only the verdict: every other check, `contracts` included, still runs, so a port without accepted, frozen clauses fails it.
- `unproved`: a real worker ran an unproved build, as `compare` without `--proved` does. Printed as `UNPROVED — no proof was attempted`.
- `failed`: a proved build was requested and did not succeed on a real worker, or it succeeded but the port no longer carries the frozen clauses, or the project changed during the run.

A missing or abbreviated `rattle_rev` is a configuration error: `gate`, `prove`, `compare --proved` and `doctor` exit 2 before anything is staged.

## Never claimed

- That a proved contract is equivalent to the original function. Every `compare`, `infer`, `prove`, `gate` and `selftest` report prints `not proved: equivalence with the original`.
- That recorded cases establish a contract. They only suggest candidates; a human accepts them.
- That the fake toolchain proved anything.
- That Rattle's frontend is sound. It is trusted and has known holes; see upstream's [threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).
- That inference is complete, or that a clause is strong. Each clause shows its support count, and pinning (recorded inputs where the accepted clauses admit exactly one result) is reported; hand-written clauses are `opaque`. When a `requires` is opaque the engine cannot tell which inputs it admits, so pinning is printed as `unknown (at most P/T; ...)` rather than a percentage.
- With `checked = take`, that proofs were rechecked here; the verdict states the mode.
- That a port's proofs use no axioms. A `[port]` table may allow `Prim.Axiom.lem` and `Prim.Axiom.ac`; the proof then holds only in classical logic, and the verdict line names them.
- That the worker is honest. The `doctor` checks and the build run on the worker and trust what it reports. `compare`, `prove`, `doctor` and the gate's verdict line name the worker, how it was selected, the file that defined it (a project's own `[worker]` or `[workers.NAME]` outranks the user config) or `built-in` defaults, its kind, host and `rattle_root`; the verdict line adds the Rattle revision. Check them.
- That a replayed abort, runtime overflow or crash on an ssh worker was a signal. Through the remote shell, SIGILL, SIGTRAP, SIGBUS, SIGFPE and SIGSEGV arrive as exit 132, 133, 135, 136 and 139 and cannot be told from a plain exit with those codes; the core-only port and the generated harness cannot exit that way. A local worker sees the signal itself.
- Total correctness. An accepted `ensures` holds only if the function returns; the port template sets neither `#![total]` nor `#![never_panics]`, so a proved port may still panic or loop on inputs the gate never sampled.
- That a `proved` label in `contracts.toml` is authentic. It is bound to a hash of `rattle/port/` (Finder's `.DS_Store` aside) and drops to `accepted` when the port changes, but anyone who edits the file can write it. The gate's verdict never reads it, and every run except a `prove` whose real build just proved the clauses prints it as `[proved by an earlier build]`: stored evidence, not that run's verdict.
