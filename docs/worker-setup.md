# Worker setup

Proofs need a real Rattle build. Without one, only the fake toolchain is available and everything is SIMULATED.

## Requirements

- x86-64 Linux with AVX2 and the rest of x86-64-v3 (AVX, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE), which Rattle's code generator assumes and nothing checks at run time.
- About 10 GB of free disk under `workdir`, network access, `gcc`, `git`, `flock`, `nproc`, `sha256sum`, `tar`, `realpath` and `timeout`, and [Bazelisk](https://github.com/bazelbuild/bazelisk) installed as `bazel`, so the Bazel 9.3.1 that Rattle's `.bazelversion` names is the one that runs.
- Rattle's build assumes 12 cores; fewer work, only more slowly.
- 16 GiB RAM to run builds; 32 GiB and roughly 4-6 hours to bootstrap Rattle. See [Rattle's README](https://github.com/anthropics/rattle/blob/main/rattle/README.md) for the authoritative requirements.
- A checkout of Rattle on the worker. `rattle_root` is the folder containing Rattle's `MODULE.bazel`: in Rattle's repository that is its `rattle` folder (for example `/home/rattle/rattle/rattle`), which reads `antt` and `x86-model` beside it. `rattle_root` must be the top level of a Git checkout or that `rattle` folder. A proved build needs the whole checkout clean: `git status --porcelain --untracked-files=all`, run at its top level, must print nothing, so the pinned revision names every checked-in build input. Ignored files, such as the bootstrapped `build/rattle` and `user.bazelrc`, are not covered by the revision: a proved build records the compiler's sha256 (pin it with `rattle_sha256`), and refuses a `user.bazelrc` with a line naming `//bazel:` (Rattle's flags, which can swap the compiler), `override_module`, `override_repository`, `inject_repository` or `registry`, or importing another file (`import`, `try-import`). Builds read no other Bazel configuration: they run with `--nohome_rc --nosystem_rc` and without `BAZELRC`, so `~/.bazelrc` and `/etc/bazel.bazelrc` cannot select another compiler. After a proved build succeeds, `build/rattle` and any copy of it the build left must still have the sha256 the checks recorded before it; otherwise the build is the worker's failure. With `checked = "take"`, it also records one sha256 over `build/checked/*.tar`.

## Safety

Use a disposable machine. Unproved builds can corrupt memory, and the worker runs code from your project. Never put secrets on it. The original function and expected answers stay on your machine; only Rattle builds, port runs and verdicts are remote.

Staging tars an allowlist of regular files, checks the sha256 remotely and unpacks into a new read-only `workdir/<project>-<sha>-<nonce>/`, used once.

## Configuration

A `[worker]` table in `rattle-anything.toml`, or in `~/.config/rattle-anything/config.toml`. Unknown keys and tables are rejected in both files:

```toml
[worker]
kind = "ssh"
host = "builder"
rattle_root = "/home/build/rattle/rattle"
workdir = "/home/build/work"
rattle_rev = "<full 40- or 64-digit commit hash>"
# rattle_sha256 = "<sha256 of build/rattle, as doctor prints it>"
timeout_s = 300
build_timeout_s = 3600
checked = "off"
```

| Field | Meaning |
| --- | --- |
| `kind` | `ssh`, `local` or `fake` |
| `host` | ssh host, optionally with login name |
| `rattle_root` | folder holding Rattle's `MODULE.bazel` |
| `workdir` | directory for staged builds |
| `rattle_rev` | full 40- or 64-digit commit hash of the Rattle checkout, compared ignoring case; required for a proved build, which runs the `doctor` checks first and refuses on any failure, a different revision or a dirty checkout. Missing or abbreviated, `gate`, `prove`, `compare --proved` and `doctor` exit 2 before anything is staged |
| `rattle_sha256` | optional sha256 of the bootstrapped `build/rattle`. The revision does not cover that file, since Git ignores it; `doctor` prints its digest and a proved build records it in `contracts.toml` and the gate's verdict line. Set, a different compiler fails the checks |
| `timeout_s` | timeout in seconds of the checks, staging and replay, default 300, at most 86400; a replayed case gets at most 10 s |
| `build_timeout_s` | timeout in seconds of one Bazel build or trial, default 3600, at most 86400. An ssh worker enforces it itself with `timeout`, stopping Bazel's whole process group, so a build outlives neither its deadline nor a lost connection; the client waits a minute longer. The first build on a worker compiles AnTT and checks Rattle's logic and standard library, about 5 minutes on 12 cores by Rattle's own estimate, before it gets to the port |
| `checked` | `off` (default) or `take`; `take` trusts prechecked proofs and the verdict says so |

Paths must be absolute, match `[A-Za-z0-9._/-]` and contain no `..`; staged paths must also resolve under `workdir`, while `rattle_root` may live elsewhere. For ssh, `host`, `rattle_root` and `workdir` are required; for local, `rattle_root` is required and `workdir` defaults to the system temporary directory. Without a `workdir`, the local Bazel disk cache is `rattle-anything-disk-cache-UID` there; it is created `0700`, and a cache you do not own or that others can write is refused.

### Build caches

Every staged build gets a fresh Bazel output base, deleted with the stage, but they all share one Bazel disk cache under `workdir` (`rattle-anything-disk-cache`), so AnTT's compilation and the checks of Rattle's logic and standard library are paid once per worker; later builds still start a new Bazel process (`bazel --batch`, with no server kept between builds) and analyze. A trial (`prove --only`) also keeps AnTT's cache for each project in `workdir/rattle-anything-dev-state/dev-<project>/`, created `0700` and passed to Rattle's `.dev` target as `RATTLE_DEV_STATE`, so later trials skip what has not changed. No build reads that cache, so no verdict rests on it.

To warm a new worker before the first real build, run any proved build, for example `rattle-anything prove` on the `examples/max` copy that `scripts/worker/demo-real.sh` makes.

### Named profiles

Either file may also hold `[workers.NAME]` tables with the same fields. The backend names `ssh`, `local` and `fake` are reserved: a `[workers.fake]` (or `local`, `ssh`) table is rejected, so `--worker fake` always means the fake toolchain. For example:

```toml
[workers.fast]
kind = "local"
rattle_root = "/home/build/rattle/rattle"
workdir = "/home/build/work"
```

### Selecting a worker

`--worker` and `RATTLE_ANYTHING_WORKER` take a name. A name selects the `[workers.NAME]` profile from the project file, then the user file. If no profile has that name and it is a backend name (`ssh`, `local` or `fake`), it selects a `[worker]` table of that kind, or that backend with default settings (a `local` worker has none that work, since it needs `rattle_root`). Any other name fails with `unknown worker`. The ssh `host` is not a worker name. `--worker fake` needs no configuration and runs the fake toolchain.

### Precedence

`--worker` > `RATTLE_ANYTHING_WORKER` > project config > user config. An empty `RATTLE_ANYTHING_WORKER` counts as unset. With no name and no `[worker]` table, commands that need a worker exit 2.

## Check it

```sh
rattle-anything doctor
```

`doctor` names the worker, how it was selected and the file that defined it, then checks local tools and the worker: reachability, an x86-64-v3 CPU, RAM, cores (a warning only), the tools above, 10 GB free under `workdir`, `bazel --version` run in `rattle_root` printing `bazel 9.3.1`, the Rattle revision against `rattle_rev`, a clean checkout whose top level, or its `rattle` folder, is `rattle_root`, and the bootstrapped compiler `build/rattle`, whose sha256 it prints. With `checked = "take"` it also needs `build/checked/*.tar` and prints how many there are and one sha256 over them. A failed check exits 3; a missing or abbreviated `rattle_rev` exits 2.

A build is the port's failure only when Bazel exits 1, a failed target. Any other Bazel exit code (a bad command line, an interruption, running out of memory, an environment or internal error), a build stopped by a signal, a missing input file such as an absent `build/rattle`, and a build that exits 0 but leaves no harness binary exit 3 instead, and `prove` leaves `contracts.toml` as it was.

## Temporary Hetzner worker

`scripts/worker/` sets up a disposable Hetzner Cloud server as an ssh worker without manual steps on the server, then runs the `examples/max` demo against it from your machine. It works the same on any provider that takes cloud-init user data and offers x86-64 Ubuntu 24.04.

| File | Runs on | Does |
| --- | --- | --- |
| `hetzner-cloud-init.yaml` | the server, at first boot | creates the user `rattle` with your public key, installs the packages, writes `/etc/rattle-worker.env` and `bootstrap-rattle.sh`, and runs it |
| `bootstrap-rattle.sh` | the server | as root: checks the CPU and RAM, adds a swapfile, installs Bazelisk and rustup (pinned and checked against their sha256; rustup's self-update is off, and Bazelisk checks the Bazel 9.3.1 it downloads against its published sha256), clones Rattle at `RATTLE_REV` into `/home/rattle/rattle` and starts `rattle-bootstrap.service`; as `rattle`: checks the checkout, builds or restores `build/rattle`, runs Rattle's first build and writes `~/bootstrap.DONE` |
| `save-compiler.sh` | your machine | copies `build/rattle` off the server and checks its sha256 |
| `demo-real.sh` | your machine | writes the worker profile into a copy of `examples/max` (or `--example div`, `--example max64`), runs `doctor`, `record`, `scaffold`, `compare`, `infer`, `accept --all`, `prove` and `gate`, and keeps the transcript |

### Sizes

Rattle's README asks for x86-64 Linux with AVX2 (the scripts and `doctor` check all of x86-64-v3), about 10 GB of disk, 16 GiB of RAM to run builds, and 32 GiB with about 4-6 hours on 12 cores to bootstrap the compiler. Pick an x86 server type (not Arm) with at least 32 GB of RAM for a bootstrap, or 16 GB when you restore a saved compiler; the smallest disk of such types is enough. The server needs a public IPv4 address: the scripts clone from and download through github.com, which has no IPv6 address. More cores help less than you might expect, and memory limits them: Rattle's bootstrap runs stage 1 at most `MemAvailable / 4.3 GB` jobs at a time, while stage 2 is not capped by memory and its optimizing steps run up to one job per core. For a bootstrap, 8 to 12 vCPU with 32 GB, or 16 vCPU with 64 GB, keep cores and memory in step. One step needs about 17 GB by itself, so below 48 GiB of RAM the script adds a 16 GiB swapfile (`SWAP_GB`; 0 turns it off). Check current prices and availability in the Hetzner Console; they are not recorded here because they change.

### 1. Prepare the user data

```sh
scripts/worker/user-data.sh ~/.ssh/id_ed25519.pub > user-data.yaml || rm -f user-data.yaml
```

This puts your public key on the `ssh_authorized_keys` line of `hetzner-cloud-init.yaml` and changes no other line; any comment in the key is safe. It fails, and leaves no `user-data.yaml`, if the key file is missing, empty or not exactly one public key line. If you edit the file by hand instead, quote the key and change only that line. Either way, the server checks at first boot that the user `rattle` got a key, and stops if it did not. Keep `user-data.yaml` outside this repository.

`/etc/rattle-worker.env` in that file sets `RATTLE_REV`, the full Rattle commit to check out. The workspace's `MODULE.bazel` repeats Rattle's toolchain pin at the same commit, so change one only with the other. Leave `RATTLE_COMPILER_SHA256` empty to bootstrap; see [Restoring a saved compiler](#restoring-a-saved-compiler) to skip it.

### 2. Create the server

In the Hetzner Console: add a server, choose a location, the Ubuntu 24.04 image and an x86 type as above, keep the public IPv4 address, select your SSH key for `root`, and paste `user-data.yaml` under "Cloud config". The `root` key is required: `rattle` has no sudo and password logins are off, so root is the only way to rerun the setup if it fails. With the `hcloud` CLI:

```sh
hcloud server create --name rattle-worker --image ubuntu-24.04 --type <TYPE> --location <LOCATION> \
    --ssh-key <KEY_NAME> --user-data-from-file user-data.yaml
```

Billing starts now and runs until the server is deleted.

### 3. Wait for `bootstrap.DONE`

Give the server an alias in `~/.ssh/config`, which the later steps use and which keeps its address out of the demo's evidence:

```
Host rattle-worker
    HostName <SERVER_IP>
    User rattle
```

```sh
ssh rattle-worker 'ls bootstrap.*; tail -n 20 bootstrap.log'
```

The first login asks you to accept the server's host key. Setup runs in two parts. At first boot, cloud-init runs the system part as root (checks, swapfile, Bazelisk, rustup, the clone), whose output is in `/var/log/cloud-init-output.log`; it ends by starting `rattle-bootstrap.service`, which runs the user part as `rattle` and writes `~/bootstrap.log`. The service survives ssh disconnects and starts again after a reboot, and a bootstrap can print nothing for an hour. When it ends, `~/bootstrap.DONE` holds the Rattle revision, the compiler's sha256, how it got the compiler (`bootstrapped`, `restored` or `kept`) and the seconds each phase took.

On failure, `~/bootstrap.FAILED` names the part (`system` or `user`), the phase and the log to read. A failed preflight (CPU features, RAM, no key for `rattle`) needs another server. After fixing anything else, rerun the setup as root:

```sh
ssh root@<SERVER_IP> /usr/local/bin/bootstrap-rattle.sh system
```

It skips the steps already done, so it is the one command for either part: it finishes a system part that failed or was cut short by a reboot (cloud-init runs it only at first boot, and there is no service until it ends), then starts the service, which returns at once and reruns the user part. A bootstrap always starts over from stage 1, since Rattle's `bootstrap.sh` deletes its stages first; that includes a reboot during the compilation. A compiler that finished is kept, as long as `RATTLE_REV` is unchanged.

The first build is Rattle's own smoke test, `echo hello | bazel run //tests/programs/cat` in `rattle_root`, which checks the logic and standard library and proves and runs a program. It runs with `--lockfile_mode=error`: it reads Rattle's checked-in `MODULE.bazel.lock` as upstream's command does, but fails instead of rewriting it, so the checkout stays clean. Its cache is not shared with rattle-anything's staged workspaces, so the demo's first `compare` and `prove` still compile AnTT and check the logic once more; the demo profile allows two hours per build for that.

### 4. Save the compiler

```sh
scripts/worker/save-compiler.sh rattle-worker ~/rattle-compilers
```

It writes `rattle-<REV>` and `rattle-<REV>.sha256` after checking the copy against the sha256 in `bootstrap.DONE`; run again after an interruption, it checks the copy it saved and writes the `.sha256`. Rattle trusts a given compiler as it is, so keep it where only you can change it.

### 5. Run the demo

The evidence names the host exactly as you pass it, so use the alias from step 3:

```sh
scripts/worker/demo-real.sh --out /tmp/rattle-real-demo rattle-worker
```

It reads `bootstrap.DONE` in the login's home and writes this profile into `project/rattle-anything.toml`, a copy of `examples/max`:

```toml
[workers.hetzner]
kind = "ssh"
host = "rattle-worker"
rattle_root = "/home/rattle/rattle/rattle"   # the rattle folder of the checkout, which holds MODULE.bazel
workdir = "/home/rattle/work"                # created 0700 by the setup
rattle_rev = "<RATTLE_REV>"                  # the commit the setup checked out
rattle_sha256 = "<compiler_sha256 from bootstrap.DONE>"
build_timeout_s = 7200
```

Every command runs with `--worker hetzner`, which picks this project profile over `RATTLE_ANYTHING_WORKER` and any user configuration, and none of `fake`, `local` or `ssh`. Pass `--rev` or `--sha256` to require the revision and compiler you expect. The script stops at the first command that exits non-zero, `prove` and `gate` included; that is a result too. `gate` builds the proved harness again and then replays all 65,536 `(u8, u8)` inputs on the worker; the replay keeps up to 1024 inputs in flight, so it takes seconds to a few minutes rather than one round trip per input. The output folder holds `transcript.txt` (each command, its output as printed, exit code and duration), `summary.txt`, the worker's facts (CPU, RAM, Bazel version, revision, a clean checkout, compiler sha256), the sha256 of the `rattle-anything` binary and the local `ssh` (its path and `ssh -V`), the project with `cases.jsonl`, `contracts.toml` and `rattle/`, and `SHA256SUMS` over all of it. Nothing is rewritten after it is printed. The script ends with `demo finished: every step exited 0` and exit 0 only when every step passed and `SHA256SUMS` was written completely.

Commands run from the repository or the output folder with relative paths, and `rattle-anything` runs from a temporary folder on `PATH`, so the transcript names no folder on your machine except where `ssh` is installed; `RATTLE_ANYTHING_SSH` is unset so the recorded `ssh` is the one used. What remains is the host as you passed it, the worker's paths and hardware, the rattle-anything commit and its subject, and the times of each step. Since `SHA256SUMS` covers the transcript, redacting it afterwards breaks the checksums; pick the alias and `--out` before running.

### 6. Tear down

- [ ] The evidence folder is copied somewhere safe and has `SHA256SUMS`.
- [ ] `save-compiler.sh` reported the compiler saved with a matching sha256.
- [ ] Optional: take a snapshot (Console: the server, Snapshots). Snapshots are billed per GB and month, and one can only be restored to a type with an equal or larger disk; the saved compiler is usually enough.
- [ ] **Delete the server** (Console: the server, Delete; or `hcloud server delete rattle-worker`). A powered-off server is still billed.
- [ ] The Console lists no server, volume or primary IP left from this run.
- [ ] `ssh-keygen -R <SERVER_IP>` forgets the host key, since the address will be reused.

### Restoring a saved compiler

To skip the bootstrap on a later server, set in `/etc/rattle-worker.env` of the user data:

```sh
RATTLE_REV=<the revision in the saved file's name>
RATTLE_COMPILER_SHA256=<the sha256 in rattle-<REV>.sha256>
RATTLE_COMPILER_URL=<an https URL you control>   # or leave empty and copy the file in
```

With no URL, copy the file within `RESTORE_WAIT_S` seconds (two hours by default) of creating the server:

```sh
scp ~/rattle-compilers/rattle-<REV> rattle-worker:restore/rattle
```

With a URL, a download that does not have that sha256 fails the setup at once. Without one, the service waits until a file with that sha256 is there. Either way it installs it as `build/rattle` and goes on with the first build. A restore needs 16 GB of RAM and no swapfile, and its `bootstrap.DONE` says `compiler=restored`.
