# dedicated dynject test vm

the utm guest is named `Dynject Test`. it is a fresh macos 27.2.1 install.
nothing here installs an engine on the host mac.

## one-time setup

1. run `./tools/vm/prepare.sh <ipsw-path>` in a host terminal. it creates and
   installs a macos 27.2.1 apple virtualization vm named `Dynject Test`, with
   8 gib of memory and a 128 gib sparse disk. it refuses to replace an existing
   vm. it asks for a new guest-only password without showing or saving it, then
   utm creates account `test`, enables automatic login, and enables ssh.
2. stop the guest, start `Dynject Test` in utm recovery mode, and in the
   recovery terminal run `csrutil enable --without fs --without debug`. this
   leaves the other protections on. restart the guest. `setup.sh` applies and verifies the library validation
   setting automatically inside the guest; no long command needs to be typed.
3. run `./tools/vm/finish.sh` on the host. it downloads the pinned official utm
   guest tools package, verifies its checksum, and installs it in the guest
   over ssh. enter the guest password at the ssh and sudo prompts. allow
   `spice-vdagent` and `spice-vdagentd` if macos asks. clipboard sharing is
   already enabled in this vm's configuration and activates on the next boot.
   the same script builds this checkout's daemon, loader and a harmless denied
   baseline dylib, creates a dedicated ssh key under
   `tools/vm/.local/`, copies the baseline files into the guest, and prompts
   for the guest password on first connection. it checks the recovery state,
   sets library validation in the guest, verifies the daemon and original
   amfid entry, shuts down the guest, and creates or refreshes the clean
   snapshot. it does not store the password.

## test runs

packages in this folder: `smoke` (a denied dylib stays out), `faults` (what a
launch does when the daemon freezes or dies) and `build-gate` (the loader on a
macos build it was not tested on). the last two have a `build.sh` that makes
the package from this checkout: `./tools/vm/build-gate/build.sh <dir>`, then
`./tools/vm/run.sh <dir>`.

`./tools/vm/run.sh /path/to/test-package` restores the clean snapshot, starts
the guest without saving changes, checks the package checksums, uploads it,
runs its `run.sh` as root, copies its results into `tools/vm/.local/results/`,
and stops the guest. the package must include `SHA256SUMS` and `run.sh`.

the package must target `Dynject-Test.local`; the runner does not rewrite its
contents. a package is separate from the guest setup; the repository's
`make test` suite needs no vm. results stay outside git under
`tools/vm/.local/results/`.

After `finish.sh`, run `./tools/vm/run.sh ./tools/vm/smoke` to check the repo-built
baseline in a disposable boot. The included smoke package checks the daemon's
signature and enforce startup, launches TextEdit, and confirms its denied test
dylib was not loaded. It does not replace the daemon's unit tests or exercise
every injection and rollback case.

## when a run is stuck

`run.sh` ends the guest test after `DYNJECT_VM_TIMEOUT` seconds (900 if unset)
and bounds the steps that copy results out, then force-stops the guest as
before. from another terminal, `./tools/vm/recover.sh` force-stops the guest
and restores the clean snapshot. it touches no other vm.

## fault observations

`./tools/vm/faults/build.sh <dir>` builds a package that freezes and kills the
daemon in the guest and records what launches do. run it with
`./tools/vm/run.sh <dir>`. the package brings its own test dylib and
`amfid_state`, so it does not depend on what the snapshot holds. the results
are written up in `docs/architecture.md`, section 10.
