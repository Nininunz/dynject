# dedicated dynject test vm

the utm guest is named `Dynject Test`. it is a fresh macos 27.2.1 install,
separate from the older `Dynject VM`. nothing here installs an engine on the
host mac.

## one-time setup

1. run `./tools/vm/prepare.sh <ipsw-path>` in a host terminal. it creates and
   installs a macos 27.2.1 apple virtualization vm named `Dynject Test`, with
   8 gib of memory and a 128 gib sparse disk. it refuses to replace an existing
   vm. it asks for a new guest-only password without showing or saving it, then
   utm creates account `test`, enables automatic login, and enables ssh.
2. stop the guest, start `Dynject Test` in utm recovery mode, and in the
   recovery terminal run `csrutil enable --without fs --without debug`. this
   matches the existing test vm's sip configuration; keep the other protections
   on. restart the guest. `setup.sh` applies and verifies the library validation
   setting automatically inside the guest; no long command needs to be typed.
3. run `./tools/vm/finish.sh` on the host. it downloads the pinned official utm
   guest tools package, verifies its checksum, and installs it in the guest
   over ssh. enter the guest password at the ssh and sudo prompts. allow
   `spice-vdagent` and `spice-vdagentd` if macos asks. clipboard sharing is
   already enabled in this vm's configuration and activates on the next boot.
   the same script creates a dedicated ssh key under
   `tools/vm/.local/`, copies the baseline files into the guest, and prompts
   for the guest password on first connection. it checks the recovery state,
   sets library validation in the guest, verifies the daemon and original
   amfid entry, shuts down the guest, and creates or refreshes the clean
   snapshot. it does not store the password.

## test runs

`./tools/vm/run.sh /path/to/test-package` restores the clean snapshot, starts
the guest without saving changes, checks the package checksums, uploads it,
runs its `run.sh` as root, copies its results into `tools/vm/.local/results/`,
and stops the guest. the package must include `SHA256SUMS` and `run.sh`.
the runner adapts the old package's hostname guard to this guest, then updates
that file's checksum. it never modifies the source package.

the staged linked-library test is
`../notes/vm-test-2026-11-26-custom-engine-3-staged` from the parent project
folder. its original script assumes the older guest already has an engine; the
baseline setup supplies one here.
