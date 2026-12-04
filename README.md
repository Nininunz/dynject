# dynject (custom engine)

This is an experimental fork of [ut0mt8/dynject](https://github.com/ut0mt8/dynject),
a dylib injection daemon for macOS arm64e. It loads tweak dylibs into applications
at launch, before app code runs. The fork adds launch and config hardening,
SHA-256 approvals for tweaks, and support for app paths on a macOS cryptex.

The current build has been tested in a disposable macOS 27.2.1 (26B131) Apple
Silicon VM and on one Mac with that same build. Other macOS versions and machines
have not been validated. Start with the [dedicated test VM](tools/vm/README.md).

The signed engine prereleases
([0.1.0-alpha.2](https://github.com/Nininunz/dynject/releases/tag/v0.1.0-alpha.2), the newest, and
[0.1.0-alpha.1](https://github.com/Nininunz/dynject/releases/tag/v0.1.0-alpha.1))
support only macOS build `26B131` on Apple Silicon. 0.1.0-alpha.2 was run in
the test VM; it has not been installed on a daily-use Mac. How the engine works
and what it does when the daemon stops or hangs are described in
[docs/architecture.md](docs/architecture.md) and
[docs/resilience.md](docs/resilience.md). Workbench 0.1.18 provides
the signed package review and installer; its fixed root helper needs a separate
one-time manual trust bootstrap. See the
[host installer guide](https://github.com/Nininunz/dynject-workbench/blob/v0.1.18/docs/engine-installer-host.md).

---

## How it works

Every macOS app passes through `xpcproxy`, which calls `posix_spawn` to create
the final process. dynjectd intercepts this by subscribing to EndpointSecurity `AUTH_EXEC`
events for xpcproxy creation and installing a hardware breakpoint at `posix_spawn`.
When the breakpoint fires, it adds `DYLD_INSERT_LIBRARIES` to the envp argument.

`dynject_loader` hooks amfid temporarily at boot to approve dynjectd's
entitlements (`com.apple.developer.endpoint-security.client`,
`task_for_pid-allow`), then restores amfid and exits.

---

## Build and test

```bash
make
make test
```

The `make install` target is a low-level first-install command: it refuses to
overwrite an existing engine and has no automatic rollback. Do not use it as
an upgrade procedure on a working Mac. A host upgrade needs a tested
binary bundle, checksums of both old and new files, a verified backup, and a
rollback plan. See [installation and recovery](docs/install.md).

The VM setup script builds this checkout and creates a denied-by-default test
configuration. It does not install anything on the host Mac.

---

## Directory layout

```
/opt/dynject/
├── bin/
│   ├── dynjectd           — injection daemon (runs continuously)
│   └── dynject_loader     — amfid patcher (runs once at boot, then exits)
├── etc/
│   └── dynjectd.conf      — configuration
├── lib/
│   └── tweaks/            — drop .dylib tweak files here
└── log/                   — logs
```

---

## Configuration

`/opt/dynject/etc/dynjectd.conf`:

```ini
# dynjectd.conf — dylib injection configuration
#
# Location: /opt/dynject/etc/dynjectd.conf
# Reload:   sudo launchctl kickstart -k system/com.dynject.dynjectd
#           (the loader stops the running dynjectd and starts a new one)
#
# dylib:path:allow          inject into all matched processes (default)
# dylib:path:deny           inject into no processes unless overridden
# dylib:path                shorthand for dylib:path:allow
#
# dylib-approval:enforce    refuse unapproved tweaks
# dylib-sha256:path:digest  approve one exact dylib file (64 hex characters)
#
# dylib-override:path:allow:bundle_pattern   inject for matching bundle IDs
# dylib-override:path:deny:bundle_pattern    skip for matching bundle IDs
#
# An override may stand before or after its dylib line. One that names a path
# with no dylib line is ignored and reported in the log ("config: ...").
#
# bundle_pattern is matched as a substring against the XPC service bundle ID.
# First matching override wins; falls back to the dylib's default policy.
#
# The service label is chosen by whoever starts the job, so for a program in
# an app bundle the same rule is also applied to "application.<id>.", where
# <id> is the CFBundleIdentifier in the app's own Info.plist (compared without
# regard to case). A dylib is injected only if both say so: an allow override
# has to match the app's identifier too, and a deny override applies if it
# matches either.
#
# Examples:
#
#   Inject everywhere:
#     dylib:/opt/dynject/lib/tweaks/libBrutalium.dylib:allow
#
#   Inject everywhere except Finder and Dock:
#     dylib:/opt/dynject/lib/tweaks/libUITweak.dylib:allow
#     dylib-override:/opt/dynject/lib/tweaks/libUITweak.dylib:deny:com.apple.Finder
#     dylib-override:/opt/dynject/lib/tweaks/libUITweak.dylib:deny:com.apple.Dock
#
#   Debug tool injected only into one app:
#     dylib:/opt/dynject/lib/tweaks/libDebugHook.dylib:deny
#     dylib-override:/opt/dynject/lib/tweaks/libDebugHook.dylib:allow:application.com.myapp

# dylib:/opt/dynject/lib/tweaks/libMyTweak.dylib:allow

# ── Process allow/deny rules ─────────────────────────────────────────
# These filter by PROCESS NAME (resolved at posix_spawn time).
# Evaluated after dylib policy, before injection.
# A deny rule wins over an allow rule. An empty rule or pattern is ignored.
#
# allow:Terminal
# allow:Safari
# deny:Finder

# ── Default UI app rule ───────────────────────────────────────────────
# Inject into processes inside standard .app bundles.
# yes/no settings take yes, no, true, false, on, off, 1 or 0.
ui_apps:yes

# ── Helper filtering ──────────────────────────────────────────────────
# Skip GPU/Renderer/Plugin sub-processes.
skip_helpers:yes

# Switch to enforce only after adding one digest for each configured dylib.
# dylib-approval:enforce
# dylib-sha256:/opt/dynject/lib/tweaks/libMyTweak.dylib:<sha256>

```

The default approval mode is `audit`: unapproved tweaks are logged and still
injected. `enforce` skips them. An approval is valid only when the file's SHA-256
matches, its path is root-controlled without symlinks or writable ACL entries,
and every linked library is under `/System/Library/` or `/usr/lib/`. A library
loaded later by the tweak itself is outside this check. See
[`dynjectd.conf.example`](dynjectd.conf.example) for the full grammar and
[security notes](SECURITY.md) for the limits.

---

## Boot sequence

The LaunchDaemon (`/Library/LaunchDaemons/com.dynject.dynjectd.plist`) runs
`dynject_loader` which:
1. Hooks amfid's validation method with a trampoline (real validation runs;
   one failed result is turned into YES, once)
2. Launches dynjectd (whose entitlements are approved by the hook)
3. Removes the hook as soon as the launch returns (the kernel has amfid check
   the signature during the launch)
4. Exits

The hook approves a single signature and stops by itself after 300 ms, so it
ends even if the loader is killed before step 3; the next run then puts
amfid's original instructions back before hooking again. If another program
gets its signature approved in that window instead of dynjectd, dynjectd fails
to start and the loader logs an error.

dynjectd then runs continuously, intercepting app launches.

---

## Logs

```bash
tail /opt/dynject/log/dynjectd.log

# verbose:
sudo /opt/dynject/bin/dynjectd -v
sudo /opt/dynject/bin/dynject_loader -v

```

---

## Requirements

- Apple Silicon with arm64e support; tested on macOS 27.2.1 (26B131)
- Xcode command-line build tools
- A disposable macOS VM for the documented test workflow
- Filesystem and debugging SIP protections disabled inside that VM for the
  engine test; the VM setup checks this state but cannot make the Recovery
  change for you
- Library validation disabled inside that VM for injection tests; the setup
  script applies this guest-only setting

These settings weaken the guest. Do not copy them to your host just to try the
project. The project does not use a kernel or system extension.

---

## Thanks

- [CoreBedtime](https://github.com/CoreBedtime) main inspiration from ammonia/playground
- [Zeyad Azima](https://zeyadazima.com/notes/osmrnotes/) great ressources
- and many others...

