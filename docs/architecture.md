# how the engine works

this note describes the engine as it is at commit e530a0f, for whoever changes
it next. it adds no behaviour.

every statement here is one of two kinds:

- **[code]** read from the source. nobody watched it happen.
- **[seen]** observed in the test vm (macos 27.2.1, build 26B131), with the
  date and the result folder.

where the two could differ, the note says so. a section with no [seen] line
has not been observed.

the files:

| file | lines | what it is |
|---|---|---|
| `com.dynject.dynjectd.plist` | 27 | the launch job. it runs the loader, not the daemon |
| `dynject_loader.c` | 707 | starts the daemon. patches amfid for one signature check |
| `amfid_stub.s` | 32 | the code the loader copies into amfid |
| `dynjectd.c` | 1993 | the daemon: config, launch interception, policy, injection |
| `tweak_trust.c` | 290 | safe open, sha-256, linked-library check |
| `log.c` | 59 | one log line per call, shared by both programs |
| `dynjectd.entitlements` | 15 | what the daemon's ad-hoc signature asks for |

## 1. the start path

1. launchd loads `com.dynject.dynjectd` at boot (`RunAtLoad`, user root). the
   job has no `KeepAlive`. its program is `/opt/dynject/bin/dynject_loader`
   with `-d`, `-c` and `-l`. [code]
2. the loader checks it is root and that the daemon file can be executed, then
   opens the log. [code]
   then the build gate (section 9): on a macos build other than the one a
   release loader was tested on, it logs `PAUSED`, exits with status 3 and
   does none of the steps below, unless `/opt/dynject/etc/allow-build` names
   the running build. [code] [seen]
3. it stops every running process owned by root whose name is the daemon's
   file name: SIGTERM, 3 seconds of grace, then SIGKILL and up to 2 more
   seconds. the name comparison uses the kernel's short name, so only its
   first 15 characters count. [code]
4. it finds amfid by its exact path `/usr/libexec/amfid`, gets its task port
   with `task_for_pid`, and resolves
   `-[AMFIPathValidator_macos validateWithError:]` in its own copy of the
   framework. it relies on amfid mapping the same shared cache at the same
   address. [code]
5. it reads the first 16 bytes of that method in amfid and compares them with
   its own copy. equal: go on. an entry hook from an earlier loader: put the
   original bytes back first. anything else: stop, nothing is patched. it also
   stops if one of those four instructions depends on its address. [code]
6. it allocates two pages in amfid (code, then one data page for a "used"
   flag), writes a trampoline and the stub, and writes a 16-byte jump over the
   method's entry while amfid is suspended and no thread is inside those 16
   bytes (up to 50 tries, 1 ms apart). [code]
7. the stub always runs the real validation. it turns a "no" into "yes" at
   most once, and only before a counter deadline 300 ms after the hook was
   built. [code]
8. the loader starts the daemon with `posix_spawn`, in its own process group,
   passing the config and log paths. [code]
9. it reads the "used" flag, puts the method's original bytes back, waits
   20 ms, and checks whether the daemon has already exited. it logs one of
   "done", "exited right after launch", or "exited although one signature was
   approved". then it exits. the two pages stay mapped in amfid. [code]
10. the daemon is now a child of launchd with nothing watching it. [code]

what follows from this, all [code]:

- each daemon start costs 32 kib in amfid that is never freed. it does not
  add up to much unless the job is restarted very many times in one boot.
- the loader notices a daemon that dies in its first 20 ms. a daemon that
  fails later (for example at `es_new_client`) is reported only in
  `dynjectd.error.log`, and the loader has already logged "done".
- a second run of the job stops a healthy daemon before it knows whether it
  can start a new one. if step 4, 5 or 6 then fails, no daemon is running.
- the loader needs `task_for_pid` on amfid. it has no entitlements of its
  own, so this depends on the machine's sip settings.

## 2. the daemon's start

in order, all [code]:

1. `config_set_defaults`, then the arguments, then `config_load` on the given
   path or `/opt/dynject/etc/dynjectd.conf`. the file is opened through
   `tweak_open_trusted` and parsed from that same descriptor. if the path
   fails the check it is read by name instead, and the daemon remembers that
   and why. a missing file is the same as an empty one.
2. not root: exit 1. no `dylib` line: exit 1 ("no dylibs configured"). so an
   empty or missing config means no daemon at all, not a daemon that injects
   nothing.
3. `find_intercept_addresses` looks up `posix_spawn` and `execve` in the
   daemon's own process and keeps the two addresses.
4. the log is opened. everything before this point went to stderr, which is
   the job's `dynjectd.error.log`.
5. if the config was not read through the checked open: with
   `dylib-approval:enforce` the daemon exits, with `audit` it logs a line and
   goes on. the file that was checked is the file that was parsed.
6. it logs each dylib and the approval summary.
7. `warm_digest_cache`: the approval check runs once for every configured
   dylib, and a log line says how long it took. nothing is intercepted until
   it is done.
8. `es_new_client`, then `watch_only_xpcproxy`: target-path muting,
   inverted, so the system sends the client only execs of
   `/usr/libexec/xpcproxy`. if that can't be set up, every exec is sent, as
   before. a log line says which. then `es_subscribe` for `AUTH_EXEC` only.
9. handlers for SIGTERM and SIGINT, then `dispatch_main`.

the config is never read again. there is no reload.

## 3. the launch path

### 3a. the endpoint security callback, `handle_auth_exec`

it runs on the client's queue, one message at a time: for execs of xpcproxy
only when the narrowing in section 2 is in place, else for every exec. all
[code].

1. no process or no target in the message: allow.
2. daemon stopping (`g_stopping`): allow.
3. the target is not `/usr/libexec/xpcproxy` exactly, or is not a platform
   binary: allow. this is where nearly every exec leaves.
4. fewer than two arguments, or an empty second argument: allow. the second
   argument is the launchd label of the job being started.
5. `service_name_is_system_daemon`: a built-in list of about forty names,
   matched as a whole component of the label. a match is allowed without
   injection, before any config rule is looked at.
6. `bundle_id_wants_injection`: deny rules, then allow rules, then the
   built-in patterns `application.`, `com.apple.Finder`, `com.apple.Dock.`,
   `com.apple.controlcenter`, `homebrew.`, each found anywhere in the label.
   no match: allow without injection.
7. `task_for_pid` on the process doing the exec.
8. `make_exception_port`, then `task_set_exception_ports` for breakpoints.
9. `set_hw_bps`: on every thread, hardware breakpoint 0 at `posix_spawn` and
   1 at `execve`. a thread whose state can't be read is skipped, and the
   result of `thread_set_state` is not checked.
10. `spawn_xpc_handler`: a detached thread per launch, counted in
    `g_active_handlers`. the label is copied with every byte outside
    printable ascii replaced by `?`.
11. `es_respond_auth_result(ALLOW)`, uncached.

any failure in 7 to 10 undoes what was set up and allows the exec. the
callback never denies. before step 7 and again before step 9 it compares the
clock with the message's deadline, and with less than a second left it
allows the exec with `SKIP (deadline)` and sets nothing up. steps 7 to 10
are mach calls and a thread creation. they are normally quick but have no
bound of their own.

### 3b. the handler thread, `xpc_handler_thread`

all [code].

1. it waits for a breakpoint exception for up to 10 seconds, in 250 ms
   slices. during this wait the process is running. the wait ends early when
   the task is gone or the daemon is stopping.
2. on a timeout it removes the breakpoints and looks once more for a message,
   so a thread that hit the breakpoint at that moment still gets an answer.
   otherwise it logs `SKIP (timeout)`, `(launch ended)` or `(daemon stopping)`.
3. a message is used only if it is a `mach_exception_raise` of the right
   shape whose sender's audit token has pid 0, which is the kernel. anything
   else is destroyed and the handler gives up on that launch.
4. it reads the thread's registers and removes the breakpoints.
5. stopped at `posix_spawn`: `handle_posix_spawn_bp` (3c). stopped at
   `execve`: logs `SKIP (execve path)`. nothing is ever injected on that
   path.
6. it replies to the exception, which lets the thread continue, and releases
   the task and the exception port.

from the moment the breakpoint is hit until step 6, that one thread of the
process is held. the part of the decision that reads files has 2 seconds
(3c). the reads and writes of the target have no limit of their own.

### 3c. the decision, `handle_posix_spawn_bp`

all [code]. the process is held throughout.

steps 2 to 4 are `decide_launch`. it runs on a thread of its own through
`run_with_budget`, and the handler waits for it at most 2 seconds
(`DECISION_BUDGET_MS`). past that the handler logs `SKIP (decision took too
long)` and lets the launch go as it was. the work is left to finish alone,
which fills the digest cache for the next launch. it never touches the
target; steps 1, 5 and 6 are the handler's.

1. read the path about to be spawned from register x1 in the target.
2. `check_match(name, path)`: a name containing `" Helper"` is skipped when
   `skip_helpers` is on. then deny rules, then allow rules, each as a
   substring of the name or the path. then, with `ui_apps` on,
   `path_is_ui_app`: the path starts with one of five app folders and has
   `.app/` after it. the comparison is on the path as written, not resolved.
3. `bundle_identifier_for_executable`: `realpath`, find the innermost `.app`,
   read `CFBundleIdentifier` from its `Contents/Info.plist` or `Info.plist`
   (no symlink followed for the last component, 1 mib limit).
4. `build_dyld_for_bundle`: for each dylib in config order,
   - `dylib_policy_for` on the label: the first override whose pattern is in
     the label wins, else the dylib's default.
   - if the program is in a bundle, the same on `application.<identifier>.`
     without regard to case. the dylib is used only if both say yes.
   - `access` on the path, then `dylib_approval`. not approved: skipped under
     `enforce`, logged and used under `audit`.
   - appended to the value, unless it would not fit in 4096 bytes.
5. `make_envp_with_dyld`: read the environment through register x5 (at most
   511 entries), merge with a `DYLD_INSERT_LIBRARIES` the launch already has,
   allocate memory in the target, write the new strings and pointer array.
6. set x5 to the new array.

an error in any read leaves the launch as it was, with a `SKIP` line.

### 3d. the approval, `dylib_approval`

all [code].

1. `tweak_open_trusted`: walk the path from `/` with `openat`, no symlinks.
   each component must be owned by root, not writable by group or others,
   and carry no access control entry that allows a change.
2. if device, inode, size and both times match the cache entry, reuse its
   digest and linked-library result. otherwise hash the file (limit 256 mib,
   failing if the file changed meanwhile) and run `tweak_links_only_system`.
3. compare with the `dylib-sha256` line. results: ok, missing, mismatch,
   unsafe, dependency.

the cache is indexed by the dylib's position in the config. that is only
correct because the config never changes while the daemon runs.

### 3e. after the reply

dyld, inside the new process, loads the listed files or drops them. the
daemon does not learn which. [code]

## 4. stopping

all [code].

- SIGTERM or SIGINT: `stop_daemon` sets `g_stopping`, unsubscribes, waits up
  to 2.5 seconds for `g_active_handlers` to reach zero, logs how many are
  left, and calls `exit(0)`.
- a handler in its 10 second wait notices within 250 ms, removes its
  breakpoints and ends. a handler already inside 3c is not interrupted, but
  its decision is limited to 2 seconds, under the 2.5 the daemon waits.
- SIGKILL, a crash or a freeze: none of this runs.
- the loader's grace before SIGKILL is 3 seconds, longer than the daemon's
  2.5.

## 5. the functions on the decision path, by kind

this list is what e1 (splitting policy out) is designed from.

**parsing: text to config.** all in `dynjectd.c`, all write `g_config`.

| function | note |
|---|---|
| `config_set_defaults` | clears everything, `ui_apps` and `skip_helpers` on |
| `config_load` | the line grammar. opens and reads the file itself, and writes `g_config_trusted` |
| `config_set_bool` | yes/no words |
| `config_attach_overrides` | matches `dylib-override` lines to dylibs by path |
| `config_attach_approvals` | matches `dylib-sha256` lines to dylibs by path |
| `config_warn` | writes `g_config_warnings` |
| `tweak_parse_sha256` | `tweak_trust.c`. pure |

**policy: config plus facts to a decision.** they read `g_config` and take
strings. none touches a file or another process.

| function | decides |
|---|---|
| `exec_target_is_xpcproxy` | whether an exec is looked at. no config |
| `service_name_is_system_daemon` | built-in exclusion by label. no config |
| `bundle_id_wants_injection` | the label gate |
| `name_is_helper`, `path_is_ui_app` | parts of `check_match`. no config |
| `check_match` | the path gate |
| `dylib_policy_for` | one dylib for one subject |
| `tweak_is_system_library_path` | whether a linked name is a system one |
| `dyld_list_has`, `merge_dyld_values`, `envp_pointer_count`, `dylib_count_in_value` | string and counting helpers. no config |

**evidence: facts taken from outside.**

| function | reads |
|---|---|
| `handle_auth_exec` (the message fields) | exec target path, platform flag, argument 1, audit token |
| `read_remote_string`, `read_remote_u64` | the target's memory |
| `exception_request_valid` | a mach message and its audit trailer |
| `read_info_plist_identifier`, `bundle_identifier_for_executable` | the app's `Info.plist`, after `realpath` |
| `tweak_open_trusted`, `acl_allows_change` | ownership, modes and acls along a path |
| `tweak_hash_fd` | a file's bytes |
| `tweak_links_only_system`, `slice_links_only_system` | a mach-o's load commands |
| `dylib_approval`, `same_file_state` | combines the three above with the cache |

**mixed today.** these are where a split has to cut:

- `build_dyld_for_bundle` does policy (`dylib_policy_for`, the two-subject
  rule, the enforce/audit choice), evidence (`access`, `dylib_approval`),
  output (the value) and logging in one loop.
- `handle_posix_spawn_bp` reads the target and writes it. the deciding in
  between is now `decide_launch`, which takes a path and a label and returns
  a match result and a value. it still reads files.
- `dylib_approval` gathers evidence and also compares it with the config.
- `config_load` opens the file and parses it. the parser can't be given
  text.
- `handle_auth_exec` filters and then arms.

**mechanism, not decision:** `find_intercept_addresses`, `strip_pac`,
`set_hw_bps`, `make_exception_port`, `release_exception_port`,
`receive_exception`, `wait_for_exception`, `task_is_gone`,
`send_exception_reply`, `make_envp_with_dyld` (the writes),
`spawn_xpc_handler`, `xpc_handler_entry`, `run_with_budget`,
`warm_digest_cache`, `watch_only_xpcproxy`, `auth_can_go_on`, `stop_daemon`,
`install_stop_handler`, `copy_printable`, `approval_state_changed`.

## 6. the globals

`dynjectd.c`:

| global | written by | read by | guard |
|---|---|---|---|
| `g_config` | `config_set_defaults`, `config_load`, the two attach functions. all in `main` before the client exists | the callback and every handler thread | none. safe only because nothing writes after start |
| `g_config_warnings`, `g_config_warning_count` | `config_warn`, `config_set_defaults` | `main` | none needed, single thread |
| `g_config_trusted`, `g_config_untrusted_reason` | `config_load`, `config_set_defaults` | `main` | none needed, single thread |
| `g_posix_spawn_addr`, `g_execve_addr` | `find_intercept_addresses`, in `main` | `set_hw_bps`, `xpc_handler_thread` | none. written once |
| `g_digest_cache` | `dylib_approval`, `approval_state_changed` | the same | `g_digest_lock` |
| `g_digest_computations` | `dylib_approval` | tests | `g_digest_lock` |
| `g_active_handlers` | `spawn_xpc_handler`, `xpc_handler_entry` | `stop_daemon` | atomic |
| `g_stopping` | `stop_daemon` | the callback, `wait_for_exception` | atomic |
| `g_daemon_patterns`, `g_ui_bundle_patterns` | constant | | |

thread-local buffers: `links_reason` in `dylib_approval`, `existing` and
`merged` in `make_envp_with_dyld`.

`dynject_loader.c`: `g_verbose`, and `g_patch` (amfid's task, the method's
address, the pages, the original 16 bytes), written by `install_hook` and
cleared by `remove_hook`. one thread.

`log.c`: `g_program_name`, `g_logfile`, `g_verbose`, written once by
`log_init`. the log file is never rotated or limited in size.

a reload (e6) changes the first row. `g_config` would be written while
handler threads read it, and `g_digest_cache` is indexed by position in it.

## 7. what the daemon trusts, and from whom

all [code].

| input | comes from | what is done with it | what protects it |
|---|---|---|---|
| exec target path and platform flag | the kernel, through endpoint security | decides whether to intercept | exact path and platform binary |
| argument 1 of xpcproxy (the label) | whoever submitted the launchd job. a user can submit a job with any label in their own session | the system-daemon exclusion, the label gate, per-dylib policy | per-dylib policy must also pass on the app's own identifier. the label gate and the exclusion have no second check |
| the spawn path (x1) | xpcproxy's memory, which launchd filled from the job | the path gate, finding the bundle | read with size limits. `path_is_ui_app` compares the unresolved text, so `/Applications/../somewhere/x.app/` passes as an app folder |
| `CFBundleIdentifier` | a file inside the app, which the app's author or anyone who can write the bundle controls | the second per-dylib policy check | size limit, no symlink on the last component, ascii only |
| the environment (x5) | xpcproxy's memory | merged and rewritten | entry and length limits. unreadable means skip |
| exception messages | anyone holding a send right to the port, which the target can obtain | starts the decision | shape and kernel audit token. a forged message costs that launch its tweaks, nothing more |
| the config file | the file system | everything | read through the same checked open as the dylibs (section 2). a failed check is only fatal under `enforce` |
| dylib paths | the config | given to dyld | `tweak_open_trusted`, digest, linked libraries. under `audit` a failing dylib is still used |
| the dylib's bytes at load time | the file system, later | loaded by dyld | nothing but the ownership rules. the check and the load are not atomic |
| amfid's memory (loader) | amfid | patched | compared with the loader's own copy of the method |

the identity boundary, stated once: the label is chosen by whoever starts the
job, and the bundle identifier by whoever wrote the `Info.plist`. requiring
both stops a made-up label from pulling a tweak into an app it was not meant
for. neither says which signed build is running. the daemon never looks at a
code signature, a team id or a designated requirement.

a program outside any bundle (an allow rule on a bare binary, or a `homebrew.`
label) is judged on the label alone.

## 8. the november findings, checked against the code

the list is section 11 of the 2026-11-29 handoff. each was re-read in the
source on 2026-12-04. "holds" means the code does what the fix claims. it
does not mean the fix was watched working.

| # | finding | now |
|---|---|---|
| s1 | any path containing "xpcproxy" was intercepted; forged exception messages | holds. `exec_target_is_xpcproxy`, `exception_request_valid`, ports released only for a valid message |
| s2 | amfid hook approved everything for 200 ms and could stay | holds. one use, 300 ms, repair of a left hook, removed right after the spawn |
| s3 | per-app scoping trusted the label | holds for programs in a bundle. see the last paragraph of section 7 |
| s4 | labels logged raw | holds for the label and the app name. one gap, see below |
| s5 | acls ignored; mistyped mode meant audit; linked libraries not covered | all three hold. the third (006f5e1) was half done at the handoff and is now complete with tests |
| b1 | safari's cryptex path | holds |
| b2 | 300 ms breakpoint wait | holds, 10 s |
| b3 | daemon names inside other words | holds |
| b4 | a launch's own inserted libraries replaced | holds, `merge_dyld_values` |
| b5 | `ui_apps:false` read as yes | holds |
| b6 | overrides above their dylib, or mistyped, dropped silently | holds for those two cases. see below |
| b7 | allow beat deny at the label gate | holds |
| b8 | empty patterns, over-long lines | holds |
| b9 | a second daemon on reload; uninstall left it running | holds |
| b10 | a held launch died when the daemon went away | holds for a timeout and for SIGTERM within 2.5 s. not for SIGKILL, a crash, or a decision that takes longer |
| b11 | trampoline copied instructions it could not move | holds |
| b12 | amfid patched while running | holds |
| b13 | mixed log lines | holds |

`make test` passes on the host at this commit (2026-12-04): policy, the
environment rewrite, the stub, the loader's stop, approvals.

still open, from the handoff's own list of limits:

- code a tweak loads by itself (`dlopen`, `NSBundle`) is outside approvals.
- between the digest check and dyld opening the file, only ownership rules
  protect it.
- never exercised outside unit tests: a launch in flight when the daemon
  stops, deny before allow, a launch that really needs the long wait.

found while writing this note. none is fixed here:

1. the config was read by name and checked for ownership afterwards, as two
   opens. fixed since: one checked open is used for both. under `audit` a
   config that fails the check is still used, which is what audit means.
2. the bundle identifier was logged as read in the "label and app identifier
   disagree" line, so a crafted `Info.plist` with a line break could start a
   false log line. fixed since: it is cleaned like the label.
3. `path_is_ui_app` compares unresolved text (section 7). the result is that
   a program can get itself treated as an app. it gains tweaks in its own
   process, so the harm is small, but the rule is not what it looks like.
4. lines the parser dropped without a word: a line with no colon, an unknown
   key, a `dylib-override` with fewer than three fields, a `dylib-sha256`
   line past the 64th. fixed since: each is reported at start as a
   `config:` line.
5. `set_hw_bps` does not check `thread_set_state`. if arming fails, the
   launch waits the full 10 seconds for nothing and logs a timeout.
6. nothing bounded the time a process is held after its breakpoint (3b).
   hashing was the long part. fixed since: the digests are checked at start
   and the decision has a 2 second budget (3c).
7. the daemon exits when the config has no dylib (section 2). a tool that
   removes the last tweak leaves the job with nothing to keep running, and
   the loader logs "done" or "exited right after launch" depending on
   timing.
8. each daemon start leaves two pages in amfid (section 1).
9. the log has no size limit.
10. the daemon's failures after its first 20 ms are not seen by the loader
    (section 1).

## 9. what an untested macos build does

### the rule (s3, decided 2026-12-04)

refuse, with an opt-in override. a release loader has the macos build it was
tested on compiled in (`make TESTED_BUILD=...`, set by `tools/release/build.sh`
from the build it runs on). before it stops, reads or patches anything, the
loader compares that with `kern.osversion` (`build_gate.c`):

| case | what the loader does |
|---|---|
| the running build is the tested one | goes on. one verbose line |
| no tested build compiled in (a development build from `make`) | goes on, not checked. one verbose line |
| another build | logs `PAUSED macOS build X is not the build this engine was tested on (Y)…`, exits 3. no daemon is stopped or started, amfid is not looked up, nothing is injected. apps launch normally |
| another build, and `/opt/dynject/etc/allow-build` names it | logs `WARNING … running anyway because … names it` and goes on |

the allow file is the owner saying "run on this build though nobody tested
it". it holds one build name and nothing else but white space. it is read
through `tweak_open_trusted`, so it must be a regular file owned by root, not
writable by group or others, reached through no symbolic link. it covers that
one build: after the next macos update the names differ again and the engine
pauses again. there is no wildcard and no "always".

a build that cannot be read counts as another build. the daemon has no gate of
its own: it cannot start without the loader's one signature approval.

what the gate does not do: it does not make an untested build safe to run on
when allowed. and it only sees a change that comes with a new build name:
whether a rapid security response changes `kern.osversion` has not been
checked here.

[seen] in the test vm, 2026-12-04 (`tools/vm/build-gate`, results
`20261204-172006`), with three loaders from one checkout on build 26B131:

- tested on 26B131, and with no tested build: one daemon, amfid entry
  original, the baseline dylib loaded in textedit.
- tested on a made-up build `26A000`: `PAUSED`, exit status 3, no daemon,
  amfid entry original, textedit launched without the dylib. a daemon that
  was already running when this loader ran was left running: the loader
  touches nothing once it refuses. after a macos update that case does not
  arise, because the update restarts the machine.
- the same loader with an allow file that names another build, is writable
  by others, is not owned by root, or is a symbolic link: paused each time,
  and the log line says which.
- with a root-owned allow file naming 26B131: the warning line, then a normal
  start and an injected launch. with the file removed: paused again.

not seen: a real macos update. the "other build" was simulated by compiling a
different name into the loader, not by changing the guest's system.

### what would happen without the gate

this was the input to s3, and still describes a run that the allow file lets
through. all [code].

the loader, at boot:

| what changed in the new build | what happens |
|---|---|
| the class or method is gone or renamed | error logged, exit 1, no daemon, amfid untouched |
| the method's first four instructions depend on their address | "can't run from the trampoline", exit 1, amfid untouched |
| amfid's entry differs from the loader's copy | "doesn't start with the expected instructions", exit 1, amfid untouched |
| the method still exists but is no longer what decides, or returns its result differently | the hook goes in and comes out. the daemon's signature is refused, so the spawn fails or the daemon dies at once. the loader logs it. the override is still limited to one use and 300 ms |
| `task_for_pid` on amfid is refused | error logged, exit 1 |

the stub assumes the method returns a boolean in the low byte of w0. that is
the one assumption a new build could break without the loader noticing
before it patches. the window stays 300 ms and one use.

the daemon, if it starts:

| what changed | what happens |
|---|---|
| endpoint security refuses the client | "ES not permitted" in the error log, exit 1. the loader may already have logged "done" |
| xpcproxy starts programs some other way than `posix_spawn` or `execve` from libsystem | no breakpoint is hit. every matching launch runs normally, without tweaks, and a `SKIP (timeout)` line appears 10 seconds later. one thread per launch waits that long |
| xpcproxy moves, or stops being a platform binary | nothing is intercepted. no log line at all |
| launchd stops passing the label as argument 1, or changes how app labels look | the label gate stops matching. nothing is injected, quietly |
| the argument order of `posix_spawn` changes | not expected: x1 and x5 are the public calling convention |

in every row the failure is "no tweaks", not a broken launch. the rows marked
quiet are the reason s3 needs a positive check after an update (one known app
launched, one `MATCH` line expected) and not just "the daemon is running".

what is not known from the code: whether the daemon's ad-hoc signature with
its entitlements is still accepted by the kernel after an update without the
loader's override, and whether a hardware breakpoint set before the exec
still survives it on a new build. both need the vm with a real newer build.

## 10. hang and crash behaviour

staged in the vm on 2026-12-04 with `tools/vm/faults`, twice, with the same
results. the result folders are `20261204-050450` and `20261204-050910` under
`tools/vm/.local/results/` (kept outside git). the daemon was frozen with
SIGSTOP and killed with SIGKILL from outside. no engine code was changed.

the test config makes the decision slow on purpose: 31 files of 250 mib
without an approval, each hashed before it is skipped.

| case | what was done | what happened |
|---|---|---|
| a | a normal launch with the slow config | the launch was held for about 4 seconds, then ran with the test dylib loaded. [seen] |
| 1 | daemon frozen, a program start left waiting, daemon killed | the start went through 0.2 s after the kill, with status 0. [seen] |
| 3 | daemon killed with a launch held at its breakpoint | the held process died within 0.13 s with `EXC_BREAKPOINT` (SIGTRAP), and a crash report for `xpcproxy` was written. the app did not open and was not started again in the next 15 s. [seen] |
| 4 | daemon frozen, nothing held | a program start waited 15.0 s. at 15.2 s the system killed the daemon: "EndpointSecurity client terminated because it failed to respond to a message before its deadline". the start then went through with status 0. no daemon ran afterwards. [seen] |
| 5 | daemon frozen with a launch held | 16 s (first run) and 24 s (second run) later the system killed the daemon in the same way, and the held process died at that moment with SIGTRAP. the app did not open. [seen] |
| 6 | a launch with no daemon running | the app opened in 0.13 s, without the test dylib. [seen] |
| 7 | one loader run after each of 1, 3, 4, 5 | one daemon, amfid's entry original, and the next launch had the test dylib loaded. each of those first launches was held about 4.5 s, because the digest cache starts empty. [seen] |

case 2, the daemon dying after it armed a breakpoint and before the
breakpoint is hit, can't be staged from outside: the gap is a few
milliseconds. it was staged later with a test build of the daemon that has a
fault point compiled in (`-DDYNJECT_FAULT_POINTS`, built only by
`tools/vm/faults/build.sh` and installed only in the guest). result folder
`20261204-055740`: the daemon exited 0.11 s after the launch began, the armed
process died with `EXC_BREAKPOINT` (SIGTRAP) and a crash report for
`xpcproxy`, the app did not open in the next 15 s, and one loader run
restored injection. so it is the same outcome as case 3. [seen]

the table is the engine before the daemon narrowed its events. with that
change (result folder `20261204-052414`) cases a, 3, 5, 6 and 7 came out the
same, and cases 1 and 4 changed: an ordinary program start no longer waits
on a frozen daemon at all (0.01 s). an app launch still does, for at most
the 3.5 s the system allows for an exec of xpcproxy. see
[resilience.md](resilience.md), section 3.

with the decision budget and the check at start (result folder
`20261204-054521`): case a's hold is gone (0.26 s, injected), a launch with
changed files is released after 2 s without tweaks, a stop request no longer
loses a held launch, and each first launch in case 7 takes about 0.15 s.
cases 3 and 5 are unchanged. see [resilience.md](resilience.md), section 4.

what this settles:

- a frozen daemon stalls every program start on the machine, not only app
  launches, for about 15 seconds. then the system removes the daemon and
  everything proceeds. the stall ends by itself. [seen] the 15 seconds are
  the system's deadline on this build, not a number in this source.
- when the daemon is killed or frozen, a launch it is holding is lost.
  the user sees an app that does not open. [seen]
- program starts that were only waiting for a reply are not lost. [seen]
- with no daemon, the machine works normally without tweaks, and stays that
  way until something runs the loader. nothing does that today. [seen] for
  the first half, [code] for the second (`RunAtLoad`, no `KeepAlive`).
- one loader run is a full recovery from every staged case, and amfid's
  entry was original after each of the five starts in one boot. [seen]
- the time a launch is held is set by how much there is to hash, and nothing
  limits it (finding 6 in section 8). 7.75 gib took about 4 seconds here.
  [seen]

what it does not settle: a daemon that crashes by itself in the middle of a
write to the target, and anything on another macos build.

to repeat it: `./tools/vm/faults/build.sh <dir>` then
`./tools/vm/run.sh <dir>`. the runner ends the guest test after
`DYNJECT_VM_TIMEOUT` seconds (900 if unset), and `./tools/vm/recover.sh`
force-stops the guest and restores the clean snapshot from another terminal.
