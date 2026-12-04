# when the daemon stops or hangs: the design

this is the design gate for e5. nothing here is built. it rests on what was
seen in the test vm on 2026-12-04, written up in
[architecture.md](architecture.md), section 10. where this note says [seen] or
[code], it means the same as there.

## 1. what the observations mean for the design

| observed | consequence |
|---|---|
| with no daemon, apps launch normally and without tweaks [seen] | the failed state is safe. nothing has to be restarted to keep the mac usable |
| a frozen daemon stalls every program start for about 15 s, then the system kills it [seen] | the system already ends a hang. the design needs no hang detector of its own. what is left to improve is how much is stalled and for how long |
| a launch held at its breakpoint is lost when the daemon goes away [seen] | no supervisor can save it. only a shorter hold makes it rarer |
| a start that only waits for its reply goes through [seen] | nothing to do |
| one loader run restores injection, amfid's entry original each time [seen] | "run the launch job once" is a sound restart. no new start path is needed |
| a launch was held 4 s by hashing, and every first launch after a start is that slow [seen] | the hold needs a bound, and the cache should be warm before the first launch |

## 2. the supervisor: none, for now

chosen: **no automatic restart.** workbench says that the engine is not
running, says why when it can, and offers the restart it already has.

why not the other two:

- **a watcher job** restarts a daemon that has just failed, unattended. each
  start patches amfid again and leaves two pages there [code]. if the failure
  repeats, every round can lose a held launch [seen], so a crash loop shows up
  as apps that don't open, which is worse than a mac without tweaks. it also
  adds a file and a job to the release contract and to workbench's verifier,
  and it has to tell an intended stop from a crash so it does not race the
  helper.
- **the loader staying alive** needs both the tweak helper's restart step and
  the engine installer redesigned, since both require the loader to be gone
  before and after a restart [code, workbench `HelperScript.swift`].

the first is the smallest change and leaves the machine in its safe state. it
costs this: after a failure the tweaks are off until the user restarts the
engine, and a user who doesn't have workbench open finds out by noticing a
tweak missing.

this is revisited if real use shows the daemon failing more than rarely. the
crash-loop rule a watcher would need is written down in section 7 so it does
not have to be invented in a hurry.

## 3. the auth reply

today the callback does its mach setup before it answers and never reads the
deadline [code]. the stall when it is slow or frozen covers every exec on the
machine [seen], because the client subscribes to every exec and mutes
nothing [code].

design:

1. **answer inside the deadline by construction.** the callback reads the
   message's deadline once. before each step of arming (task port, exception
   port, breakpoints, handler thread) it compares the clock with the deadline
   less a margin. if the margin is gone it undoes what it set up and allows
   the exec, with a `SKIP (deadline)` line. a launch is then not injected,
   which is the safe result. this cannot interrupt a call that is already
   stuck; that case stays with the system's own kill, as observed.
2. **narrow what reaches the callback.** endpoint security can mute by the
   event's target path, and that muting can be inverted so that only chosen
   paths are delivered. for exec events the target is the file being
   executed (the sdk's `ESClient.h` lists it). the daemon asks for execs of
   `/usr/libexec/xpcproxy` only, before it subscribes, and falls back to
   every exec if any of the three calls fails.

both are built (e5a). seen in the vm on 2026-12-04, result folder
`20261204-052414`:

- the start line says only execs of xpcproxy are sent, and injection works
  as before. [seen]
- with the daemon frozen, an ordinary program start finished in 0.01 s. it
  was 15 s before. [seen]
- an app launched during the freeze still waited, until the system killed
  the daemon, and then opened. [seen]
- the system gives the daemon 3.5 s for an exec of xpcproxy: 96 messages in
  one run, every one between 3498 and 3499 ms (the daemon logs this in
  verbose mode). an ordinary exec gets about 15 s, which is where the earlier
  number came from. so a frozen daemon now delays a service launch by 3.5 s
  at most before the system removes it. result folder `20261204-052956`. [seen]
- the system only notices a frozen daemon when the next xpcproxy exec comes.
  with a launch held and nothing else starting, that took 16 to 33 s across
  runs. nothing is stalled in that time except the held launch. [seen]
- the deadline check, staged: daemon frozen for 2990 ms of the 3499, then
  let go. it logged `SKIP (deadline, 532 ms left)`, the app opened at once
  without the test dylib, and the daemon stayed up. [seen]
- the margin is 1 s of those 3.5 s.

not used, but new in the macos 27 sdk and worth knowing:
`es_set_deadline_max_milliseconds` lowers the deadline for a client, and
`es_set_deadline_miss_mode` can make a missed deadline allow the operation
without killing the client. a lower deadline would shorten the stall for
service launches. it would also get a busy but healthy daemon killed sooner,
so it is left alone until there is a reason.

## 4. the hold after the breakpoint

today nothing bounds it [code], and hashing is the long part [seen].

design:

1. **warm the cache at start.** before subscribing, the daemon runs the
   approval check once for every configured dylib. the first launch after a
   start is then as fast as any other. the cost moves to daemon start, where
   no process is held. a start that takes longer delays injection, not
   launches.
2. **a budget for the decision.** from the breakpoint to the reply the
   handler allows 2 seconds in total. the evidence gathering (the target
   reads, `realpath`, `Info.plist`, the approval checks) runs on a worker
   thread, and the handler waits for it with a timeout. past the budget the
   handler replies with the launch unchanged, logs `SKIP (decision took too
   long)`, and marks the worker abandoned so it finishes its file work (which
   fills the cache for next time) but never writes to the target.
3. **what happens to the process past the budget:** it is released
   unmodified. it is never killed and never held longer.
4. **the three waits line up.** decision budget 2 s, daemon stop wait 2.5 s,
   loader grace 3 s [the last two exist today, code]. a normal stop then no
   longer loses a held launch, because every handler answers before the stop
   wait ends.

all four are built (e5b). seen in the vm on 2026-12-04, result folder
`20261204-054521`, with the same slow config (32 dylibs, 7.75 gib to hash):

- the daemon checked all 32 before taking launches, in 4.6 s, and said so in
  its log. the first launch after the start took 0.26 s and was injected. it
  was 4 to 5 s before. [seen]
- a launch whose files had changed was held 2.05 s, released unchanged with
  `SKIP (decision took too long)`, and opened without the test dylib. the
  launch after it was injected in 0.14 s, from the cache the abandoned work
  had filled. [seen]
- a stop request (SIGTERM) with a launch held: the daemon exited 1.6 s later
  with "0 launch(es) still in flight", and the app opened. [seen]
- the first launch after each loader run in the fault cases took about
  0.15 s and was injected. [seen]
- a kill or a freeze with a launch held still loses that launch, as before.
  [seen]

what it costs: for the seconds the daemon spends checking at start, nothing
is intercepted, so an app launched in that time runs without tweaks. with
ordinary tweaks, a few hundred kib each, that is milliseconds.

under `audit` the worker's result is only needed for the log line, so a
budget miss could still inject. it does not: one rule for both modes is
easier to reason about, and the next launch has a warm cache.

## 5. hang recovery

nothing is added outside the daemon.

- a frozen callback is ended by the system, in about 15 s on build 26B131
  [seen]. that number is the system's and may differ on another build.
- a stuck handler thread affects one launch, and section 4 bounds it.
- a daemon killed by the system while holding launches loses them [seen].
  section 4 makes the hold short, which is all that can be done.

## 6. workbench

what exists: an absent daemon is shown in the sidebar and on the daemon page,
and there is a restart button that needs administrator rights. the state is
refreshed at app start, on some events and by hand [code].

design:

1. **check the existing path after a real failure.** in the vm, with
   workbench installed: kill the daemon, confirm workbench shows it absent
   after a refresh and that its restart brings injection back. this is part of
   h2 and costs nothing to build.
2. **say why, from sources that already exist.** an intended stop leaves a
   `stopping on signal` line in the daemon's log and no crash report. a kill
   by the system or a crash leaves a `dynjectd-*.ips` report in
   `/Library/Logs/DiagnosticReports` [seen], whose termination reason names
   endpoint security for a missed deadline. so workbench can show one of:
   stopped on request, stopped by macos for not answering in time, crashed,
   or not started (the loader's own last log line). no counter in the daemon
   is needed for this.
3. **a config with no dylib line** makes the daemon exit at start [code].
   workbench shows that as "nothing to inject", not as a failure.
4. **refresh while visible:** on becoming active, and once a minute while a
   window is open. no background agent and no notification in the first
   version.
5. **a restart count** is not shown. there is no durable source for one
   until something restarts automatically.

## 7. reserved: the crash-loop rule, if a watcher is ever added

- the watcher counts, not the daemon. a count kept by the daemon misses
  failures in the loader.
- three starts within ten minutes, then it stops trying.
- the count and the reason live in a root-owned file under `/opt/dynject`,
  which workbench reads.
- past the limit nothing is injected and workbench shows the reason. a start
  by the user through workbench clears the count.
- the helper tells the watcher about an intended stop before it stops the
  daemon.

## 8. the release contract

the chosen design adds no file and changes no job. sections 3 and 4 change
`dynjectd` only, so they ship as an ordinary engine release. the launch job
plist stays byte for byte what the contract and workbench's verifier expect.

## 9. what gets built, in order

| id | what | where | size |
|---|---|---|---|
| e5a | done: only xpcproxy execs reach the daemon; deadline check in the callback | engine | small |
| e5b | done: digests checked at start; a 2 s budget for the decision, on a worker; `SKIP (decision took too long)` | engine | medium |
| e5c | a test build with a fault point after arming, to stage the one case not yet seen (the daemon dies between arming and the hit) | engine, vm tooling | small |
| e5d | workbench: why the engine stopped, "nothing to inject", refresh while visible | workbench | small to medium |

tests: unit tests for the deadline arithmetic and the abandoned-worker rule.
the fault package again after e5a and e5b, expecting: case 4's probe finishes
at once (if the mute is kept), case a's hold is under the budget, and a
SIGTERM during a held launch loses nothing. vm only, never the host.

## 10. open

- the 3.5 s allowance is this build's. the margin is a fixed second, so a
  build that allows less than about 1.5 s would skip every launch. the daemon
  would say so in its log (`SKIP (deadline, ...)`), and s3's check after an
  update would catch it.
- whether 2 seconds is the right budget. it is chosen to sit under the stop
  wait. the live log's launch times after e5b will say whether it is ever
  reached.
- anything on a macos build other than 26B131.
