key compromise and rotation
===========================

status, 2026-12-04: the procedure is written. it has not been rehearsed. the
backup restore (step 2 of the plan's item s2) has not been tested yet; see
"not done" at the end. nothing here has been needed so far.

this is the emergency procedure for the first-party release key. it is short on
purpose: read it once now, and again only on a bad day.


what the key signs
------------------

one ed25519 key, the "release key":

- every engine release: the detached signature over `dynject-engine.json`
  (docs/engine-release-v1.md). the manifest fixes the archive's sha-256, so the
  signature covers the daemon, the loader, `amfid_state` and the launch plist.
- the receipt of an installed engine, which is that same manifest and
  signature, kept under `/opt/dynject/share/release`.
- the default tweak catalog's index signature (workbench,
  docs/tweak-repositories.md, "signed indexes").

its public half is `tools/release/public.key` (sha-256 of the raw bytes
`1bfdef7ac53f10fbba710dc4e41d2177fd60814c53918ed88caf8ddf405e5dba`). it is
compiled into three things, and all three trust exactly this one key:

- the workbench app and `dw` (`EngineRelease.pinnedPublicKey`),
- the root engine installer helper in `/Library/PrivilegedHelperTools`, which
  is a separate binary that app updates do not replace,
- the catalog check, which uses the same constant.

what it does not sign: workbench's own app updates (a separate sparkle key,
workbench docs/workbench-updates.md), the developer id signature on the app
(apple's, revoked through apple), and tweak dylibs (ad hoc, approved by hash on
each mac).


where it lives
--------------

- the private key: one item in the owner's login keychain on the development
  mac, service `com.nininunz.dynject.engine.release.v1`. it is an online key,
  not an offline one: anything that can run as the owner and get a keychain
  approval can sign with it.
- one encrypted backup, `~/Documents/dynject-engine-release-key-v1.dykey`
  (format and tools in tools/release/README.md). the passphrase is kept apart
  from the file. a copy off this mac is the owner's to keep; this repository
  does not know where it is.
- nowhere else. not in either repository, not in an app bundle, not in ci.


what a thief can and cannot do
------------------------------

with the private key alone, nothing reaches a user: workbench fetches engine
releases and the catalog over https from fixed github locations, and installs
only by hand, after a review. the key becomes dangerous together with one of:

- control of the github account or the `Nininunz/dynject` and catalog
  repositories (publish a signed malicious engine or catalog index),
- a position to answer for github over tls,
- a way to hand a user a package directly ("install this file"), since a
  local package is verified with the same key.

a signed engine runs as root and patches the code-signing daemon, so treat a
leaked key as a root compromise waiting for a delivery route.

there is no remote revocation. a workbench that pins the old key trusts it
until that workbench is replaced.


how to tell it has leaked
-------------------------

any one of these is enough to act:

- a release, tag or asset on `Nininunz/dynject`, or a catalog index signature,
  that verifies with the key and that the owner did not make,
- the development mac was lost, stolen, or found running something it should
  not (the keychain item is only as safe as the login session),
- the backup file and its passphrase may both have been seen by someone else,
- keychain approval prompts for the release key that nobody asked for,
- a user reports an engine whose signed receipt names a version or source
  commit that was never published.

when unsure, rotate. a rotation costs an afternoon and one manual step per mac.


the emergency sequence
----------------------

0. stop signing. do not sign anything else with the old key, including "one
   last fix".
1. close the delivery routes first: change the github password, end other
   sessions, revoke tokens and ssh keys that are not needed, and check the
   repositories' collaborators and deploy keys. record the hashes of any
   release asset or index the owner did not publish, then delete it.
2. make the new key. `tools/release/crypto.swift keychain-generate` writes to
   the service name in `keychainService`; change that to
   `com.nininunz.dynject.engine.release.v2` first, so the old item is not
   overwritten and the two are never confused. replace `tools/release/public.key`
   and its recorded sha-256 (README.md, tools/release/README.md,
   docs/engine-release-v1.md). back the new key up and verify the backup
   before using it.
3. release workbench with the new key pinned and the old one gone:
   `EngineRelease.pinnedPublicKey` and its fingerprint comment and test. this
   one change also moves the catalog check. raise
   `EngineInstallRunner.installerVersion`, because the helper carries the key
   too and must be replaced on every mac; workbench then says so before any
   install. the app update itself travels by the sparkle key, which this does
   not touch.
4. re-sign the catalog index with the new key and publish it.
5. publish the engine again under a new version, signed with the new key. the
   bytes may be the same as the last good release; the version must be new.
   delete or mark the old-key releases so nobody takes them for current.
6. say what happened, plainly, in the workbench and engine release notes and
   both readmes: which key, from when it should be distrusted, what to do.

what each user must then do, in order:

1. update workbench with "check for workbench updates…".
2. replace the root installer helper with the reviewed bootstrap (workbench
   docs/engine-installer-host.md). until then workbench refuses to ask it for
   an install.
3. install the new engine release. the engine already on the mac has a receipt
   signed by the old key, which the new workbench cannot verify, so it shows as
   "modified" and the install is a migration: compare the listed hashes with
   the published ones for the last good release before approving.
4. refresh the default catalog.

a user who does not update workbench keeps trusting the old key. nothing can
be done about that from here, which is why step 1 of the sequence comes first.


if the key is lost, not leaked
------------------------------

restore it from the encrypted backup (`crypto.swift restore-keychain`, which
refuses to replace an existing item) and carry on. if the backup or its
passphrase is gone too, do the sequence above from step 2 without the hurry:
nobody else can sign, but neither can the owner.


the other keys, briefly
-----------------------

- the workbench update key (sparkle, keychain account `dynject-workbench`,
  backup `~/Documents/dynject-workbench-update-key-v1.dwkey`): if it leaks,
  the in-app updater can no longer be trusted, and a workbench with the old
  key cannot be moved to a new one by an update it can believe. users install
  the next workbench by hand from the notarized download. write that
  procedure in workbench's docs/workbench-updates.md when this document is
  next touched.
- the developer id certificate: report it to apple and revoke it there; apple
  then stops new launches of what it signed. re-sign and re-notarize with the
  replacement.

the two signing keys are independent on purpose. losing both at once means the
development mac itself is compromised: then nothing published from it after
the suspected date should be trusted, and the first step is a clean machine.


overlap: a second pinned key
----------------------------

recommended, not built: let workbench and the helper accept a short list of
pinned keys instead of one. a new key could then be shipped in an ordinary
release while the old one still works, and the old one removed later, so a
planned rotation needs no migration step and an emergency one is a matter of
deleting a line. it is a small change (the catalog check already takes a list
per repository) and belongs in its own item. the list must stay compiled in:
no flag, file, download or environment variable may add a key.


not done
--------

- the backup restore has not been tested. it needs the backup file and its
  passphrase, so the owner has to do it: in the disposable vm or on a clean
  account, copy the `.dykey` file over, run
  `swift tools/release/crypto.swift restore-keychain <file> tools/release/public.key`,
  confirm it prints the pinned fingerprint, and sign a throwaway manifest that
  verifies. write the date and result here.
- the sequence has not been rehearsed end to end with a throwaway key.
- the off-mac copy of the backup is not recorded anywhere this repository can
  check.
