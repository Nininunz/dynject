# engine release contract v1

status: the local release-asset builder and Workbench 0.1.18 updater implement
this contract. the signed `0.1.0-alpha.1` and `0.1.0-alpha.2` prereleases are public. this
format is for the first-party engine at `Nininunz/dynject`; it is not a tweak
repository format.

## release assets

each GitHub release has three assets:

- `dynject-engine.json`: utf-8 JSON, at most 64 KiB. the exact bytes are signed.
- `dynject-engine.json.sig`: a raw 64-byte Ed25519 signature directly over
  those bytes (no prehash or canonicalization).
- the zip named by `archive.name` in the signed JSON.

workbench pins the first-party raw 32-byte Ed25519 public key in its own code;
v1 trusts exactly one key. the private release key stays outside GitHub and
both repositories. a key change requires a Workbench update or a separately
reviewed key-rotation protocol. HTTPS and the GitHub releases API discover
candidates; neither the release title nor the API's
asset hash is authority for installation. only the pinned-key signature and the
file hashes in the verified manifest are authority.

the release builder emits this object (example values are illustrative):

```json
{
  "formatVersion": 1,
  "product": "dynject-engine",
  "version": "0.1.0-alpha.1",
  "sourceCommit": "7dab9b2265d8dbd29cbe059e05867b84be3de14c",
  "minimumWorkbenchVersion": "0.1.18",
  "platform": { "macOSBuild": "26B131", "architecture": "arm64e" },
  "archive": {
    "name": "dynject-engine-0.1.0-alpha.1-26B131-arm64e.zip",
    "size": 1234567,
    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "files": {
    "dynjectd": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "dynject_loader": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "amfid_state": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "com.dynject.dynjectd.plist": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    "dynjectd.conf.example": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "LICENSE": "1111111111111111111111111111111111111111111111111111111111111111"
  }
}
```

all fields are required. unknown or duplicate JSON keys fail. the format and
product strings must match exactly. `version` and `minimumWorkbenchVersion` use
semver without build metadata, as Workbench's `SemanticVersion` already does.
`sourceCommit` is a full 40-character lowercase Git commit hash. `macOSBuild`
is an exact `sw_vers -buildVersion` value, not a version range; the first release
supports only build `26B131`. `architecture` is `arm64e` in v1. `size` is the
compressed archive's positive integer byte count. every sha256 is 64 lowercase hex
characters. the archive name is a basename with no path components.
`sourceCommit` is the release publisher's signed claim about the source; a hash
in this manifest alone does not prove that the binaries were built from it.

since the build gate (docs/architecture.md, section 9) the released loader also
carries its tested build: on any other macos build it starts nothing, unless
the machine's owner names that build in `/opt/dynject/etc/allow-build`. the
manifest's `macOSBuild` and the loader's compiled-in build are the same value
by construction; `build.sh` checks the loader for it. the allow file is not
part of a release and the installer never writes it.

the archive is a zip of exactly one `dynject-engine/` folder containing exactly
the six files named in `files`. no other entries, symlinks, devices, absolute
paths, `..`, resource forks, or extended attributes are allowed. zip64,
encryption, and compression other than stored or deflate are refused. compressed
size is at most 64 MiB; total unpacked size is at most 128 MiB. workbench checks
the central directory and local headers before extracting into a private 0700
staging directory, then walks the extracted files with `lstat` and checks every
file hash. the root installer copies the staged bytes to a root-owned staging
directory and checks them again before replacing installed files.

the installer assigns destinations, owners and modes from an internal allowlist;
the manifest cannot name a destination or request a command. `dynjectd` and
`dynject_loader` go in `/opt/dynject/bin/`, the plist in
`/Library/LaunchDaemons/`, and the read-only `amfid_state` helper in
`/opt/dynject/bin/`. `LICENSE` is copied to `/opt/dynject/share/`.
`dynjectd.conf.example` is copied only for a fresh installation with no config.
an update never changes the live config or installed tweaks.
the installer verifies each Mach-O's architecture and code signature, and
checks that the daemon has only the expected entitlements. a code signature
is an OS loading requirement here; the release manifest signature is the
publisher-authenticity check.

## version and installed state

one GitHub release tag `v<version>` identifies one signed manifest. enable
GitHub's immutable-releases setting before publishing the first package, and
publish only after all assets are attached to a draft. the release builder must
refuse an existing tag or asset name. a changed byte
gets a new version. Workbench compares semver and offers a higher compatible
version; it never automatically installs a downgrade. prereleases require an
explicit prerelease choice.
see [GitHub's immutable release workflow](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).

after a successful install, the installer stores the verified
`dynject-engine.json` and `.sig` under `/opt/dynject/share/release/`, root-owned
and not writable by group or other (directory 0755, files 0644). together
they are the installed receipt.
workbench verifies their signature and hashes the installed daemon, loader,
`amfid_state`, and launch daemon plist against the receipt before calling that
installation managed. the example config and license do not determine engine
identity. the receipt is backed up and restored with the binaries on rollback.

workbench reports four states:

- missing: no installed engine binaries or launch daemon.
- managed: the signed receipt is valid and all installed engine file hashes match.
- modified: a receipt exists but its signature or an installed file does not match.
- unmanaged: engine files exist without a receipt (including existing manual installs).

missing components of an otherwise installed engine are `modified`, even when
there is no receipt. the first upgrade from `unmanaged` requires a separate
review of the current hashes and a verified backup. an updater cannot infer a
version from daemon log text or a file name. a rollback restores the earlier
receipt; an explicit user-approved downgrade may restore a verified backup.

## trust and limits

verification order: bound metadata size; parse without duplicate keys; verify
the detached signature against the pinned key; validate fields and platform;
download to a bounded cache; verify archive length and sha256; validate its
entries and extracted bytes; copy to root-owned staging and verify again. no
file from the package is executed during inspection.
the privileged installer must independently verify the signature using its
own pinned key, rather than accepting a public key or a "verified" flag from
the user-level process. the same verified manifest bytes are copied into the
receipt after installation.

GitHub release discovery can be delayed or withheld. v1 has no signed,
expiring update index, so it cannot prove that a newer release exists. it does
prevent an untrusted package from being installed and prevents an automatic
downgrade from a recognized installed version. Workbench must show when it last
checked and never claim that a successful check proves the engine is current.
if automatic unattended updates or third-party engine sources are introduced,
review [TUF's freshness and key-rotation model](https://theupdateframework.io/docs/metadata/) first.
the v1 key cannot be revoked remotely: revocation or rotation requires a new
Workbench release. the emergency procedure is in
[key-compromise.md](key-compromise.md). the signature does not protect against a compromised
Workbench build or a user who intentionally approves a different root helper.
