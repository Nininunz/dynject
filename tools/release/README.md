# local engine release builder

status: asset builder for the implemented [v1 engine release contract](../../docs/engine-release-v1.md).
the signed `0.1.0-alpha.1` and `0.1.0-alpha.2` prereleases were published from these tools.
it does not install an engine, create a tag, push a branch, or publish a GitHub
release. the long-term signing key is an encrypted macOS login Keychain item
(`com.nininunz.dynject.engine.release.v1`, account `ed25519-private`). it is
not an offline key. the matching 32-byte public key is [public.key](public.key)
and is pinned in Workbench; its SHA-256 is
`1bfdef7ac53f10fbba710dc4e41d2177fd60814c53918ed88caf8ddf405e5dba`.
never put the private key in this repository or either app bundle. `crypto.swift generate` is for a throwaway test
key only. its private key is a raw 32-byte file owned by the current user and
inaccessible to group and other; the matching public key is raw 32 bytes.

for a real local asset build, use `--keychain` instead of `--signing-key`.
the builder checks that the Keychain key's public half matches `public.key`
before signing. the Keychain may request approval to read the item. arrange an
encrypted backup of the login Keychain before publishing: losing the private
key would require a Workbench release to rotate trust.

back up the release key from a local Terminal with `./tools/release/backup-key.sh`.
it writes a new 0600 encrypted file to
`~/Documents/dynject-engine-release-key-v1.dykey`; an optional absolute path
argument chooses a different destination outside the repos. it prompts twice
for a 16–256-byte UTF-8 passphrase without echo or a shell argument, then
reopens and decrypts the written file to verify its public-key fingerprint.
`./tools/release/verify-key-backup.sh` checks it again, including after copying
it to another location (pass the copied file's absolute path);
`restore-keychain` is a recovery command that refuses to replace an existing
Keychain item. the backup format is `DYKEY1\n`, 16-byte random salt, 4-byte
big-endian iteration count (600,000), then CryptoKit AES-256-GCM combined data.
the key is derived with PBKDF2-HMAC-SHA256. the passphrase is required for
recovery; keep it separate from the file. a backup on the same Mac does not
protect against losing the Mac, so copy it to another trusted location.

```sh
swift tools/release/crypto.swift generate /private/tmp/dynject-test-release-key
./tools/release/build.sh \
  --version 0.1.0-alpha.1 \
  --min-workbench 0.1.18 \
  --signing-key /private/tmp/dynject-test-release-key/private.key \
  --out /private/tmp/dynject-test-release-assets
swift tools/release/crypto.swift verify \
  /private/tmp/dynject-test-release-key/public.key \
  /private/tmp/dynject-test-release-assets/dynject-engine.json \
  /private/tmp/dynject-test-release-assets/dynject-engine.json.sig
```

`build.sh` requires a clean checkout on an Apple Silicon Mac, builds and tests
from source, checks arm64e signatures and daemon entitlements, and emits exactly
three assets: the signed manifest, detached signature, and the fixed-layout zip.
it derives the exact macOS build from the build host and refuses an existing
output directory or local release tag. the package contains no live config or
installed tweaks; the example config is for a fresh installation only.

`./tools/release/stage-review.sh 0.1.0-alpha.2 0.1.18 /private/tmp/dynject-stage-v1`
makes a local Keychain-signed build, runs Workbench's producer integration
test and read-only plan, and saves asset hashes and the plan in `review.txt`.
the output directory must be new. it is a review artifact until someone decides
otherwise. for `0.1.0-alpha.2` the reviewed assets themselves were published,
after the same `dynjectd` ran the vm fault package, so the bytes that were
reviewed and tested are the bytes that were released. delete a review directory
that is not going to be published, so a test package cannot be mistaken for
published assets.

the signing key's public half is pinned in Workbench. this builder does not
establish trust in its own output by itself.
