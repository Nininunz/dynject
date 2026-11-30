# local engine release builder

status: asset builder for the proposed [v1 engine release contract](../../docs/engine-release-v1.md).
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

the signing key's public half is pinned in Workbench. this builder does not
establish trust in its own output by itself.
