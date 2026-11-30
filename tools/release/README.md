# local engine release builder

status: asset builder for the proposed [v1 engine release contract](../../docs/engine-release-v1.md).
it does not install an engine, create a tag, push a branch, or publish a GitHub
release. use an offline signing key for a real release; never put it in this
repository or either app bundle. `crypto.swift generate` is for a throwaway test
key only. its private key is a raw 32-byte file owned by the current user and
inaccessible to group and other; the matching public key is raw 32 bytes.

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

the signing key's public half must be pinned in Workbench before it can install
a release. this builder does not establish trust in its own output by itself.
