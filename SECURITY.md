# security notes

dynject changes how other applications start. A faulty tweak can crash an app,
and an injected tweak runs with that app's privileges. This fork's SHA-256
approval is an execution gate for configured dylibs, not a sandbox.

- `dylib-approval:audit` is the default and allows unapproved tweaks while
  logging them. Use `enforce` only after every configured dylib has an approval.
- In `enforce`, the config and approved dylib paths must be root-controlled.
  Symlinks, writable mode bits, and writable ACL entries on path components
  fail approval. The daemon caches a digest while file identity, size and
  timestamps are unchanged.
- An approved dylib may link only libraries under `/System/Library/` or
  `/usr/lib/`. Code it loads later with `dlopen` or `NSBundle` is not checked.
- There is a time gap between approval and dyld loading the dylib. Root-owned,
  non-writable paths reduce the risk of a replacement in that gap; they do not
  make the digest check atomic with loading.
- The loader briefly patches amfid to start the daemon, then restores its
  original entry. The patch has a one-approval and 300 ms limit. The VM test
  checks that the entry is restored after startup.
- The tested VM requires filesystem and debugging SIP protections off and
  library validation disabled. These changes reduce macOS protections.

Use a disposable VM first. The tested platform is macOS 27.2.1 (26B131) on
Apple Silicon. Other versions have not been validated.

For a vulnerability, open a GitHub issue asking for a private reporting channel
without including exploit details or secrets. Do not post sensitive findings in
a public issue.
