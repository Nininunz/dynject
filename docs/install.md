# installation and recovery

`make` and `make test` run in the checkout. The supported test environment is the
disposable VM in [`tools/vm/README.md`](../tools/vm/README.md). Its setup builds
the daemon and loader from this checkout, installs them only in the guest, and
starts from a clean snapshot for test runs.

`sudo make install` is a developer primitive for an empty installation, not a
safe upgrade command. It refuses to overwrite an existing engine or launch
daemon. It creates a default config if none exists, but does not save files or
automatically recover if the new daemon fails to start. `sudo make load` loads
the daemon job. Neither command checks the amfid entry after launch.

For a Mac that already runs dynject, prepare an upgrade for that machine before
changing it:

1. Confirm the exact macOS build and architecture. Run `make test` and a VM test
   with the binaries intended for the Mac.
2. Record SHA-256 digests of the candidate daemon and loader, the installed
   daemon and loader, and `/opt/dynject/etc/dynjectd.conf`. Verify them before
   replacing anything.
3. Back up both installed binaries and the launch daemon. Keep the config and
   installed tweaks unchanged. Check the backup digests.
4. Replace binaries with new files, start the job, and verify exactly one
   `dynjectd`, its startup log, the approval mode and count, and a normal app
   launch. Check that amfid's hook has been removed. If any check fails, stop
   the new daemon, restore the backups, and verify the old engine starts.

The repo currently has no general-purpose host upgrade script. For the signed
`0.1.0-alpha.1` and `0.1.0-alpha.2` packages on macOS build `26B131`, Workbench 0.1.18 and later has a reviewed
installer and rollback flow; see its
[host installer guide](https://github.com/Nininunz/dynject-workbench/blob/v0.1.18/docs/engine-installer-host.md).
Do not treat a successful build as authorization to install it on a daily-use Mac.

The log is `/opt/dynject/log/dynjectd.log`. The launchd label is
`com.dynject.dynjectd`.
