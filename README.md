# Shared-folder Permissions Lab

Compare an expected access matrix against **real Linux/POSIX permission bits** for files you control. The identities are modeled by numeric UID and group IDs; the auditor doesn't impersonate users, change permissions, or access file contents. Python 3.10+ on Linux or another POSIX filesystem with working mode bits.

```text
python make_lab.py permissions-demo
python audit_permissions.py --root permissions-demo --policy permissions-demo/policy.json
```

The fixture builds a fresh directory with fictional identities and one dummy file. The team identity can read the file through its group membership, but can't modify it. The visitor cannot traverse the restricted parent. Reports show which class of mode bits applies, the observed octal mode, and any blocked ancestors under the provided root. Exit **0** means the checks agree, **1** means a mismatch, and **2** means an invalid check or filesystem error.

This is a mode-bit comparison, **not** an authorization verdict. It doesn't inspect ACLs, capabilities, SELinux, mounts, network-share rules, or permissions above the audit root. A file write models an existing file, not permission to remove or rename it. Folder listings require read and traversal; creating entries requires write and traversal. The program rejects root identities and symlinks inside the audited paths. Use an ordinary local lab tree; concurrent changes and untrusted writers are out of scope. The auditing process itself needs permission to stat target paths.

## Exercise

In the generated dummy lab only, change the file from mode 640 to 660 using `chmod 660 permissions-demo/shared/team/note.txt`. Re-run the check and verify the unexpected team write permission is a mismatch. Restore mode 640 and rerun.

```text
python -m unittest discover -v
```
