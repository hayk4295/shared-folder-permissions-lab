"""Compare expected shared-folder access with real local POSIX mode bits."""
import argparse
import json
from pathlib import Path
import re
import stat
import sys

MAX_BYTES = 512 * 1024
OPS = {"read": (False, 4), "write": (False, 2), "list": (True, 5),
       "traverse": (True, 1), "create": (True, 3)}
PART = re.compile(r"[a-zA-Z0-9._-]{1,120}")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def number(value):
    return type(value) is int and 0 <= value < 2**32 - 1


def read_policy(path):
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Policy exceeds 512 KiB")
    config = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(config, dict) or config.keys() != {"identities","checks"}:
        raise ValueError("Policy requires identities and checks")
    identities, checks = config["identities"], config["checks"]
    if not isinstance(identities, dict) or not 1 <= len(identities) <= 100:
        raise ValueError("Expected 1–100 named identities")
    for name, item in identities.items():
        if (not PART.fullmatch(name) or not isinstance(item,dict) or item.keys() != {"uid","groups"}
                or not number(item["uid"]) or item["uid"] == 0
                or not isinstance(item["groups"],list) or len(item["groups"]) > 100
                or any(not number(v) for v in item["groups"])):
            raise ValueError("Identity requires a valid non-root UID and a list of group IDs")
    if not isinstance(checks,list) or not 1 <= len(checks) <= 500:
        raise ValueError("Expected 1–500 access checks")
    seen = set()
    for item in checks:
        if not isinstance(item,dict) or item.keys() != {"identity","path","operation","expected"}:
            raise ValueError("Check requires identity, path, operation and expected")
        name, operation = item["identity"], item["operation"]
        if not isinstance(name,str) or name not in identities or not isinstance(operation,str) or operation not in OPS or type(item["expected"]) is not bool:
            raise ValueError("Invalid identity, operation or expected boolean")
        parts(item["path"])
        key = (name,item["path"],operation)
        if key in seen:
            raise ValueError("Duplicate access check")
        seen.add(key)
    return identities, checks


def parts(value):
    if value == ".":
        return []
    if not isinstance(value,str) or len(value) > 1000:
        raise ValueError("Expected a portable path relative to the audit root")
    components = value.split("/")
    if any(not PART.fullmatch(v) or v in (".","..") for v in components):
        raise ValueError("Expected a portable path relative to the audit root")
    return components


def metadata(root, components):
    """Read path metadata without accepting symlinks inside the audit root."""
    path = root
    root_info = path.lstat()
    if not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("Audit root is not a directory")
    entries = [(".",root_info)]
    for i, component in enumerate(components):
        path = path / component
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError("Symlinks and special files are outside this lab")
        if i < len(components)-1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError("An ancestor of the check target is not a directory")
        entries.append(("/".join(components[:i+1]),info))
    return entries


def applicable(identity, info):
    if identity["uid"] == info.st_uid:
        return "owner",(info.st_mode >> 6) & 7
    if info.st_gid in identity["groups"]:
        return "group",(info.st_mode >> 3) & 7
    return "other",info.st_mode & 7


def evaluate(root, identities, checks):
    result = []
    for check in checks:
        identity = identities[check["identity"]]
        path = check["path"]
        entries = metadata(root, parts(path))
        target = entries[-1][1]
        needs_directory, mask = OPS[check["operation"]]
        if stat.S_ISDIR(target.st_mode) != needs_directory:
            raise ValueError(f"Wrong target kind for {check['operation']} on {path}")
        category, permissions = applicable(identity,target)
        blocked = [name for name, info in entries[:-1] if not (applicable(identity,info)[1] & 1)]
        allowed = not blocked and permissions & mask == mask
        result.append(dict(check, mode_allows=allowed, matches=(allowed == check["expected"]),
                           permission_class=category, mode=f"{stat.S_IMODE(target.st_mode):04o}",
                           blocked_ancestors=blocked))
    return {"checks":result,"mismatches":sum(not entry["matches"] for entry in result)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",required=True,type=Path)
    parser.add_argument("--policy",required=True,type=Path)
    args = parser.parse_args(argv)
    try:
        if args.root.is_symlink():
            raise ValueError("Audit root must be an ordinary directory, not a symbolic link")
        root = args.root.resolve(strict=True)
        if args.policy.is_symlink():
            raise ValueError("Policy must be an ordinary file")
        report = evaluate(root,*read_policy(args.policy))
    except (ValueError, OSError, RecursionError) as exc:
        print(f"shared-folder-audit: {exc}",file=sys.stderr)
        return 2
    print(json.dumps(report,indent=2,sort_keys=True))
    return 1 if report["mismatches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
