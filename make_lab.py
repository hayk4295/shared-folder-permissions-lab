"""Create a fresh UNIX permissions demo and its local comparison policy."""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
args = parser.parse_args()
root = args.directory
root.mkdir()
(root / "shared").mkdir()
(root / "shared" / "team").mkdir()
note = root / "shared" / "team" / "note.txt"
note.write_text("Dummy file for the permission lab.\n")
(root / "shared").chmod(0o755)
(root / "shared" / "team").chmod(0o750)
note.chmod(0o640)
root.chmod(0o755)
own = note.stat()
synthetic = (v for v in range(2001, 2004) if v != own.st_uid)
team_uid, visitor_uid = next(synthetic), next(synthetic)
outsider_gid = 2001 if own.st_gid != 2001 else 2002
ids = {"team":{"uid":team_uid,"groups":[own.st_gid]},
       "visitor":{"uid":visitor_uid,"groups":[outsider_gid]}}
if own.st_uid != 0:
    ids["operator"] = {"uid":own.st_uid,"groups":[own.st_gid]}
policy = {"identities":ids,"checks":[
    {"identity":"team","path":"shared/team/note.txt","operation":"read","expected":True},
    {"identity":"team","path":"shared/team/note.txt","operation":"write","expected":False},
    {"identity":"visitor","path":"shared/team","operation":"list","expected":False},
    {"identity":"visitor","path":"shared/team/note.txt","operation":"read","expected":False},
]}
if "operator" in ids:
    policy["checks"].append({"identity":"operator","path":"shared/team","operation":"create","expected":True})
(root/"policy.json").write_text(json.dumps(policy,indent=2) + "\n")
print(f"Created fresh lab at {root}")
