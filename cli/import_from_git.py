#!/usr/bin/env python3
"""
apisec-dast-import-git - pull an OpenAPI/Swagger spec or Postman collection
straight out of a Git repository and import it into a target's inventory.

Works with GitHub *and* any internal Git server (GitLab, Gitea, Bitbucket,
a bare repo over SSH/HTTP) since it just shells out to `git clone` - no
GitHub-specific API calls are made. This is the right fit for a bank
running its own internal Git instance rather than public GitHub.

NOTE ON OFFLINE/AIR-GAPPED USE:
This script needs network access to whichever Git server hosts the repo.
If the DAST platform itself runs fully air-gapped (per the offline
deployment model in README.md), run this script from a jump host / bastion
that has BOTH network access to your internal Git server AND access to the
apisec-dast backend API - it does not require public internet, only
reachability to your internal repo host.

Usage:
    python import_from_git.py \\
        --repo https://gitlab.internal.bank/team/service-api.git \\
        --branch main \\
        --target-id <target-uuid> \\
        --api-url http://localhost:8000 \\
        --email admin@local --password 'YOUR_ADMIN_PASSWORD'

    # Import one specific file instead of auto-discovering:
    python import_from_git.py --repo <url> --path docs/openapi.yaml \\
        --target-id <uuid> --api-url http://localhost:8000 \\
        --email admin@local --password 'YOUR_ADMIN_PASSWORD'
"""
import argparse
import fnmatch
import os
import shutil
import subprocess
import sys
import tempfile

try:
    import requests
except ImportError:
    print("This script requires the 'requests' package: pip install requests", file=sys.stderr)
    sys.exit(1)

SPEC_FILENAME_PATTERNS = [
    "openapi.json", "openapi.yaml", "openapi.yml",
    "swagger.json", "swagger.yaml", "swagger.yml",
    "*.openapi.json", "*.openapi.yaml", "*.openapi.yml",
    "*openapi*.json", "*openapi*.yaml", "*swagger*.json",
]
POSTMAN_PATTERNS = ["*.postman_collection.json"]


def discover_spec_files(repo_dir: str):
    found = {"openapi": [], "postman": []}
    for root, _, files in os.walk(repo_dir):
        if ".git" in root:
            continue
        for fname in files:
            full = os.path.join(root, fname)
            if any(fnmatch.fnmatch(fname.lower(), p) for p in POSTMAN_PATTERNS):
                found["postman"].append(full)
            elif any(fnmatch.fnmatch(fname.lower(), p) for p in SPEC_FILENAME_PATTERNS):
                found["openapi"].append(full)
    return found


def login(api_url: str, email: str, password: str) -> str:
    resp = requests.post(f"{api_url}/auth/login", json={"email": email, "password": password}, timeout=15)
    resp.raise_for_status()
    return resp.json()["access_token"]


def upload_spec(api_url: str, token: str, target_id: str, spec_type: str, filepath: str):
    with open(filepath, "rb") as f:
        resp = requests.post(
            f"{api_url}/import/spec-file",
            headers={"Authorization": f"Bearer {token}"},
            data={"target_id": target_id, "spec_type": spec_type},
            files={"file": (os.path.basename(filepath), f, "application/octet-stream")},
            timeout=30,
        )
    if resp.status_code >= 400:
        print(f"  FAILED ({resp.status_code}): {resp.text}", file=sys.stderr)
        return False
    endpoints = resp.json()
    print(f"  Imported {len(endpoints)} endpoint(s) from {os.path.basename(filepath)}")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="Git URL (GitHub or internal GitLab/Gitea/Bitbucket)")
    parser.add_argument("--branch", default=None, help="Branch to check out (default: repo's default branch)")
    parser.add_argument("--path", default=None, help="Import one specific file instead of auto-discovering")
    parser.add_argument("--target-id", required=True, help="Target UUID in apisec-dast")
    parser.add_argument("--api-url", required=True, help="Base URL of the apisec-dast backend, e.g. http://localhost:8000")
    parser.add_argument("--email", required=True, help="apisec-dast login email")
    parser.add_argument("--password", required=True, help="apisec-dast login password")
    args = parser.parse_args()

    token = login(args.api_url, args.email, args.password)

    tmp_dir = tempfile.mkdtemp(prefix="apisec-dast-git-")
    try:
        clone_cmd = ["git", "clone", "--depth", "1"]
        if args.branch:
            clone_cmd += ["--branch", args.branch]
        clone_cmd += [args.repo, tmp_dir]

        print(f"Cloning {args.repo} ...")
        result = subprocess.run(clone_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"git clone failed:\n{result.stderr}", file=sys.stderr)
            sys.exit(1)

        if args.path:
            full = os.path.join(tmp_dir, args.path)
            if not os.path.isfile(full):
                print(f"File not found in repo: {args.path}", file=sys.stderr)
                sys.exit(1)
            spec_type = "postman" if full.lower().endswith(".postman_collection.json") else "openapi"
            upload_spec(args.api_url, token, args.target_id, spec_type, full)
            return

        found = discover_spec_files(tmp_dir)
        total = len(found["openapi"]) + len(found["postman"])
        if total == 0:
            print("No OpenAPI/Swagger or Postman collection files found in the repo. "
                  "Use --path to point at a specific file.")
            return

        print(f"Found {total} candidate spec file(s):")
        for f in found["openapi"]:
            print(f" - [openapi] {os.path.relpath(f, tmp_dir)}")
            upload_spec(args.api_url, token, args.target_id, "openapi", f)
        for f in found["postman"]:
            print(f" - [postman] {os.path.relpath(f, tmp_dir)}")
            upload_spec(args.api_url, token, args.target_id, "postman", f)

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
