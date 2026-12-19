"""Collect GitHub pip advisories and the Python files their fix commits changed.

    python -m benchmark.independent_cve.collect_pip_advisory_fixes --out <dir> --manifest <json>

Step 1 of docs/delivery/independent-data-plan-2026-09-14.md, under option (ب)
of the download request the owner approved on 2026-09-15. It reads advisory
metadata from the GitHub REST API and downloads only the `.py` files a fix
commit changed, at the commit and at its parent. Nothing is scanned: AEGis is
not imported here, and no label is written. The labels are a human decision
taken afterwards on the sheet this produces.

Third-party source stays in `--out`, outside the repository; the committed
manifest carries URLs, SHA-256 digests and every exclusion with its reason.
"""

import argparse
import csv
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

CWES = ("CWE-772", "CWE-457", "CWE-427", "CWE-259", "CWE-798")
API = "https://api.github.com"
COMMIT_URL = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})")
MAX_FILE_BYTES = 512 * 1024


def _get(url: str, *, api: bool) -> bytes:
    headers = {"User-Agent": "aegis-independent-data-collector"}
    if api:
        headers["Accept"] = "application/vnd.github+json"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310  # nosec B310 - fixed https hosts
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310  # nosec B310
        return response.read(MAX_FILE_BYTES + 1)


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.independent_cve.collect_pip_advisory_fixes")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--sheet", type=Path, required=True)
    arguments = parser.parse_args()
    out: Path = arguments.out
    out.mkdir(parents=True, exist_ok=True)

    advisories: dict[str, dict[str, Any]] = {}
    for cwe in CWES:
        number = cwe.split("-")[1]
        page = json.loads(_get(f"{API}/advisories?ecosystem=pip&cwes={number}&per_page=100", api=True))
        for item in page:
            entry = advisories.setdefault(item["ghsa_id"], {
                "ghsa_id": item["ghsa_id"],
                "cve_id": item.get("cve_id"),
                "summary": item.get("summary"),
                "published_at": item.get("published_at"),
                "packages": sorted({v["package"]["name"] for v in item.get("vulnerabilities", []) if v.get("package")}),
                "cwes": sorted({c["cwe_id"] for c in item.get("cwes", [])}),
                "queried_cwes": [],
                "references": [r for r in item.get("references", []) if isinstance(r, str)],
                "source_code_location": item.get("source_code_location"),
            })
            entry["queried_cwes"] = sorted({*entry["queried_cwes"], cwe})

    records: list[dict[str, Any]] = []
    sheet_rows: list[list[str]] = []
    for ghsa_id in sorted(advisories):
        advisory = advisories[ghsa_id]
        commits = sorted({m.group(0) for r in advisory["references"] if (m := COMMIT_URL.match(r))})
        record: dict[str, Any] = {**advisory, "fix_commits": [], "excluded": None}
        if not commits:
            record["excluded"] = "no fix commit among the advisory references"
            records.append(record)
            continue
        for commit_url in commits:
            owner, repo, sha = COMMIT_URL.match(commit_url).groups()  # type: ignore[union-attr]
            commit_record: dict[str, Any] = {"url": commit_url, "files": [], "excluded": None}
            try:
                detail = json.loads(_get(f"{API}/repos/{owner}/{repo}/commits/{sha}", api=True))
            except urllib.error.HTTPError as error:
                commit_record["excluded"] = f"commit metadata unavailable: HTTP {error.code}"
                record["fix_commits"].append(commit_record)
                continue
            full_sha = detail["sha"]
            parents = [p["sha"] for p in detail.get("parents", [])]
            commit_record["sha"] = full_sha
            if len(parents) != 1:
                commit_record["excluded"] = f"commit has {len(parents)} parents"
                record["fix_commits"].append(commit_record)
                continue
            python_files = [f for f in detail.get("files", []) if f["filename"].endswith(".py")]
            if not python_files:
                commit_record["excluded"] = "fix commit changes no .py file"
            for changed in python_files:
                file_record: dict[str, Any] = {"path": changed["filename"], "status": changed["status"]}
                sides = {"before": (parents[0], changed.get("previous_filename", changed["filename"])), "after": (full_sha, changed["filename"])}
                for side, (ref, path) in sides.items():
                    if (side == "before" and changed["status"] == "added") or (side == "after" and changed["status"] == "removed"):
                        file_record[side] = None
                        continue
                    target = out / ghsa_id / full_sha[:12] / side / path
                    try:
                        payload = _get(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}", api=False)
                    except urllib.error.HTTPError as error:
                        file_record[side] = {"error": f"HTTP {error.code}"}
                        continue
                    if len(payload) > MAX_FILE_BYTES:
                        file_record[side] = {"error": "file larger than 512 KiB"}
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(payload)
                    file_record[side] = {"ref": ref, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
                    time.sleep(0.2)
                commit_record["files"].append(file_record)
                if file_record.get("before") and file_record.get("after") and "error" not in file_record["before"] and "error" not in file_record["after"]:
                    sheet_rows.append([ghsa_id, advisory["cve_id"] or "", ";".join(advisory["queried_cwes"]), f"{owner}/{repo}", full_sha[:12], changed["filename"], "", "", "", "", ""])
            record["fix_commits"].append(commit_record)
        records.append(record)

    arguments.manifest.parent.mkdir(parents=True, exist_ok=True)
    arguments.manifest.write_text(json.dumps({
        "evidence_class": "independent_data_collection",
        "source": "GitHub Advisory Database REST API, ecosystem pip",
        "queried_cwes": list(CWES),
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "labels_written": False,
        "aegis_run": False,
        "advisories": records,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    with open(arguments.sheet, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["ghsa_id", "cve_id", "queried_cwes", "repository", "commit", "file",
                         "before_shows_named_weakness_in_one_function (yes/no)", "after_removes_it (yes/no)",
                         "function_name", "adjudicator", "notes"])
        writer.writerows(sheet_rows)
    print(f"{len(records)} advisories, {len(sheet_rows)} before/after Python file pairs for human review")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
