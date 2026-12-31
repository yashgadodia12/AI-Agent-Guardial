"""Enforce the predeclared image gate; never silently exempt unfixed CVEs."""

import json
import sys
from pathlib import Path


def main(directory):
    reports = sorted(Path(directory).glob("*.vulnerabilities.json"))
    if len(reports) != 2:
        raise SystemExit("Both image vulnerability reports are required.")
    blocked = []
    for report in reports:
        payload = json.loads(report.read_text(encoding="utf-8"))
        if not isinstance(payload.get("SchemaVersion"), int) or not isinstance(payload.get("Results"), list):
            raise SystemExit("Invalid or incomplete Trivy report.")
        for result in payload.get("Results", []):
            for item in result.get("Vulnerabilities", []):
                if item.get("Severity") in {"HIGH", "CRITICAL"}:
                    blocked.append({"image": report.stem, "id": item["VulnerabilityID"],
                                    "package": item["PkgName"], "installed": item["InstalledVersion"],
                                    "fixed": item.get("FixedVersion"), "severity": item["Severity"]})
    for item in blocked:
        print(json.dumps(item, sort_keys=True))
    print(f"Image gate: {len(blocked)} HIGH/CRITICAL findings; no unfixed-CVE exemption.")
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
