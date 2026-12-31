#!/usr/bin/env python3
"""Thin CLI wrapper around the spidercob SDK for the /dlp-deep-scan skill."""
import argparse
import json
import os
import sys

try:
    from spidercob import Client
except ImportError:
    print("spidercob SDK not installed. Run: pip install spidercob", file=sys.stderr)
    sys.exit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="File path to scan, or literal text if --text is set")
    parser.add_argument("--text", action="store_true", help="Treat target as raw text instead of a file path")
    args = parser.parse_args()

    api_key = os.environ.get("SPIDERCOB_API_KEY")
    if not api_key:
        print(
            "SPIDERCOB_API_KEY not set. Get a key at https://spidercob.com/settings "
            "and export SPIDERCOB_API_KEY=<key>.",
            file=sys.stderr,
        )
        return 1

    client = Client(api_key=api_key)
    result = client.scan(args.target) if args.text else client.scan_file(args.target)

    output = result.to_dict()
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        for finding in output.get(severity, []):
            finding["remediation"] = finding.get("remediation") or ""

    highest_severity = result.highest_severity
    output.update(
        highest_severity=highest_severity,
        ai_insight=result.ai_insight or None,
        compliance_alerts=result.compliance_alerts or [],
    )
    print(json.dumps(output, default=str, indent=2))
    return 1 if highest_severity == "CRITICAL" else 0


if __name__ == "__main__":
    sys.exit(main())
