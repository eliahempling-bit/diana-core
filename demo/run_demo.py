#!/usr/bin/env python3
"""Watch Diana handle a made-up scam. Needs only Python: no key, phone, internet or packages."""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
import time
from datetime import datetime, timezone
from pathlib import Path

from intel import defang, extract
from transport import ScriptedTransport

SCENARIO = Path(__file__).parent / "scenarios" / "parcel_scam.json"
NAMES = {
    "url": "Link",
    "domain": "Site",
    "email": "Email",
    "phone_number": "Phone number",
    "impersonated_brand": "Pretended to be",
}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def run(scenario: dict, on_message=lambda entry: None) -> tuple[dict, dict]:
    """Play the scenario. Returns the incident and the report, shaped like core/schemas/."""
    incident_id = f"demo-{scenario['id']}"
    created_at = now()
    script = scenario["transcript"]
    transport = ScriptedTransport([line["text"] for line in script if line["speaker"] == "scammer"])

    transcript = []
    for line in script:
        if line["speaker"] == "scammer":
            text = transport.receive(incident_id)
        else:
            text = line["text"]
            transport.send(incident_id, text)
        entry = {"turn": line["turn"], "speaker": line["speaker"], "text": defang(text), "defanged": True, "at": now()}
        transcript.append(entry)
        on_message(entry)

    artifacts = [
        {
            "id": f"{incident_id}-{number}",
            "incident_id": incident_id,
            "source": scenario["source"],
            "extracted_at": now(),
            "human_decision": "pending",
            **found,
        }
        for number, found in enumerate(extract(transcript), start=1)
    ]
    incident = {
        "id": incident_id,
        "source": scenario["source"],
        "created_at": created_at,
        "scam_type": scenario["scam_type"],
        "human_decision": "pending",
        "artifacts": artifacts,
        "transcript": transcript,
    }
    report = {
        "id": f"{incident_id}-report",
        "incident_id": incident_id,
        "source": scenario["source"],
        "generated_at": now(),
        "human_decision": "pending",
        "summary": f"{scenario['title']}. Diana kept the scammer talking and recorded {len(artifacts)} details.",
        "artifacts": artifacts,
    }
    return incident, report


def missed(scenario: dict, artifacts: list[dict]) -> list[str]:
    """Differences between what was caught and what the scenario says should be caught."""

    def key(a: dict) -> tuple:
        return a["type"], a["value"], tuple(a["evidence"]["turns"])

    expected, caught = {key(a) for a in scenario["expected_artifacts"]}, {key(a) for a in artifacts}
    return [f"missing: {k}" for k in sorted(expected - caught)] + [f"unexpected: {k}" for k in sorted(caught - expected)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fast", action="store_true", help="do not pause between messages")
    parser.add_argument("--json", action="store_true", help="print the incident and report as JSON")
    args = parser.parse_args()
    scenario = json.loads(SCENARIO.read_text(encoding="utf-8"))

    screen = sys.stdout.isatty()
    pause = 1.5 if screen and not args.fast else 0

    def bold(text: str) -> str:
        return f"\033[1m{text}\033[0m" if screen and "NO_COLOR" not in os.environ else text

    def show(entry: dict) -> None:
        mine = entry["speaker"] == "decoy"
        indent = " " * (12 if mine else 2)
        print(indent + bold("Diana, as an invented person" if mine else "Scammer"))
        print(textwrap.fill(entry["text"], 76, initial_indent=indent, subsequent_indent=indent,
                            break_long_words=False, break_on_hyphens=False) + "\n", flush=True)
        time.sleep(pause)

    if args.json:
        incident, report = run(scenario)
        print(json.dumps({"incident": incident, "report": report}, indent=2))
    else:
        print("\n" + bold("DIANA") + "  A made-up scam. Both sides are scripted and nothing is sent.\n")
        incident, report = run(scenario, show)
        print(bold("WHAT SHE CAUGHT") + "\n")
        for a in report["artifacts"]:
            turns = ", ".join(str(t) for t in a["evidence"]["turns"])
            print(f"  {NAMES[a['type']]:<16} {a['value']:<40} message {turns}")
        print("\nLinks are broken on purpose (hxxps, [.]) so nobody opens one by accident.")
        print("Next, a person decides whether this is a scam. No report was sent.\n")

    problems = missed(scenario, incident["artifacts"])
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
