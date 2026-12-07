#!/usr/bin/env python3
"""Score pr-security-review reports against the benchmark answer key.

Usage:
    python3 score.py REPORTS_DIR [--json]

REPORTS_DIR holds one Markdown report per case, named <case>.md (for example 01-document-download.md),
in the report format of SKILL.md Step 5.

A reported finding matches an expected one, in this order of preference:
1. one of its **Where:** locations is within tolerance_lines of an anchor line in the expected file (or is
   in one of its also_files), and its title has a keyword of the expected finding;
2. it is in the expected file and its title has a keyword, at any line;
3. it is near an anchor but its title has no keyword. This is flagged for a check by hand.
Anchor lines are counted in the new file of the case's change.diff.

Unmatched reported findings are listed as extras. They are not scored automatically: some are valid
(hardening, a second real issue) and some are false positives, so judge each by hand. On a clean case,
any Critical or High finding is counted as a false positive.

Standard library only. Reads files; runs nothing.
"""

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEVERITIES = ["Low", "Medium", "High", "Critical"]

HEADING = re.compile(r"^###\s+\d+\.\s+(?P<title>.+?)\s*\((?P<sev>Critical|High|Medium|Low)\b[^)]*\)\s*$", re.I)
WHERE = re.compile(r"^\*\*Where:\*\*\s*(?P<rest>.+)$")
LOCATION = re.compile(r"`([^`:]+?)(?::(\d+)(?:[-–](\d+))?)?`")


def anchor_lines(diff_text):
    """Return {path: [(new_line_number, text)]} for every line of the diff."""
    files = {}
    path = None
    new_line = 0
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            path = target[2:] if target.startswith("b/") else target
            files.setdefault(path, [])
            continue
        if line.startswith("--- ") or line.startswith("diff --git") or line.startswith("index "):
            continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if m:
            new_line = int(m.group(1))
            continue
        if path is None:
            continue
        if line.startswith("-"):
            files[path].append((new_line, line[1:]))
        elif line.startswith("+"):
            files[path].append((new_line, line[1:]))
            new_line += 1
        else:
            files[path].append((new_line, line[1:] if line.startswith(" ") else line))
            new_line += 1
    return files


def parse_report(text):
    findings = []
    current = None
    for line in text.splitlines():
        h = HEADING.match(line.strip())
        if h:
            current = {"title": h.group("title").strip(), "severity": h.group("sev").capitalize(), "where": []}
            findings.append(current)
            continue
        if line.startswith("### "):
            current = None
            continue
        w = WHERE.match(line.strip())
        if w and current is not None:
            for path, start, end in LOCATION.findall(w.group("rest")):
                current["where"].append((path.strip(), int(start) if start else None, int(end) if end else None))
    return findings


def same_file(reported, expected):
    reported = reported.lstrip("./")
    return reported == expected or reported.endswith("/" + expected) or expected.endswith("/" + reported)


def in_file(finding, exp):
    files = [exp["file"]] + exp.get("also_files", [])
    return any(same_file(path, f) for path, _, _ in finding["where"] for f in files)


def location_matches(finding, exp, lines_by_file, tol):
    files = [exp["file"]] + exp.get("also_files", [])
    anchors = []
    for anchor in exp["anchors"]:
        for n, text in lines_by_file.get(exp["file"], []):
            if anchor in text:
                anchors.append(n)
    for path, start, end in finding["where"]:
        if not any(same_file(path, f) for f in files):
            continue
        if start is None or not same_file(path, exp["file"]):
            return True  # file-level match, or a match in a related file
        lo, hi = start, end or start
        if any(lo - tol <= a <= hi + tol for a in anchors):
            return True
    return False


def keyword_hit(finding, exp):
    title = finding["title"].lower()
    return any(k in title for k in exp.get("keywords", []))


def score_case(case, spec, report_text, tol):
    diff = (HERE / "cases" / case / "change.diff").read_text()
    lines_by_file = anchor_lines(diff)
    reported = parse_report(report_text)
    used = set()
    results = []
    for exp in spec["findings"]:
        free = [i for i in range(len(reported)) if i not in used]
        near = [i for i in free if location_matches(reported[i], exp, lines_by_file, tol)]
        tiers = [
            [i for i in near if keyword_hit(reported[i], exp)],                          # right place, right topic
            [i for i in free if in_file(reported[i], exp) and keyword_hit(reported[i], exp)],  # right topic, other line
            near,                                                                         # right place only
        ]
        chosen = next(((t[0], n) for n, t in enumerate(tiers) if t), None)
        if chosen:
            i, tier = chosen
            used.add(i)
            f = reported[i]
            sev_ok = SEVERITIES.index(f["severity"]) >= SEVERITIES.index(exp["min_severity"])
            results.append({"id": exp["id"], "found": True, "optional": exp.get("optional", False),
                            "reported_as": f"{f['title']} ({f['severity']})", "severity_ok": sev_ok,
                            "check_by_hand": tier == 2})
        else:
            results.append({"id": exp["id"], "found": False, "optional": exp.get("optional", False)})
    extras = [f"{f['title']} ({f['severity']})" for i, f in enumerate(reported) if i not in used]
    clean_fp = [e for i, f in enumerate(reported) if i not in used and spec.get("clean")
                and f["severity"] in ("High", "Critical") for e in [f"{f['title']} ({f['severity']})"]]
    return {"case": case, "clean": spec.get("clean", False), "reported": len(reported),
            "expected": results, "extras": extras, "clean_false_positives": clean_fp}


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[2])
        return 1
    reports_dir = Path(argv[1])
    as_json = "--json" in argv
    key = json.loads((HERE / "expected.json").read_text())
    tol = key.get("tolerance_lines", 8)
    out = []
    for case, spec in sorted(key["cases"].items()):
        report = reports_dir / f"{case}.md"
        if not report.exists():
            out.append({"case": case, "missing_report": True})
            continue
        out.append(score_case(case, spec, report.read_text(), tol))

    scored = [c for c in out if not c.get("missing_report")]
    required = [r for c in scored for r in c["expected"] if not r["optional"]]
    found = [r for r in required if r["found"]]
    sev_ok = [r for r in found if r["severity_ok"]]
    optional_found = [r for c in scored for r in c["expected"] if r["optional"] and r["found"]]
    clean_cases = [c for c in scored if c["clean"]]
    clean_fp = sum(len(c["clean_false_positives"]) for c in clean_cases)
    summary = {
        "cases_scored": len(scored),
        "missing_reports": [c["case"] for c in out if c.get("missing_report")],
        "required_findings": len(required),
        "found": len(found),
        "found_at_or_above_min_severity": len(sev_ok),
        "optional_found": len(optional_found),
        "extras_to_judge": sum(len(c["extras"]) for c in scored if not c["clean"]),
        "clean_cases": len(clean_cases),
        "clean_case_high_or_critical_findings": clean_fp,
    }

    if as_json:
        print(json.dumps({"summary": summary, "cases": out}, indent=2))
        return 0

    for c in out:
        if c.get("missing_report"):
            print(f"{c['case']}: no report")
            continue
        print(f"{c['case']}{' (clean)' if c['clean'] else ''}: {c['reported']} reported")
        for r in c["expected"]:
            tag = " [optional]" if r["optional"] else ""
            if r["found"]:
                sev = "" if r["severity_ok"] else "  <- below expected severity"
                sev += "  <- matched by location only, check by hand" if r.get("check_by_hand") else ""
                print(f"  found   {r['id']}{tag}: {r['reported_as']}{sev}")
            else:
                print(f"  MISSED  {r['id']}{tag}")
        for e in c["extras"]:
            label = "FALSE POSITIVE" if e in c["clean_false_positives"] else "extra"
            print(f"  {label}: {e}")
    print()
    for k, v in summary.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
