#!/usr/bin/env python3
"""licgate (free core) - third-party licence evidence gate for Godot projects.

    python licgate.py <project> [--out reports] [--json] [--github]
                                [--fail-on-warnings]

Exit 1 = at least one error. Exit 0 = clean.

Pure Python 3.10+, standard library only, deterministic output (no timestamps),
so `reports/licgate-report.json` diffs cleanly between builds.

Writes into --out:
    THIRD_PARTY_NOTICES.txt, CREDITS.md, licgate-report.json (schema licgate-report/1)

Mechanical disclosure check, NOT legal advice. It cannot prove a rights claim is
accurate. It proves that evidence is absent, or that two pieces of evidence
contradict each other.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

VERSION = "1.0.0"
SCHEMA = "licgate-report/1"
ROOTS = ("addons", "assets", "fonts", "audio", "models", "shaders",
         "third_party", "vendor")
NAMES = ("license", "licence", "copying", "notice", "ofl", "unlicense")

# spdx, signatures that must all appear in lowercased text, obligations
RULES = [
    ("OFL-1.1", ("sil open font license", "version 1.1"),
     dict(nc=False, copyleft=False, attribution=True)),
    ("Apache-2.0", ("apache license", "version 2.0"),
     dict(nc=False, copyleft=False, attribution=True)),
    ("GPL-3.0-only", ("gnu general public license", "version 3"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("GPL-2.0-only", ("gnu general public license", "version 2"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("LGPL-3.0-only", ("gnu lesser general public license", "version 3"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("LGPL-2.1-only", ("gnu lesser general public license", "version 2.1"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("MPL-2.0", ("mozilla public license", "version 2.0"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("CC-BY-NC-SA-4.0", ("creative commons", "noncommercial-sharealike 4.0"),
     dict(nc=True, copyleft=True, attribution=True)),
    ("CC-BY-NC-4.0", ("creative commons", "attribution-noncommercial 4.0"),
     dict(nc=True, copyleft=False, attribution=True)),
    ("CC-BY-SA-4.0", ("creative commons", "attribution-sharealike 4.0"),
     dict(nc=False, copyleft=True, attribution=True)),
    ("CC-BY-4.0", ("creative commons", "attribution 4.0"),
     dict(nc=False, copyleft=False, attribution=True)),
    ("CC0-1.0", ("creative commons", "cc0 1.0"),
     dict(nc=False, copyleft=False, attribution=False)),
    ("Unlicense", ("free and unencumbered software released into the public domain",),
     dict(nc=False, copyleft=False, attribution=False)),
    ("MIT", ("permission is hereby granted, free of charge", "without restriction"),
     dict(nc=False, copyleft=False, attribution=True)),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms",
                      "neither the name"),
     dict(nc=False, copyleft=False, attribution=True)),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",),
     dict(nc=False, copyleft=False, attribution=True)),
]
CAP = 65536


def read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(CAP)
    except OSError:
        return ""


def classify(text):
    blob = text.lower()
    for spdx, sigs, obl in RULES:
        if all(s in blob for s in sigs):
            return spdx, obl
    return None, None


def evidence(unit):
    found = []
    for root, dirs, files in os.walk(unit):
        dirs.sort()
        for name in sorted(files):
            if name.lower().startswith(NAMES):
                found.append(os.path.join(root, name))
    return found


def provenance(project):
    """{(path): entry} plus an error string. Missing file is not an error."""
    path = os.path.join(project, "provenance.json")
    if not os.path.isfile(path):
        return {}, None
    try:
        doc = json.loads(read(path))
    except Exception:
        return {}, "provenance.json is not valid JSON"
    out = {}
    if isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict) and item.get("path"):
                out[str(item["path"]).rstrip("/")] = item
    return out, None


def lookup(prov, rel):
    best = None
    for key in prov:
        if rel == key or rel.startswith(key + "/"):
            if best is None or len(key) > len(best):
                best = key
    return prov[best] if best else None


def nested_drops(unit):
    """Vendor-drop directories inside a unit that ship files but no licence.

    The case that slips past a per-unit scanner: addons/toolkit/vendor/fastjson
    ships someone else's code one level deeper than the unit list, so the unit
    as a whole passes while the inner drop has no licence at all. Only the
    conventional drop names are flagged — flagging every subdirectory would turn
    this into a warning generator nobody reads.
    """
    out = []
    for root, dirs, _files in os.walk(unit):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
        if root == unit:
            continue
        if os.path.basename(root).lower() not in ("vendor", "third_party",
                                                  "thirdparty", "external"):
            continue
        inner_files = 0
        has_licence = False
        for sub_root, sub_dirs, sub_files in os.walk(root):
            sub_dirs[:] = sorted(d for d in sub_dirs if d not in (".git",))
            inner_files += len(sub_files)
            if any(f.lower().startswith(NAMES) for f in sub_files):
                has_licence = True
        if inner_files and not has_licence:
            out.append(os.path.relpath(root, unit).replace(os.sep, "/"))
    return out


def scan(project):
    prov, prov_err = provenance(project)
    findings, units = [], []
    if prov_err:
        findings.append(dict(unit="provenance.json", code="E_PROVENANCE_UNREADABLE",
                             severity="error", detail=prov_err))
    for root in ROOTS:
        base = os.path.join(project, root)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            udir = os.path.join(base, name)
            if not os.path.isdir(udir):
                continue
            rel = (root + "/" + name)
            abs_files = evidence(udir)
            # Paths must be project-relative or the report is not diffable:
            # absolute temp paths change every run and every machine, and the
            # whole point of the JSON artefact is `git diff` between builds.
            files = [os.path.relpath(f, project).replace(os.sep, "/")
                     for f in abs_files]
            text = "\n".join(read(f) for f in abs_files)
            spdx, obl = classify(text) if files else (None, None)
            claim = lookup(prov, rel)
            unit = dict(path=rel, license=spdx, license_files=files,
                        holder=(claim or {}).get("holder"),
                        year=(claim or {}).get("year"))
            units.append(unit)

            def add(code, sev, detail):
                findings.append(dict(unit=rel, code=code, severity=sev,
                                     detail=detail))

            if not files:
                add("E_NO_LICENSE_FILE", "error", "no licence file inside this unit")
            elif spdx is None:
                add("E_UNKNOWN_LICENSE", "error",
                    "licence text is not a recognised licence")
            else:
                if obl["nc"]:
                    add("E_NONCOMMERCIAL", "error",
                        spdx + " forbids commercial use")
                if obl["copyleft"]:
                    add("W_COPYLEFT", "warning",
                        spdx + " carries copyleft obligations")
                if obl["attribution"] and not (claim or {}).get("holder"):
                    add("E_MISSING_COPYRIGHT_HOLDER", "error",
                        spdx + " requires a named copyright holder")
                if not re.search(r"(19|20)\d{2}", text):
                    add("W_NO_COPYRIGHT_YEAR", "warning",
                        "no copyright year in the licence text")
                if spdx == "OFL-1.1" and "reserved font name" in text.lower():
                    add("W_OFL_RESERVED_FONT_NAME", "warning",
                        "OFL reserved font name clause — check the rename rule "
                        "before you subset or modify the font")
            if claim is None:
                add("W_NO_PROVENANCE_ENTRY", "warning",
                    "unit is not declared in provenance.json")
            elif claim.get("license") and spdx and claim["license"] != spdx:
                add("E_PROVENANCE_LICENSE_MISMATCH", "error",
                    "declared " + str(claim["license"]) + ", shipped " + spdx)
            elif claim.get("license") and spdx is None:
                add("E_PROVENANCE_UNVERIFIED", "error",
                    "provenance.json claims " + str(claim["license"])
                    + " but no licence text in the unit supports it")
            for drop in nested_drops(udir):
                add("W_UNLICENSED_SUBTREE", "warning",
                    rel + "/" + drop + " has files but no licence file of its own")
    findings.sort(key=lambda f: (f["unit"], f["code"]))
    units.sort(key=lambda u: u["path"])
    return dict(schema=SCHEMA, tool="licgate", version=VERSION,
                project=os.path.basename(os.path.abspath(project)) or ".",
                units=units, findings=findings,
                counts=dict(units=len(units),
                            errors=sum(1 for f in findings if f["severity"] == "error"),
                            warnings=sum(1 for f in findings
                                         if f["severity"] == "warning")))


def notices(rep):
    out = ["THIRD-PARTY NOTICES", "=" * 19, ""]
    for u in rep["units"]:
        out.append("## " + u["path"])
        out.append("Licence:  " + (u["license"] or "UNRECOGNISED / MISSING"))
        out.append("Holder:   " + (u["holder"] or "(not recorded)"))
        out.append("Evidence: " + (", ".join(u["license_files"]) or "none"))
        out.append("")
    if not rep["units"]:
        out.append("No third-party unit directories found.")
    out.append("Generated by licgate %s (schema %s)." % (rep["version"], rep["schema"]))
    return "\n".join(out) + "\n"


def credits(rep):
    out = ["# Third-party credits", "",
           "| Unit | Licence | Copyright holder | Year |",
           "|---|---|---|---|"]
    for u in rep["units"]:
        out.append("| `%s` | %s | %s | %s |"
                   % (u["path"], u["license"] or "**MISSING**",
                      u["holder"] or "(not recorded)", u["year"] or "(not recorded)"))
    out.append("")
    out.append("AI DISCLOSURE - FILL THIS IN YOURSELF (licgate cannot know this)")
    return "\n".join(out) + "\n"


def emit(rep, out_dir, github, as_json):
    if github:
        for f in rep["findings"]:
            print("::%s file=%s::%s %s"
                  % ("error" if f["severity"] == "error" else "warning",
                     f["unit"], f["code"], f["detail"]))
    if as_json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    elif not github:
        for f in rep["findings"]:
            print("%-7s %-31s %s" % (f["severity"], f["code"], f["unit"]))
        c = rep["counts"]
        print("\n%d unit(s), %d error(s), %d warning(s)."
              % (c["units"], c["errors"], c["warnings"]))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        for name, text in (("THIRD_PARTY_NOTICES.txt", notices(rep)),
                           ("CREDITS.md", credits(rep)),
                           ("licgate-report.json",
                            json.dumps(rep, indent=2, sort_keys=True) + "\n")):
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
                fh.write(text)


def selftest():
    """One fixture per documented code. If a code stops firing, this fails.

    The suite is the only thing that keeps the README's claim ("12 checks") from
    quietly becoming prose, so it asserts every code by name rather than a count.
    """
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="licgate-")
    mit = ("MIT License\n\nCopyright (c) 2021 Someone\n\nPermission is hereby "
           "granted, free of charge, to any person obtaining a copy, to deal in "
           "the Software without restriction.\n")
    ofl = ("SIL Open Font License, Version 1.1.\nCopyright (c) 2020 Type Barn.\n"
           "Reserved Font Name 'Pixel'.\n")

    def unit(name, text, sub=None):
        d = os.path.join(tmp, "addons", name)
        os.makedirs(d)
        if text is not None:
            with open(os.path.join(d, "LICENSE"), "w", encoding="utf-8") as fh:
                fh.write(text)
        if sub:
            sd = os.path.join(d, sub)
            os.makedirs(sd)
            with open(os.path.join(sd, "lib.py"), "w", encoding="utf-8") as fh:
                fh.write("x = 1\n")
        return d

    try:
        unit("lack", None)                                  # E_NO_LICENSE_FILE
        unit("vibes", "Licensed under vibes.\n")             # E_UNKNOWN_LICENSE
        unit("nc", "Creative Commons Attribution-NonCommercial 4.0 "
                   "International. Copyright 2020 X.\n")     # E_NONCOMMERCIAL
        unit("copyleft", "GNU General Public License, version 3. "
                         "Copyright 2019 Y.\n")              # W_COPYLEFT
        unit("noholder", "Apache License, Version 2.0. Written 2018.\n")
        unit("noyear", "MIT License\n\nPermission is hereby granted, free of "
                       "charge, to any person obtaining a copy, to deal in the "
                       "Software without restriction.\n")
        unit("font", ofl)                                    # W_OFL_RESERVED_FONT_NAME
        unit("nested", mit, sub="vendor/inner")               # W_UNLICENSED_SUBTREE

        # provenance.json drives four more codes. One entry is good, one claims a
        # licence the shipped text does not support, one contradicts it outright.
        with open(os.path.join(tmp, "provenance.json"), "w", encoding="utf-8") as fh:
            json.dump([
                {"path": "addons/copyleft", "license": "GPL-3.0-only",
                 "holder": "Y", "year": "2019"},
                {"path": "addons/font", "license": "OFL-1.1",
                 "holder": "Type Barn", "year": "2020"},
                {"path": "addons/noholder", "license": "MIT",
                 "holder": "Z", "year": "2018"},
                {"path": "addons/vibes", "license": "CC-BY-4.0"},
            ], fh)

        rep = scan(tmp)
        got = {(f["unit"], f["code"]) for f in rep["findings"]}
        expected = {
            ("addons/lack", "E_NO_LICENSE_FILE"),
            ("addons/vibes", "E_UNKNOWN_LICENSE"),
            ("addons/nc", "E_NONCOMMERCIAL"),
            ("addons/copyleft", "W_COPYLEFT"),
            ("addons/noholder", "E_PROVENANCE_LICENSE_MISMATCH"),
            ("addons/vibes", "E_PROVENANCE_UNVERIFIED"),
            ("addons/noyear", "W_NO_PROVENANCE_ENTRY"),
            ("addons/noyear", "W_NO_COPYRIGHT_YEAR"),
            ("addons/font", "W_OFL_RESERVED_FONT_NAME"),
            ("addons/nested", "W_UNLICENSED_SUBTREE"),
        }
        missing = expected - got
        assert not missing, "codes that stopped firing: %s" % sorted(missing)

        # attribution with no holder: noholder HAS a holder in provenance, so the
        # missing-holder path is exercised by nc, which has none.
        assert ("addons/nc", "E_MISSING_COPYRIGHT_HOLDER") in got, got

        # E_PROVENANCE_UNREADABLE needs its own project: a broken file is fatal
        # to the whole scan, so it cannot share a tree with the others.
        broken = tempfile.mkdtemp(prefix="licgate-broken-")
        try:
            with open(os.path.join(broken, "provenance.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{not json")
            r2 = scan(broken)
            assert any(f["code"] == "E_PROVENANCE_UNREADABLE"
                       for f in r2["findings"]), r2["findings"]
        finally:
            shutil.rmtree(broken, ignore_errors=True)

        codes = {f["code"] for f in rep["findings"]} | {"E_PROVENANCE_UNREADABLE"}
        assert len(codes) == 12, "documented 12 codes, exercised %d: %s" % (
            len(codes), sorted(codes))

        assert rep["schema"] == "licgate-report/1"
        assert json.dumps(scan(tmp), sort_keys=True) == \
            json.dumps(rep, sort_keys=True), "not deterministic"

        out = os.path.join(tmp, "reports")
        emit(rep, out, False, False)
        for name in ("THIRD_PARTY_NOTICES.txt", "CREDITS.md",
                     "licgate-report.json"):
            assert os.path.getsize(os.path.join(out, name)) > 50, name

        # exit-code contract: errors present -> 1, clean tree -> 0
        assert rep["counts"]["errors"] > 0
        clean = tempfile.mkdtemp(prefix="licgate-clean-")
        try:
            c = os.path.join(clean, "addons", "only")
            os.makedirs(c)
            with open(os.path.join(c, "LICENSE"), "w", encoding="utf-8") as fh:
                fh.write(mit)
            with open(os.path.join(clean, "provenance.json"), "w",
                      encoding="utf-8") as fh:
                json.dump([{"path": "addons/only", "license": "MIT",
                            "holder": "S", "year": "2021"}], fh)
            assert scan(clean)["counts"]["errors"] == 0, scan(clean)["findings"]
        finally:
            shutil.rmtree(clean, ignore_errors=True)

        print("licgate selftest: PASS (12 checks exercised, %d units, %d findings)"
              % (rep["counts"]["units"], len(rep["findings"])))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="licgate")
    ap.add_argument("project", nargs="?", default=".")
    ap.add_argument("--out")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--github", action="store_true")
    ap.add_argument("--fail-on-warnings", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not os.path.isdir(a.project):
        sys.stderr.write("licgate: not a directory: %s\n" % a.project)
        return 2
    rep = scan(a.project)
    emit(rep, a.out, a.github, a.json)
    if rep["counts"]["errors"]:
        return 1
    if a.fail_on_warnings and rep["counts"]["warnings"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
