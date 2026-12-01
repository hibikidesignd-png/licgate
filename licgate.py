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


# --- embedded notices -------------------------------------------------------
#
# A licence obligation is satisfied by CONTENT, not by a filename. Notices are
# usually headers: Adobe's glyph lists carry the BSD-3-Clause text as a `#`
# comment block at the top, fonts carry copyright and licence strings in the
# `name` table, bundled minified JS carries a `/*! ... */` banner. A gate that
# only looks at filenames reports "no licence" for every one of those, and a
# report that says "no licence" when the notice is present is worse than no
# report: the user learns to distrust the tool.
#
# Scope: plain TTF/OTF and WOFF (zlib). WOFF2 is Brotli, which is not in the
# standard library, so it is skipped and never silently counted as evidence.
HEADER_CAP = 8192
FONT_EXT = (".ttf", ".otf", ".ttc", ".woff")
TEXT_EXT = (".txt", ".csv", ".json", ".js", ".mjs", ".cjs", ".css", ".py",
            ".gd", ".c", ".h", ".hpp", ".cpp", ".cs", ".md", ".ts", ".java",
            ".rb", ".rs", ".go", ".lua", ".sh", ".bat", ".ps1", ".yml", ".yaml")
NAME_IDS = (0, 13, 14)          # copyright, licence description, licence URL


def _u16(b, off):
    return int.from_bytes(b[off:off + 2], "big")


def _u32(b, off):
    return int.from_bytes(b[off:off + 4], "big")


def _wrap_sfnt(tag, table):
    """Minimal one-table sfnt wrapper, so _name_table can parse WOFF-extracted data."""
    head = (b"\x00\x01\x00\x00" + (1).to_bytes(2, "big") +     # version, numTables
            (16).to_bytes(2, "big") + (0).to_bytes(2, "big") +  # searchRange, entrySelector
            (0).to_bytes(2, "big"))                             # rangeShift
    off = 12 + 16
    rec = (tag + b"\x00" * 4 + off.to_bytes(4, "big") +
           len(table).to_bytes(4, "big"))
    return head + rec + table


def _name_table(data):
    """Concatenated name records 0/13/14 as text, or '' if unreadable."""
    try:
        num = _u16(data, 4)
        if num > 512:                       # garbage, not a font: do not loop
            return ""
        table = None
        for i in range(num):
            rec = 12 + i * 16
            if data[rec:rec + 4] == b"name":
                table = (_u32(data, rec + 8), _u32(data, rec + 12))
                break
        if not table:
            return ""
        off, length = table
        blob = data[off:off + length]
        count, str_off = _u16(blob, 2), _u16(blob, 4)
        parts = []
        for i in range(count):
            rec = 6 + i * 12
            platform, _enc, _lang = _u16(blob, rec), _u16(blob, rec + 2), \
                _u16(blob, rec + 4)
            name_id, size, so = _u16(blob, rec + 6), _u16(blob, rec + 8), \
                _u16(blob, rec + 10)
            if name_id not in NAME_IDS:
                continue
            raw = blob[str_off + so:str_off + so + size]
            if platform in (0, 3):
                parts.append(raw.decode("utf-16-be", "replace"))
            else:
                parts.append(raw.decode("latin-1", "replace"))
        return "\n".join(parts)
    except (IndexError, ValueError):
        return ""


def font_embedded(path):
    """Licence text carried inside a font's name table (or '' if none)."""
    try:
        if os.path.getsize(path) > 32 * 1024 * 1024:
            return ""
        with open(path, "rb") as fh:
            data = fh.read()
        if data[:4] == b"wOFF":
            # WOFF table directory: tag(4) offset(4) compLen(4) origLen(4) csum(4)
            import zlib
            num = _u16(data, 12)
            for i in range(num):
                rec = 44 + i * 20
                if data[rec:rec + 4] != b"name":
                    continue
                off, clen = _u32(data, rec + 4), _u32(data, rec + 8)
                table = data[off:off + clen]
                if clen != _u32(data, rec + 12):
                    table = zlib.decompress(table)
                return _name_table(_wrap_sfnt(b"name", table))
            return ""
        return _name_table(data)
    except (OSError, ValueError, IndexError):
        return ""


def header_embedded(path):
    """Licence signature found in a text asset's header, or ''."""
    try:
        if os.path.getsize(path) > 4 * 1024 * 1024:
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(HEADER_CAP)
    except OSError:
        return ""
    spdx, _obl = classify(head)
    return head if spdx else ""


def embedded_evidence(unit):
    """[(path, text)] for files that carry a recognisable notice inside them."""
    found = []
    for root, dirs, files in os.walk(unit):
        dirs.sort()
        for name in sorted(files):
            low = name.lower()
            path = os.path.join(root, name)
            text = ""
            if low.endswith(FONT_EXT):
                text = font_embedded(path)
                if text and not classify(text)[0]:
                    text = ""
            elif low.endswith(TEXT_EXT):
                text = header_embedded(path)
            if text:
                found.append((path, text))
    return found


def has_evidence(unit):
    """True if a directory carries licence evidence in any recognised form."""
    if evidence(unit):
        return True
    return bool(embedded_evidence(unit))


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
        if inner_files and not has_licence and not embedded_evidence(root):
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
            # Filenames are not evidence. A unit whose notice lives inside the
            # file it covers (glyph list header, font name table) satisfies the
            # obligation, and calling that "no licence" is the exact false
            # positive this tool exists to prevent. Embedded text is folded into
            # the same evidence list so classify() and the report work unchanged.
            embedded = embedded_evidence(udir) if not abs_files else []
            if embedded:
                abs_files = [p for p, _t in embedded]
            # Paths must be project-relative or the report is not diffable:
            # absolute temp paths change every run and every machine, and the
            # whole point of the JSON artefact is `git diff` between builds.
            files = [os.path.relpath(f, project).replace(os.sep, "/")
                     for f in abs_files]
            if embedded:
                text = "\n".join(t for _p, t in embedded)
            else:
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
                add("E_NO_LICENSE_FILE", "error",
                    "no licence file inside this unit, and no recognised licence "
                    "text embedded in its assets")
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

        # Embedded notices. The glyph list is the case that produced a real
        # false accusation: its BSD-3-Clause text is a `#` comment block at the
        # top of the data file and there is no licence-named file anywhere.
        # A gate that counts filenames calls that a missing licence.
        glyph = os.path.join(tmp, "addons", "glyphlist")
        os.makedirs(glyph)
        with open(os.path.join(glyph, "glyphlist.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("# Copyright 2002-2019 Adobe (http://www.adobe.com/).\n"
                     "#\n# Redistribution and use in source and binary forms, "
                     "with or without\n# modification, are permitted provided "
                     "that the following conditions are met:\n#\n"
                     "# Redistributions of source code must retain the above "
                     "copyright notice, this\n# list of conditions and the "
                     "following disclaimer.\n#\n"
                     "# Neither the name of Adobe nor the names of its "
                     "contributors\nA;0041\n")
        # Control: same unit shape, data file with no notice at all. If the
        # embedded path is broken, this fixture starts passing and the gate is
        # blind -- so it is asserted to fire in the same run.
        bare = os.path.join(tmp, "addons", "baredata")
        os.makedirs(bare)
        with open(os.path.join(bare, "table.txt"), "w", encoding="utf-8") as fh:
            fh.write("A;0041\nB;0042\n")

        # A real font, built here so the name-table path is exercised on a
        # structure the test owns rather than on a checked-in binary.
        def build_ttf(path, records):
            strings, entries = b"", []
            for name_id, value in records:
                raw = value.encode("utf-16-be")
                entries.append((3, 1, 0x0409, name_id, len(raw), len(strings)))
                strings += raw
            table = (b"\x00\x00" + len(entries).to_bytes(2, "big") +
                     (6 + 12 * len(entries)).to_bytes(2, "big"))
            for ent in entries:
                for value in ent:
                    table += value.to_bytes(2, "big")
            table += strings
            with open(path, "wb") as fh:
                fh.write(_wrap_sfnt(b"name", table))

        fontdir = os.path.join(tmp, "fonts", "embfont")
        os.makedirs(fontdir)
        build_ttf(os.path.join(fontdir, "Pixel.ttf"),
                  [(0, "Copyright 2021 Type Barn"),
                   (13, "This Font Software is licensed under the SIL Open Font "
                        "License, Version 1.1.")])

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
            ("addons/baredata", "E_NO_LICENSE_FILE"),
        }
        missing = expected - got
        assert not missing, "codes that stopped firing: %s" % sorted(missing)

        # Both directions of the embedded-notice rule, asserted by name:
        #  * glyphlist.txt carries the BSD-3-Clause block in its header, so the
        #    unit must NOT be reported as having no licence.
        #  * baredata has the same shape with no notice, so it MUST.
        #  * the font's name table carries OFL, so it must not either.
        assert ("addons/glyphlist", "E_NO_LICENSE_FILE") not in got, \
            "embedded header notice was reported as a missing licence"
        assert ("addons/glyphlist", "E_UNKNOWN_LICENSE") not in got, \
            "embedded header notice was not recognised as a licence"
        assert ("addons/baredata", "E_NO_LICENSE_FILE") in got, \
            "a data file with no notice anywhere must still fail"
        # The font carries its licence in the name table. Only the two codes that
        # mean "I found no licence" must be absent; the attribution warning is a
        # separate, correct finding (no provenance.json entry names the holder).
        assert not {c for u, c in got if u == "fonts/embfont"} & {
            "E_NO_LICENSE_FILE", "E_UNKNOWN_LICENSE"}, \
            "font name table notice was reported as no/unrecognised licence"
        assert any(u["path"] == "fonts/embfont" and u["license"] == "OFL-1.1"
                   for u in rep["units"]), rep["units"]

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
