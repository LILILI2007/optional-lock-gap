"""Find missing optional dependencies in npm lockfiles without installing."""
import argparse
import json
from pathlib import Path
import re
import sys


PIN = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
                 r"(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?")
ALIAS = re.compile(r"(?:@[A-Za-z0-9_~.-]+/)?[A-Za-z0-9_~.-]+")
NAME = re.compile(r"(?:@[^/@\\:\s]+/)?[^/@\\:\s]+")
LIMIT = 32 * 1024 * 1024


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def load(filename):
    with Path(filename).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Lockfile exceeds 32 MiB")
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict) or data.get("lockfileVersion") not in (2, 3):
        raise ValueError("Expected npm lockfileVersion 2 or 3")
    packages = data.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise ValueError("Expected packages with a root record")
    for path, record in packages.items():
        if not isinstance(record, dict):
            raise ValueError("Invalid package record")
        if path and (len(path) > 4096 or "\\" in path or ":" in path
                     or any(p in ("", ".", "..") for p in path.split("/"))):
            raise ValueError("Expected project-relative package locations")
    return packages


def nearest(packages, owner, name):
    parent = owner
    while True:
        if parent.rpartition("/")[2] != "node_modules":
            slot = (parent + "/" if parent else "") + "node_modules/" + name
            if slot in packages:
                record = packages[slot]
                if record.get("link") is True:
                    dest = record.get("resolved")
                    record = packages.get(dest) if isinstance(dest, str) else None
                    if not record or record.get("link") is True:
                        return slot, None
                return slot, record
        if not parent:
            return None, None
        parent = parent.rpartition("/")[0]


def exact_spec(spec):
    alias = None
    version = spec
    if spec.startswith("npm:"):
        alias, _, version = spec[4:].rpartition("@")
        if not ALIAS.fullmatch(alias):
            return None, None
    match = PIN.fullmatch(version)
    if not match:
        return None, None
    # SemVer numeric prerelease identifiers cannot have leading zeroes.
    for part in (match[1] or "").split("."):
        if part.isdigit() and len(part) > 1 and part.startswith("0"):
            return None, None
    return alias, version


def scan(filename):
    packages = load(filename)
    rows = []
    checked = pins = 0
    for owner, record in sorted(packages.items()):
        deps = record.get("optionalDependencies", {})
        if not isinstance(deps, dict):
            raise ValueError("Expected optionalDependencies map")
        for name, spec in sorted(deps.items()):
            if (not NAME.fullmatch(name) or name.split("/")[-1] in (".", "..")
                    or not isinstance(spec, str) or not spec):
                raise ValueError("Invalid optional dependency")
            checked += 1
            alias, pin = exact_spec(spec)
            pins += int(pin is not None)
            slot, target = nearest(packages, owner, name)
            if slot is None:
                rule = "missing"
            elif target is None:
                rule = "broken-link"
            elif alias and target.get("name", name) != alias:
                rule = "alias-unverified"
            elif pin and target.get("version") != pin:
                rule = "pin-unverified"
            else:
                continue
            row = dict(owner=owner, dependency=name, rule=rule, slot=slot)
            if pin:
                row["pin"] = pin
            if alias:
                row["alias"] = alias
            rows.append(row)
    return dict(checked=checked, exact_pins=pins, findings=rows)


def compare(filename, baseline=None):
    report = scan(filename)
    if baseline is not None:
        old = {tuple(sorted(r.items())) for r in scan(baseline)["findings"]}
        rows = report["findings"]
        report["findings"] = [r for r in rows if tuple(sorted(r.items())) not in old]
        report["suppressed"] = len(rows) - len(report["findings"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lockfile", nargs="?", default="package-lock.json")
    parser.add_argument("--baseline", help="suppress identical findings from another lockfile")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        report = compare(args.lockfile, args.baseline)
    except (ValueError, OSError, RecursionError) as exc:
        print(ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["findings"]:
            print(ascii(row["owner"] or "."), row["rule"], ascii(row["dependency"]),
                  ascii(row["alias"]) if "alias" in row else "",
                  row.get("pin", ""), ascii(row["slot"] or "-"))
        print("Checked:", report["checked"], "Exact pins:", report["exact_pins"],
              "Suppressed:", report.get("suppressed", 0))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
