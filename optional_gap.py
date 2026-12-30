"""Find missing optional dependencies in npm lockfiles or check an installed package."""
import argparse
import json
from pathlib import Path
import re
import stat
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
    return inspect_packages(load(filename))


def inspect_packages(packages, focus=None):
    rows = []
    checked = pins = 0
    for owner, record in sorted(packages.items()):
        if focus and owner != focus[0]:
            continue
        deps = record.get("optionalDependencies", {})
        if not isinstance(deps, dict):
            raise ValueError("Expected optionalDependencies map")
        for name, spec in sorted(deps.items()):
            if focus and name != focus[1]:
                continue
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


def allows(value, rules):
    if isinstance(rules, str):
        rules = [rules]
    if not isinstance(rules, list) or any(
            not isinstance(item, str) or not re.fullmatch(r"!?[A-Za-z0-9_.-]+", item)
            for item in rules):
        raise ValueError("Invalid platform constraints")
    if value is None or "!" + value in rules:
        return False
    return (rules == ["any"] or value in rules or
            all(item.startswith("!") for item in rules))


def check_target(filename, owner, dependency, system, cpu, libc):
    if owner == ".":
        owner = ""
    if not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", value)
               for value in (system, cpu, libc)):
        raise ValueError("Expected target platform names")
    packages = load(filename)
    report = inspect_packages(packages, (owner, dependency))
    if not report["checked"]:
        raise ValueError("Expected a declared optional dependency at this owner")
    slot, target = nearest(packages, owner, dependency)
    values = dict(os=system, cpu=cpu, libc=None if libc == "none" else libc)
    report["target"] = dict(owner=owner, dependency=dependency, slot=slot, **values)
    if target is not None:
        for field, value in values.items():
            if field in target and not allows(value, target[field]):
                report["findings"].append(dict(owner=owner, dependency=dependency,
                                                slot=slot, rule=field + "-excluded"))
    return report


def compare(filename, baseline=None):
    report = scan(filename)
    if baseline is not None:
        old = {tuple(sorted(r.items())) for r in scan(baseline)["findings"]}
        rows = report["findings"]
        report["findings"] = [r for r in rows if tuple(sorted(r.items())) not in old]
        report["suppressed"] = len(rows) - len(report["findings"])
    return report


def manifest(path):
    with (path / "package.json").open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Manifest exceeds 1 MiB")
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("Expected a package manifest object")
    return data


def declarations(filename, pairs):
    packages = load(filename)
    seen = set()
    rows = []
    checked = 0

    def entries(record):
        deps = record.get("optionalDependencies", {})
        if not isinstance(deps, dict):
            raise ValueError("Expected optionalDependencies map")
        for name, spec in deps.items():
            if (not ALIAS.fullmatch(name) or name.split("/")[-1] in (".", "..")
                    or not isinstance(spec, str) or not spec):
                raise ValueError("Invalid optional dependency declaration")
        return deps

    for owner, directory in pairs:
        owner = "" if owner == "." else owner
        if owner in seen:
            raise ValueError("Duplicate owner")
        seen.add(owner)
        if owner not in packages or packages[owner].get("link"):
            raise ValueError("Expected an existing non-link owner record")
        locked = entries(packages[owner])
        current = entries(manifest(Path(directory)))
        for name in sorted(locked.keys() | current.keys()):
            checked += 1
            if name not in current:
                rule = "lock-only"
            elif name not in locked:
                rule = "manifest-only"
            elif current[name] != locked[name]:
                rule = "spec-drift"
            else:
                continue
            rows.append(dict(owner=owner, dependency=name, rule=rule))
    return dict(owners=len(seen), checked=checked, findings=rows)


def file_issue(path):
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return "file-missing"
    if not stat.S_ISREG(info.st_mode):
        return "not-regular-file"
    if not info.st_size:
        return "file-empty"
    return None


MACHINES = {0x014C: "ia32", 0x8664: "x64", 0xAA64: "arm64"}


def read_pe_machine(path):
    """Read the PE signature and COFF machine without loading the image."""
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            return None
        offset = int.from_bytes(dos[60:64], "little")
        size = stream.seek(0, 2)
        if offset < 64 or offset + 26 > size:
            return None
        stream.seek(offset)
        header = stream.read(26)
        if len(header) != 26 or header[:4] != b"PE\0\0":
            return None
        optional_size = int.from_bytes(header[20:22], "little")
        if optional_size < 2 or offset + 24 + optional_size > size:
            return None
        code = int.from_bytes(header[4:6], "little")
        magic = int.from_bytes(header[24:26], "little")
        if magic not in (0x10B, 0x20B):
            return None
        if code in MACHINES and (code == 0x014C) != (magic == 0x10B):
            return None
        return MACHINES.get(code, f"0x{code:04x}")


ELF_MACHINES = {3: "ia32", 40: "arm", 62: "x64", 183: "arm64"}


def read_elf_machine(path):
    """Inspect a little-endian executable or shared object without loading it."""
    with path.open("rb") as stream:
        header = stream.read(64)
    if len(header) < 52 or header[:4] != b"\x7fELF" or header[5:7] != b"\x01\x01":
        return None
    elf_class = header[4]
    if elf_class not in (1, 2):
        return None
    size, offset = (52, 40) if elf_class == 1 else (64, 52)
    if len(header) < size or int.from_bytes(header[offset:offset+2], "little") != size:
        return None
    if int.from_bytes(header[16:18], "little") not in (2, 3):
        return None
    if int.from_bytes(header[20:24], "little") != 1:
        return None
    code = int.from_bytes(header[18:20], "little")
    if not code or (code in ELF_MACHINES and (code in (3, 40)) != (elf_class == 1)):
        return None
    return ELF_MACHINES.get(code, f"0x{code:04x}")


def installed(modules, owner, name, required_file=None, pe_machine=None, elf_machine=None):
    """Check one expressly required package in a trusted installation."""
    if elf_machine is not None and (
            pe_machine is not None or not required_file or elf_machine not in ELF_MACHINES.values()):
        raise ValueError("Expected a required file and a single supported ELF machine")
    if pe_machine is not None and (not required_file or pe_machine not in MACHINES.values()):
        raise ValueError("Expected a required file and a supported PE machine")
    for key in (owner, name):
        if not ALIAS.fullmatch(key) or any(part.endswith(".") for part in key.split("/")):
            raise ValueError("Expected a package name or @scope/package")
    if required_file is not None:
        for part in required_file.split("/"):
            if (not re.fullmatch(r"[A-Za-z0-9_~+.-]+", part) or part.endswith(".")
                    or re.fullmatch(r"(?i:con|prn|aux|nul|com[0-9]|lpt[0-9])", part.split(".")[0])):
                raise ValueError("Expected a portable package-relative file path")
    root = Path(modules)
    wrapper = root / owner
    deps = manifest(wrapper).get("optionalDependencies")
    if not isinstance(deps, dict) or not isinstance(deps.get(name), str):
        raise ValueError("No such optional dependency in wrapper manifest")
    alias, pin = exact_spec(deps[name])
    if pin is None:
        raise ValueError("Installed checks require an exact version or exact npm alias")

    # Include the scope directory if the owner is scoped. Stop at this
    # installation even if the host has other node_modules above it.
    parents = [wrapper]
    if "/" in owner:
        parents.append(wrapper.parent)
    candidates = [path / "node_modules" / name for path in parents] + [root / name]
    slot = None
    rule = "missing"
    for path in candidates:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        slot = path.relative_to(root).as_posix()
        try:
            target = manifest(path)
        except (FileNotFoundError, NotADirectoryError):
            rule = "incomplete"
            break
        if target.get("name") != (alias or name):
            rule = "alias-unverified" if alias else "name-unverified"
        elif target.get("version") != pin:
            rule = "pin-unverified"
        else:
            rule = file_issue(path / required_file) if required_file else None
        break
    row = dict(owner=owner, dependency=name, slot=slot, pin=pin)
    if required_file:
        row["required_file"] = required_file
    expected = pe_machine or elf_machine
    if expected:
        row["expected_machine"] = expected
        if not rule:
            reader = read_pe_machine if pe_machine else read_elf_machine
            actual = reader(path / required_file)
            row["actual_machine"] = actual
            if actual is None:
                rule = "invalid-pe" if pe_machine else "invalid-elf"
            elif actual != expected:
                rule = "machine-mismatch"
    if alias:
        row["alias"] = alias
    return dict(checked=1, exact_pins=1, installed=row,
                findings=[dict(row, rule=rule)] if rule else [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lockfile", nargs="?", help="defaults to package-lock.json")
    parser.add_argument("--installed", nargs=3, metavar=("MODULES", "OWNER", "DEPENDENCY"),
                        help="require one exact optional package in a trusted node_modules")
    parser.add_argument("--declarations", nargs=2, action="append", metavar=("OWNER", "DIR"),
                        help="compare locked declarations with DIR/package.json, repeatable")
    parser.add_argument("--target", nargs=5, metavar=("OWNER", "DEP", "OS", "CPU", "LIBC"),
                        help="check one locked optional dependency, use . for root and none for no libc")
    machine = parser.add_mutually_exclusive_group()
    machine.add_argument("--elf-machine", choices=sorted(ELF_MACHINES.values()),
                         help="check the little-endian ELF machine of --require-file without running it")
    machine.add_argument("--pe-machine", choices=sorted(MACHINES.values()),
                        help="check the Windows PE machine of --require-file without running it")
    parser.add_argument("--require-file", metavar="PATH",
                        help="require a nonempty regular file inside the installed dependency")
    parser.add_argument("--baseline", help="suppress identical findings from another lockfile")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.elf_machine and not args.require_file:
        parser.error("--elf-machine requires --require-file and --installed")
    if args.pe_machine and not args.require_file:
        parser.error("--pe-machine requires --require-file and --installed")
    try:
        if args.declarations:
            if args.installed or args.baseline is not None or args.require_file is not None or args.target:
                parser.error("--declarations requires a standalone lockfile check")
            report = declarations(args.lockfile or "package-lock.json", args.declarations)
        elif args.target:
            if args.installed or args.baseline is not None or args.require_file is not None:
                parser.error("--target requires a standalone lockfile check")
            report = check_target(args.lockfile or "package-lock.json", *args.target)
        elif args.installed:
            if args.lockfile is not None or args.baseline is not None:
                parser.error("--installed cannot be combined with a lockfile or --baseline")
            report = installed(*args.installed, required_file=args.require_file,
                               pe_machine=args.pe_machine, elf_machine=args.elf_machine)
        elif args.require_file is not None:
            parser.error("--require-file requires --installed")
        else:
            report = compare(args.lockfile or "package-lock.json", args.baseline)
    except (ValueError, OSError, RecursionError) as exc:
        print(ascii(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    elif args.declarations:
        for row in report["findings"]:
            print(ascii(row["owner"] or "."), row["rule"], ascii(row["dependency"]))
        print("Owners:", report["owners"], "Declarations:", report["checked"])
    else:
        if args.target:
            print("Target", ascii(report["target"]))
        if args.require_file:
            print("Required file:", ascii(args.require_file))
        if (args.pe_machine or args.elf_machine) and "actual_machine" in report["installed"]:
            print("PE machine:" if args.pe_machine else "ELF machine:", report["installed"]["actual_machine"] or "invalid",
                  "expected", args.pe_machine or args.elf_machine)
        if "installed" in report and not report["findings"]:
            match = report["installed"]
            print("Matched", ascii(match["slot"]), match["pin"])
        for row in report["findings"]:
            print(ascii(row["owner"] or "."), row["rule"], ascii(row["dependency"]),
                  ascii(row["alias"]) if "alias" in row else "",
                  row.get("pin", ""), ascii(row["slot"] or "-"))
        print("Checked:", report["checked"], "Exact pins:", report["exact_pins"],
              "Suppressed:", report.get("suppressed", 0))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
