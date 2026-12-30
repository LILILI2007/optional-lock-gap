import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from optional_gap import scan, compare, installed


def owner(spec="1.2.3"):
    return {"optionalDependencies": {"@os/tool": spec}}


ROOT = "node_modules/@os/tool"
GOOD = {"version": "1.2.3"}


class Installed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "node_modules"
        self.owner = self.root / "@org/cli"
        self.inner = self.owner / "node_modules/@os/tool"
        self.outer = self.root / "@os/tool"
        self.write(self.owner, owner("npm:engine@1.2.3-linux-x64"))
        self.good = dict(name="engine", version="1.2.3-linux-x64")
        self.args = [str(self.root), "@org/cli", "@os/tool"]

    def write(self, directory, data):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "package.json").write_text(json.dumps(data), encoding="utf-8")

    def cli(self, *extra):
        return subprocess.run([sys.executable, str(Path(__file__).with_name("optional_gap.py")),
                               "--installed", *self.args, "--json", *extra], capture_output=True)

    @staticmethod
    def elf(code=62, bits=2):
        size, offset = (52, 40) if bits == 1 else (64, 52)
        data = bytearray(size)
        data[:7] = b"\x7fELF" + bytes([bits, 1, 1])
        data[16] = 3
        data[18:20] = code.to_bytes(2, "little")
        data[20] = 1
        data[offset] = size
        return data

    def test_elf_machine(self):
        self.write(self.outer, self.good)
        for code, bits, name in [(3, 1, "ia32"), (40, 1, "arm"), (183, 2, "arm64"),
                                 (62, 2, "x64"), (243, 2, "0x00f3")]:
            (self.outer / "binary").write_bytes(self.elf(code, bits))
            result = self.cli("--require-file", "binary", "--elf-machine", "x64")
            self.assertEqual(result.returncode, int(name != "x64"), result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["installed"]["actual_machine"], name)
            if name != "x64":
                self.assertEqual(report["findings"][0]["rule"], "machine-mismatch")

    def test_invalid_elf(self):
        self.write(self.outer, self.good)
        cases = [b"text", self.elf()[:-1], self.elf(62, 1), self.elf(40), self.elf(0)]
        for index in (0, 4, 5, 6, 16, 20, 52):
            data = self.elf()
            data[index] = 0
            cases.append(data)
        for data in cases:
            (self.outer / "binary").write_bytes(data)
            row = installed(*self.args, "binary", elf_machine="x64")["findings"][0]
            self.assertEqual(row["rule"], "invalid-elf")
            self.assertIsNone(row["actual_machine"])

    def test_elf_options(self):
        self.assertEqual(self.cli("--elf-machine", "arm").returncode, 2)
        self.assertEqual(self.cli("--require-file", "x", "--pe-machine", "x64",
                                  "--elf-machine", "x64").returncode, 2)
        with self.assertRaises(ValueError):
            installed(*self.args, "binary", "x64", "x64")

    def test_machine(self):
        self.write(self.outer, self.good)
        path = self.outer / "tool.exe"
        args = ["--require-file", "tool.exe", "--pe-machine"]
        for machine, code, magic in [("ia32", 0x14C, 0x10B), ("x64", 0x8664, 0x20B),
                                     ("arm64", 0xAA64, 0x20B), ("0x9999", 0x9999, 0x20B)]:
            stub = b"MZ" + bytes(58) + (128).to_bytes(4, "little") + bytes(64)
            coff = b"PE\0\0" + code.to_bytes(2, "little") + bytes(14) + b"\xe0\0\0\0"
            path.write_bytes(stub + coff + magic.to_bytes(2, "little") + bytes(222))
            result = self.cli(*args, "x64")
            self.assertEqual(result.returncode, int(machine != "x64"), result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["installed"]["actual_machine"], machine)
            if machine != "x64":
                self.assertEqual(report["findings"][0]["rule"], "machine-mismatch")

    def test_machine_bad_headers(self):
        self.write(self.outer, self.good)
        path = self.outer / "tool.exe"
        stub = b"MZ" + bytes(58) + (64).to_bytes(4, "little")
        header = b"PE\0\0\x64\x86" + bytes(14) + b"\xe0\0\0\0"
        for payload in [b"hello", b"MZ", stub + bytes(128), stub + header + b"\x0b\x02",
                        stub + header + b"\x0b\x01" + bytes(222), b"MZ" + b"\xff"*96]:
            path.write_bytes(payload)
            self.assertFalse(installed(*self.args, "tool.exe")["findings"])
            row = installed(*self.args, "tool.exe", "x64")["findings"][0]
            self.assertEqual(row["rule"], "invalid-pe")
            self.assertIsNone(row["actual_machine"])

    def test_machine_precedence(self):
        self.assertEqual(self.cli("--pe-machine", "arm64").returncode, 2)
        self.assertEqual(self.cli("--require-file", "x", "--pe-machine", "bad").returncode, 2)
        self.write(self.outer, self.good)
        self.write(self.inner, dict(self.good, version="2.0.0"))
        row = installed(*self.args, "x", "x64")["findings"][0]
        self.assertEqual(row["rule"], "pin-unverified")
        self.assertNotIn("actual_machine", row)

    def test_outer(self):
        self.write(self.outer, self.good)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["installed"]["slot"], "@os/tool")

    def test_shadowed(self):
        self.write(self.outer, self.good)
        self.write(self.inner, dict(self.good, version="1.2.2-linux-x64"))
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        row, = json.loads(result.stdout)["findings"]
        self.assertEqual(row["rule"], "pin-unverified")
        self.assertEqual(row["slot"], "@org/cli/node_modules/@os/tool")

    def test_scope(self):
        self.write(self.root / "@org/node_modules/@os/tool", self.good)
        self.assertFalse(installed(*self.args)["findings"])

    def test_missing(self):
        self.write(self.root.parent / "other/node_modules/@os/tool", self.good)
        self.assertEqual(installed(*self.args)["findings"][0]["rule"], "missing")

    def test_incomplete(self):
        self.write(self.outer, self.good)
        self.inner.mkdir(parents=True)
        self.assertEqual(installed(*self.args)["findings"][0]["rule"], "incomplete")

    def test_identity(self):
        self.write(self.outer, dict(self.good, name="@os/tool"))
        self.assertEqual(installed(*self.args)["findings"][0]["rule"], "alias-unverified")
        self.write(self.owner, owner())
        self.write(self.outer, dict(name="other", version="1.2.3"))
        self.assertEqual(installed(*self.args)["findings"][0]["rule"], "name-unverified")

    def test_bad_inputs(self):
        for invalid in ("..", "@scope/..", "bad/name", "/a", "a:b", "a\\b"):
            with self.assertRaises(ValueError):
                installed(self.root, invalid, "pkg")
        for spec in ("npm:engine@latest", "^1.2.3", "file:private"):
            self.write(self.owner, owner(spec))
            with self.assertRaises(ValueError):
                installed(*self.args)

    def test_invalid_manifest(self):
        self.write(self.inner, [])
        self.assertEqual(self.cli().returncode, 2)
        self.write(self.inner, {"extra": "x" * (1024 * 1024)})
        self.assertEqual(self.cli().returncode, 2)

    def test_required_file(self):
        self.write(self.outer, self.good)
        payload = self.outer / "bin/tool.exe"
        payload.parent.mkdir()
        payload.write_bytes(b"placeholder")
        result = self.cli("--require-file", "bin/tool.exe")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["installed"]["required_file"], "bin/tool.exe")
        self.write(self.inner, self.good)
        result = self.cli("--require-file", "bin/tool.exe")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["findings"][0]["rule"], "file-missing")

    def test_required_file_kind(self):
        self.write(self.inner, self.good)
        (self.inner / "empty").touch()
        for name, rule in [("empty", "file-empty"), ("empty/bin", "file-missing"),
                           ("absent", "file-missing"), ("folder", "not-regular-file")]:
            (self.inner / "folder").mkdir(exist_ok=True)
            self.assertEqual(installed(*self.args, name)["findings"][0]["rule"], rule)

    def test_manifest_takes_priority(self):
        self.write(self.outer, dict(self.good, version="2.0.0"))
        self.assertEqual(installed(*self.args, "missing")["findings"][0]["rule"], "pin-unverified")

    def test_file_path_validation(self):
        for bad in ["", ".", "..", "/a", "a//b", "bin/../file", "C:/bin", "a:b",
                    "a\\b", "NUL.txt", "bin/a.", "bin/COM1", "bin/./file"]:
            with self.assertRaises(ValueError, msg=bad):
                installed(*self.args, bad)

    def test_file_needs_installed(self):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("optional_gap.py")),
                                 "--require-file", "index.js"], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--require-file requires", result.stderr)

    def test_incompatible_options(self):
        for args in [["--baseline", "old.json"], ["other.json"]]:
            result = self.cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"--installed cannot", result.stderr)


class Checks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "package-lock.json"

    def write(self, packages, version=3):
        data = {"packages": packages, "lockfileVersion": version}
        self.path.write_text(json.dumps(data), encoding="utf-8-sig")
        return self.path

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(Path(__file__).with_name("optional_gap.py")),
                               *args], cwd=self.path.parent, capture_output=True)

    def target(self, fields, *args, code=1):
        self.write({"": owner(), ROOT: dict(GOOD, **fields)})
        result = self.run_cli("--json", "--target", ".", "@os/tool", "android",
                              "arm64", "none", *args)
        self.assertEqual(result.returncode, code, result.stderr)
        if code != 2:
            return [r["rule"] for r in json.loads(result.stdout)["findings"]]

    def test_platform(self):
        self.assertEqual(self.target(dict(os=["linux"], cpu=["arm64"])), ["os-excluded"])

    def test_negation(self):
        self.assertEqual(self.target(dict(cpu=["arm64", "!arm64"], libc="musl")),
                         ["cpu-excluded", "libc-excluded"])

    def test_permitted(self):
        self.target(dict(cpu="any", os=["!linux"]), code=0)

    def test_absent(self):
        self.target({}, code=0)

    def test_invalid_rules(self):
        self.target(dict(os=[None]), code=2)
        self.target(dict(cpu={}), code=2)

    def test_incompatible_target(self):
        self.target({}, "--baseline", "other", code=2)

    def test_specific_slot(self):
        self.write({"": owner(), ROOT: GOOD, "node_modules/a": owner(),
                    "node_modules/a/" + ROOT: dict(version="0.1.0", os="linux")})
        args = ["--target", "node_modules/a", "@os/tool", "android", "arm64", "none", "--json"]
        result = self.run_cli(*args)
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout)
        self.assertEqual(data["checked"], 1)
        self.assertEqual([row["rule"] for row in data["findings"]],
                         ["pin-unverified", "os-excluded"])
        args[1] = "node_modules/b"
        self.assertEqual(self.run_cli(*args).returncode, 2)

    def declaration(self, before, after, *args):
        self.write({"": before})
        self.path.with_name("package.json").write_text(json.dumps(after))
        return self.run_cli("--declarations", ".", ".", *args)

    def test_removed_declaration(self):
        result = self.declaration(owner(), {}, "--json")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["findings"],
                         [dict(owner="", rule="lock-only", dependency="@os/tool")])

    def test_added_declaration(self):
        result = self.declaration({}, owner())
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"manifest-only", result.stdout)

    def test_spec_redaction(self):
        for args in ([], ["--json"]):
            result = self.declaration(owner("file:secret"), owner("file:private"), *args)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"spec-drift", result.stdout)
            self.assertNotIn(b"file:", result.stdout + result.stderr)

    def test_same_declarations_without_slot(self):
        result = self.declaration(owner(), owner(), "--json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), dict(owners=1, checked=1, findings=[]))

    def test_reject_declaration_errors(self):
        for args in (["--declarations", ".", "."], ["--declarations", "missing", "."],
                     ["--baseline", "other"], ["--target", ".", "x", "linux", "x64", "musl"]):
            self.assertEqual(self.declaration({}, {}, *args).returncode, 2)
        self.assertEqual(self.declaration({}, owner(None)).returncode, 2)

    def test_empty(self):
        self.assertEqual(scan(self.write({"": {}})), dict(checked=0, exact_pins=0, findings=[]))

    def test_v2_hoist(self):
        data = {"": {}, "node_modules/a/node_modules/@org/pkg": owner(), ROOT: GOOD}
        self.assertFalse(scan(self.write(data, 2))["findings"])

    def test_sibling(self):
        data = {"": {}, "node_modules/a": owner(), "node_modules/b/" + ROOT: GOOD}
        row, = scan(self.write(data))["findings"]
        self.assertEqual(row, dict(rule="missing", owner="node_modules/a",
                                   dependency="@os/tool", pin="1.2.3", slot=None))

    def test_shadow(self):
        slot = "packages/app/" + ROOT
        data = {"": {}, "packages/app": owner(), ROOT: GOOD, slot: {"version": "2.0.0"}}
        row, = scan(self.write(data))["findings"]
        self.assertEqual((row["rule"], row["slot"]), ("pin-unverified", slot))

    def test_workspace(self):
        data = {"": owner(), ROOT: {"link": True, "resolved": "apps/native"}, "apps/native": GOOD}
        self.assertFalse(scan(self.write(data))["findings"])
        del data["apps/native"]
        self.assertEqual(scan(self.write(data))["findings"][0]["rule"], "broken-link")

    def test_range(self):
        report = scan(self.write({"": owner("^1.0.0"), ROOT: {}}))
        self.assertEqual((report["exact_pins"], report["findings"]), (0, []))

    def test_scoped_alias(self):
        spec = owner("npm:@demo/cli@2.0.0-win32-x64")
        target = {"name": "@demo/cli", "version": "2.0.0-win32-x64"}
        data = {"": spec, ROOT: target}
        self.assertEqual(scan(self.write(data)), dict(checked=1, exact_pins=1, findings=[]))
        target["version"] = "1.9.0-win32-x64"
        row, = scan(self.write(data))["findings"]
        self.assertEqual((row["rule"], row["pin"], row["alias"]),
                         ("pin-unverified", "2.0.0-win32-x64", "@demo/cli"))

    def test_wrong_alias_name(self):
        data = {"": owner("npm:engine@1.2.3"), ROOT: GOOD}
        for target in [GOOD, dict(GOOD, name="other")]:
            data[ROOT] = target
            self.assertEqual(scan(self.write(data))["findings"][0]["rule"], "alias-unverified")
        data[ROOT] = dict(GOOD, name="engine")
        self.assertFalse(scan(self.write(data))["findings"])

    def test_alias_baseline(self):
        old = self.write({"": owner("npm:a@1.2.3")}).rename(self.path.with_name("old.json"))
        current = self.write({"": owner("npm:b@1.2.3")})
        report = compare(current, old)
        self.assertEqual(report["suppressed"], 0)
        self.assertEqual(report["findings"][0]["alias"], "b")

    def test_prerelease(self):
        data = {"": owner("1.2.3-beta.0"), ROOT: GOOD}
        self.assertEqual(scan(self.write(data, 2))["findings"][0]["rule"], "pin-unverified")

    def test_not_exact(self):
        for spec in ["1.2.3-01", "1.2.3+build", "npm:engine@^1.2.3",
                     "npm:@scope/cli@latest", "npm:foo/bar@1.2.3", "1.2.3-rc..2"]:
            result = scan(self.write({"": owner(spec), ROOT: GOOD}))
            self.assertEqual(result, dict(checked=1, exact_pins=0, findings=[]))

    def test_private_spec(self):
        self.write({"": owner("file:private-example")})
        for args in [[], ["--json"]]:
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"private-example", result.stdout + result.stderr)

    def test_baseline(self):
        old = self.write({"": owner()}).rename(self.path.with_name("old.json"))
        self.write({"": owner(), "packages/b": owner()})
        result = self.run_cli("--baseline", str(old), "--json")
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["suppressed"], 1)
        self.assertEqual([r["owner"] for r in report["findings"]], ["packages/b"])
        self.write({"": owner()})
        self.assertEqual(self.run_cli("--baseline", str(old)).returncode, 0)
        self.assertEqual(compare(self.write({"": owner("1.2.4")}), old)["suppressed"], 0)

    def test_invalid(self):
        for data in [{}, {"": None}, {"": {}, "../ext": {}}, {"": owner(1)},
                     {"": {"optionalDependencies": []}},
                     {"": {"optionalDependencies": {"../bad": "1"}}}]:
            with self.assertRaises(ValueError):
                scan(self.write(data))

    def test_cli_errors(self):
        for raw in [b"{", b'{"packages":{},"packages":{}}', b"\xff", b'{"lockfileVersion":1}']:
            self.path.write_bytes(raw)
            result = self.run_cli("--json")
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"Traceback", result.stderr)

    def test_order(self):
        records = {"": {"optionalDependencies": {"b": "*", "a": "*"}}}
        self.assertEqual([r["dependency"] for r in scan(self.write(records))["findings"]], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
