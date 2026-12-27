import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from optional_gap import scan, compare


def owner(spec="1.2.3"):
    return {"optionalDependencies": {"@os/tool": spec}}


ROOT = "node_modules/@os/tool"
GOOD = {"version": "1.2.3"}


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
