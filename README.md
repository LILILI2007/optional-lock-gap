# Optional Lock Gap

Catch missing platform packages in npm lockfile changes before running
`npm ci`. A lockfile written on one platform can lose optional packages
needed on another. See [npm #4828](https://github.com/npm/cli/issues/4828)
and [npm #7961](https://github.com/npm/cli/issues/7961).

By default Optional Lock Gap reads only the lockfile. It follows nested and hoisted
package locations, so an unrelated copy under a sibling dependency cannot
hide a missing package. It needs no node_modules, registry or npm process.

## Install and run

Download and extract the source ZIP from Releases. Copy `optional_gap.py`
anywhere. Use Python 3.9 or later with the standard library. On Windows
you can substitute `py` for `python`.

From the directory containing package-lock.json, run

```sh
python optional_gap.py
python optional_gap.py package-lock.json --json
```

For a pull request, save the base revision's lockfile separately. For
example, in a POSIX shell at the repository root with origin/main fetched,
use a fresh temporary directory to avoid overwriting tracked files.

```sh
tmp=$(mktemp -d) || exit 2
git show origin/main:package-lock.json > "$tmp/base.json" || exit 2
python optional_gap.py package-lock.json --baseline "$tmp/base.json" --json
```

Only new findings affect the exit code in this mode. Identical owner
location, dependency name, rule, slot, alias and exact pin count as the same
finding. Changes between two non-exact specs do not change this identity.
Check the complete report when upgrading dependencies.

## Detect stale declarations after editing package.json

Removing an optional dependency can leave a stale lockfile even when
npm ci succeeds. See [npm #10442](https://github.com/npm/cli/issues/10442).
Compare explicit owner locations against trusted directories containing
package.json. Use a dot for the root owner and a workspace's actual
packages-map key for a workspace. Supply each owner once.

```sh
python optional_gap.py --declarations . .
python optional_gap.py package-lock.json --declarations . . --declarations packages/ui packages/ui --json
```

Directories are relative to your current directory or absolute. Each
manifest is limited to 1 MiB. Links on disk can be followed. Check the
owner-to-directory mapping yourself. A missing owner or a link record
in the lockfile gives exit 2.

This standalone mode compares optionalDependencies only. It counts each
owner and dependency pair once. Exit 1 means lock-only (absent in the
manifest), manifest-only (absent in the lock record), or spec-drift
(different strings). Reports omit spec values. Equivalent ranges or
normalized file paths can differ in spelling. Review the diff before
regenerating. Exit 0 means equal declarations. Run the default scan
separately to check the corresponding dependency slots.

## Check platform aliases after an upgrade

A wrapper package can request a platform binary using an npm alias.
For example, a declaration of "demo-win" as "npm:@demo/cli@2.0.0-win32-x64"
requires a demo-win slot whose package name is @demo/cli and version is
2.0.0-win32-x64. A record left at 1.9.0-win32-x64 yields pin-unverified.
JSON findings include alias and pin for exact aliases. Use these to locate
the expected package in your lockfile.

This pattern occurs in the Codex CLI. A [reported stale Windows binary](https://github.com/openai/codex/issues/19824)
illustrates why versions matter. Lockfile checks cannot detect stale
files on disk. Use the separate installed check below.

## Will npm skip a binary that the launcher expects?

Choose one optional dependency that the wrapper needs on a specific
target. A launcher may map Android to a Linux binary while npm still
checks Android. See [Codex #37262](https://github.com/openai/codex/issues/37262).

```sh
python optional_gap.py package-lock.json --target node_modules/demo @demo/linux-arm64 android arm64 none --json
python optional_gap.py --target . target-demo linux arm64 musl
```

Supply the owner location from the packages map (a dot for the root),
dependency key, Node platform, architecture and libc. Use none when the
target has no known libc. For example, if node_modules/demo declares
@demo/linux-arm64 and its nearest slot lists only linux under os,
the first command reports os-excluded. A missing declaration is an
input error. Use this mode separately from --baseline and --installed.

The report checks only that declaration. It includes ordinary slot,
alias and pin findings plus os-excluded, cpu-excluded or libc-excluded.
A field may be a string or list. Negative entries such as !arm64 veto
matches. If positive entries exist, one must match. A single any
accepts a known value. An explicit libc rule requires a known libc.
Omitted fields impose no restriction. Values are case sensitive.
Missing lockfile metadata can hide real restrictions.

Exit 0 means no recorded objection for that slot. Parent package
restrictions, scripts, npm configuration, registry availability and
binary compatibility remain outside this check. Validate on the target.
Tested against npm 11.16.0 offline installs on Windows with OS, CPU
and libc overrides.

## Check an installed package

If a CLI fails after installation, choose the optional dependency your
platform actually needs from the wrapper's package.json. For example, for
a Windows x64 global Codex installation that declares this alias, run in
PowerShell with the same npm installation that installed the CLI.

```powershell
$modules = npm.cmd root -g
python optional_gap.py --installed "$modules" "@openai/codex" "@openai/codex-win32-x64" --json
```

For local installs pass the path to node_modules instead. OWNER is a
top-level package directory name. DEPENDENCY must be declared with an
exact version or exact npm alias. The checker reads package.json files
(up to 1 MiB each) under the wrapper's node_modules, its scope's
node_modules if scoped, then the supplied root. The first existing slot
wins even if incomplete. JSON installed.slot is relative to the root,
or null when missing.

Exit 0 means the requested name and version match. Exit 1 flags missing,
incomplete (no package.json), name-unverified or alias-unverified (wrong
package name), or pin-unverified (wrong or absent version). Exit 2 covers
invalid manifests, unsupported specs, undeclared dependencies and usage
errors. Omit lockfile and --baseline in this mode.

Use a trusted, stable directory. Filesystem links may be followed and
case matching depends on the filesystem. This check does not select a
platform, search above the root, emulate linked workspaces, verify binary
contents or execute the installed package.

### Check a required file

A matching package.json can survive the loss of a native binary. If you
know the file expected by the wrapper, add --require-file. For example,
from a project with esbuild 0.25.12 installed on Windows x64, run

```powershell
python optional_gap.py --installed node_modules esbuild "@esbuild/win32-x64" --require-file esbuild.exe --json
```

The file must be a nonempty regular file in the selected package. A copy
in another installation cannot satisfy the check. Package findings take
priority. After a manifest match, exit 1 reports file-missing, file-empty
or not-regular-file. JSON includes required_file in the installed record.
Exit 0 requires both checks to pass.

Supply one relative path with forward slashes, such as bin/tool. Use
ASCII letters, digits and the characters _ ~ + . - within components.
Empty components, trailing dots and Windows device names are rejected.
Links are followed. A passing result says nothing about permissions,
authenticity, architecture or whether the file will run.

### Check a Linux binary before deploying node_modules

On the build host, inspect the file for the intended deployment CPU.
For example, after installing esbuild for Linux x64, run

```sh
python optional_gap.py --installed node_modules esbuild @esbuild/linux-x64 --require-file bin/esbuild --elf-machine x64 --json
```

Choose `ia32`, `arm`, `x64` or `arm64`. This reads up to 64 bytes of the
[ELF header](https://www.man7.org/linux/man-pages/man5/elf.5.html) without
executing the file. Package and file errors take precedence. A different
machine produces `machine-mismatch`. Compare `expected_machine` with
`actual_machine` (hex for unknown codes). An unsupported or malformed
header produces `invalid-elf` with a null actual value.

Only conventional little-endian 32/64-bit executables and shared objects
are supported. Big-endian and x32 ABI builds are excluded. A match does
not verify the OS, libc, dynamic loader, permissions, file integrity or
runtime compatibility. Choose only one of `--elf-machine` and `--pe-machine`.

### Check the Windows machine type without running the file

When a launcher reports an invalid Win32 application, first check which
installed binary the wrapper selects. A nonempty file can still be text
or target the wrong architecture. For an example of the symptom see
[Codex #24752](https://github.com/openai/codex/issues/24752).

```sh
python optional_gap.py --installed node_modules esbuild @esbuild/win32-x64 --require-file esbuild.exe --pe-machine x64 --json
```

Use ia32, x64 or arm64 for the expected native build. The check reads
the DOS and PE signatures, [COFF machine field](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#machine-types),
optional header bounds and PE32/PE32+ magic. No program is launched.
Package and file findings take precedence. Once the header is read,
compare `expected_machine` and `actual_machine` in the installed record.

* `invalid-pe` means a basic header check failed. The actual value is null.
* `machine-mismatch` means the machine differs from the requested one.
  Other machine codes are reported in hexadecimal.

Check the intended platform and compare with a fresh install in a
separate directory. Use trusted installations. This is a header check
for native binaries. It cannot validate the whole image, managed-code
targets, emulation, runtime dependencies or whether Windows will load it.

## Try a missing dependency

Save this minimal lockfile as example.json and run
`python optional_gap.py example.json --json`.

```json
{
  "lockfileVersion": 3,
  "packages": {
    "": {},
    "node_modules/demo": {
      "optionalDependencies": {"@demo/linux-x64": "1.0.0"}
    }
  }
}
```

Expect exit 1 and one `missing` finding owned by node_modules/demo.
In the example, adding `"node_modules/@demo/linux-x64": {"version": "1.0.0"}`
as a sibling record inside packages clears the finding. For a real project,
restore a known good lockfile or regenerate in a clean disposable checkout,
review version and integrity changes and test on the affected platform.
Optional packages can be intentionally absent. Review findings before
blocking a change.

## Reading lockfile results

* Exit 0 means no outstanding findings, including when checked is zero.
* Exit 1 means one or more findings. Exit 2 means usage or input error.
* checked counts optionalDependencies entries across all packages, including
  root and workspace records. exact_pins counts exact X.Y.Z versions,
  including prereleases and exact npm aliases.
  suppressed counts baseline matches when a baseline is supplied.
* missing means no slot was found. Search starts at the owner's node_modules
  and walks ancestor directories up to the project root. Paths are case
  sensitive. The empty owner string denotes the root.
* broken-link means a linked slot lacks a directly referenced package
  record in the same lockfile. alias-unverified means the locked package
  name differs from the requested exact alias target. A missing name
  defaults to the dependency key. pin-unverified means the nearest record
  lacks the requested exact version or has a different version. A nearer
  record shadows a matching ancestor.
* Reports include package names and paths. Keep reports for private
  projects private. Dependency URLs and arbitrary spec values are omitted.

## Limits and tests

Use npm lockfile v2 or v3 with a packages map and a root record, up to
32 MiB, with project-relative forward-slash paths up to 4096 characters.
External workspaces using parent paths are unsupported. Ranges, tags, versions
with build metadata (+suffix), non-exact aliases and file specs receive presence and link checks only.
The tool checks declarations remaining in the lockfile. It cannot infer
deleted declarations or validate registry contents, integrity, platform
compatibility or npm's full dependency resolution. The default check scans all records
regardless of reachability and omit flags.

Run `python -m unittest -v` from the extracted source directory.
The tests use temporary local files. MIT license.
