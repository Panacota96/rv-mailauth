# Installation and verification (Windows 10/11)

RV MailAuth runs **locally** on the examiner's Windows 10 or 11 PC (x64). It needs no administrator rights, no
runtime (static C runtime) and no network, except for the optional RFC 3161 timestamp and the optional `--online`
DKIM key lookup. This page covers: getting a
release, **proving it is the genuine build**, installing it (portable zip or per-user installer), the first-run
self-test, offline use, building from source for auditors, where files live, and uninstalling.

Why verification matters: a court may ask how you know the program you ran is the one whose source an expert
reviewed. Steps 2–4 and 6 produce that answer; keep their output with the case file
([admissibility.md](admissibility.md#examiner-checklist-before-filing-a-report), step 3).

```mermaid
flowchart TB
    A["1 · Download release assets<br/>zip or setup.exe + SHA256SUMS"] --> B["2 · SHA-256 of each file<br/>= SHA256SUMS?"]
    B -->|no| X["Stop: do not use<br/>re-download, report"]
    B -->|yes| C["3 · Provenance<br/>gh attestation verify"]
    C -->|fails| X
    C -->|ok| D["4 · Authenticode<br/>(when the release is signed)"]
    D --> E{"5 · Install"}
    E -->|portable| F["Unblock + extract zip"]
    E -->|installer| G["Per-user setup.exe<br/>no admin"]
    F --> H["6 · self-test + sample run<br/>expected summary, verify-log"]
    G --> H
    H -->|ok| J["Ready for casework<br/>keep the outputs"]
    H -->|differs| X
```

## Requirements

| Item | Requirement |
| --- | --- |
| Operating system | Windows 10 or 11, x64 (`MinVersion=10.0`, `ArchitecturesAllowed=x64compatible` in the installer). Linux/macOS: build from source. |
| Rights | Standard user. The installer is per-user (`PrivilegesRequired=lowest`). |
| Disk | The two executables and the docs (a few MB); outputs need about 11 report files per item for one language (19 with `--lang all`) plus the logs. |
| Memory | Files are hashed in 1 MiB chunks. Each message is parsed in its own worker process, limited to `--worker-memory-mb` (default 1024 MiB) and `--max-message-mb` (default 200 MiB); an mbox is split by a streaming byte scan, so its size does not grow memory use. |
| Graphics | None required: the GUI also runs on VMs without a GPU driver (software rendering). |
| Network | None, except the optional timestamp request and `--online` key lookups (see [step 7](#7-offline-and-air-gapped-use)). |
| Release check | Optional, notify only: the desktop app at start-up and `rv-mailauth update-check` read the public latest-release page on github.com ([Release check](#release-check)); `RV_NO_UPDATE_CHECK=1` turns it off. |

## 1. Download

Release assets on the GitHub Releases page of the repository (`Panacota96/rv-mailauth`):

| Asset | What it is |
| --- | --- |
| `rv-mailauth-X.Y.Z-windows-x64.zip` | Portable: `rv-mailauth.exe`, `rv-mailauth-gui.exe`, README, LICENSE, COMMERCIAL.md, NOTICE, CHANGELOG, `docs/`, `examples/` |
| `rv-mailauth-X.Y.Z-windows-x64-setup.exe` | Inno Setup installer, per-user |
| `SHA256SUMS` | SHA-256 of the zip, the installer and the SBOM (`sha256sum` format: `<hash>  ./<file>`) |
| `sbom.cdx.json` | CycloneDX software bill of materials (every Rust dependency and version) |

Put them in one folder, e.g. `C:\Rakvor\downloads\rv-mailauth-0.1.0\`.

## 2. Verify the download

```powershell
cd C:\Rakvor\downloads\rv-mailauth-0.1.0
Get-Content .\SHA256SUMS | ForEach-Object {
    $hash, $name = $_ -split '\s+', 2
    $name = $name.TrimStart('*').Replace('./', '')
    if (Test-Path $name) {
        $actual = (Get-FileHash -Algorithm SHA256 $name).Hash.ToLower()
        if ($actual -eq $hash) { "OK    $name" } else { "FAIL  $name  (got $actual)" }
    } else { "skip  $name (not downloaded)" }
}
```

```bash
sha256sum -c --ignore-missing SHA256SUMS      # Linux, or Git Bash on Windows
```

Every downloaded file must print `OK`. `SHA256SUMS` is produced by the same workflow and is not attested itself:
step 3 is the stronger check.

## 3. Verify build provenance

Each zip and installer carries a GitHub build-provenance attestation (`actions/attest-build-provenance`): a signed
statement that this exact file was built by the repository's release workflow from a given commit. On a machine
with internet access and the GitHub CLI:

```powershell
gh attestation verify .\rv-mailauth-0.1.0-windows-x64.zip --repo Panacota96/rv-mailauth
gh attestation verify .\rv-mailauth-0.1.0-windows-x64-setup.exe --repo Panacota96/rv-mailauth
```

The output names the workflow (`.github/workflows/release.yml`) and the source commit; record both. For an
air-gapped lab, verify on a connected machine and carry the verified files on write-protected media (the GitHub CLI
can also download the attestation bundle and trusted root for offline checks; see `gh attestation verify --help`).
`SHA256SUMS` and the SBOM are not attested.

## 4. Verify the Authenticode signature (signed releases)

The release workflow signs `rv-mailauth.exe`, `rv-mailauth-gui.exe` and the installer **only when a code-signing
certificate is configured** for the repository. Releases are signed with Rakvor's **internal** code-signing
certificate ("Rakvor Code Signing (internal)", issued by "Rakvor Internal Code Signing Root CA"). It is not a public
certificate: Windows trusts it only on machines where the Rakvor root is installed — Rakvor's own laptops, since the
tool is used locally and not distributed. Auditors and customers verify releases with steps 2–3 and can inspect the
signature with the root's fingerprint below.

Install the root once per Rakvor machine (PowerShell as the user who runs the tool; the file is
`packaging/signing/rakvor-code-signing-root.cer` in the repository):

```powershell
# Check the fingerprint first — it must be exactly:
#   SHA-256 DC9BA1A2FCD4F0633C5214B7CCEB25BED8F3F7D9EBAF111590250CBCAA83DF60
(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 .\rakvor-code-signing-root.cer).GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
Import-Certificate -FilePath .\rakvor-code-signing-root.cer -CertStoreLocation Cert:\CurrentUser\Root
```

Windows shows a confirmation dialog for the new root; accept it only if the fingerprint matched. Without the root,
`Get-AuthenticodeSignature` reports `UnknownError` (chain to an untrusted root) and SmartScreen may still warn on
first run. Check:

```powershell
Get-AuthenticodeSignature .\rv-mailauth-0.1.0-windows-x64-setup.exe |
    Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
# after extracting the zip:
Get-AuthenticodeSignature .\rv-mailauth.exe, .\rv-mailauth-gui.exe | Format-Table Status, Path
```

| Status | Meaning |
| --- | --- |
| `Valid` | Signed and intact; the signer must be "Rakvor Code Signing (internal)" |
| `UnknownError` | Signed, but the Rakvor root is not installed on this machine (install it as above) |
| `NotSigned` | The release was built without a signing certificate: rely on steps 2–3; Windows SmartScreen will warn |
| `HashMismatch` / other | Stop: the file was altered after signing |

With the Windows SDK, `signtool verify /pa /v rv-mailauth.exe` gives the full chain.

## 5. Install

### 5a. Portable zip

```powershell
# only after steps 2–4
Unblock-File .\rv-mailauth-0.1.0-windows-x64.zip
Expand-Archive .\rv-mailauth-0.1.0-windows-x64.zip -DestinationPath C:\Rakvor\tools\rv-mailauth-0.1.0
cd C:\Rakvor\tools\rv-mailauth-0.1.0
.\rv-mailauth.exe --version
```

Keep one folder per version so a past case can be re-run with the exact version recorded in its
`environment.json`. Optional, current session only: `$env:Path += ";C:\Rakvor\tools\rv-mailauth-0.1.0"`.

### 5b. Installer (per-user, no administrator)

Double-click `rv-mailauth-X.Y.Z-windows-x64-setup.exe` (English, Spanish or French wizard). It installs to
`%LOCALAPPDATA%\Programs\Rakvor\RV MailAuth\`, creates a *Rakvor* Start-menu group (app + documentation), and offers
two tasks: **Add the rv-mailauth command to PATH** (user PATH, checked on first install) and a desktop icon. Open a
**new** terminal afterwards for PATH to apply.

Unattended:

```powershell
.\rv-mailauth-0.1.0-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="addtopath"
```

The installer copies the executables, README, LICENSE, COMMERCIAL.md, NOTICE, CHANGELOG, `docs\`, the sample evidence
(`examples\sample\evidence\`) and the sample's public keys (`examples\sample\dkim-keys.txt`), not the sample
scripts, `expected_findings.json` or `expected_hashes.csv` (those are in the zip and the source tree).

### 5c. Native libraries

None. RV MailAuth is two self-contained executables: hashing, MIME parsing (mail-parser), DKIM/ARC verification
(mail-auth with its pure-Rust `rust-crypto` backend, not the C library aws-lc), the Outlook compound-file reader,
the Public Suffix List (a data file compiled in), the PDF writer, the RFC 3161 client and the CMS signer are
compiled in (pure Rust crates, listed in the SBOM), and the C runtime is linked statically (`.cargo/config.toml`).
There is no DLL to verify or to keep next to the executables.

## 6. First-run self-test and sample

```powershell
rv-mailauth --version
rv-mailauth self-test
```

`self-test` prints `PASS` for md5, sha1, sha256, sha512, sha3-256 and blake3 (known answers for `"abc"`), exit
code 0. It tests the hash implementations only. Then run the synthetic sample (16 email files, 19 items), which
exercises DKIM and ARC with the sample's public keys, the date, hop and BEC checks, `.msg` and mbox handling,
reports and the audit chain:

```powershell
# portable zip (script included): self-test, keys show, sample analysis, verify-log, findings per item vs
# expected_findings.json, hashes.csv vs expected_hashes.csv
.\examples\sample\run.ps1 -Bin .\rv-mailauth.exe

# installer (no script installed): run it by hand into a temporary folder
$app = "$env:LOCALAPPDATA\Programs\Rakvor\RV MailAuth"
$out = Join-Path $env:TEMP "rv-mailauth-check"
rv-mailauth analyze -i "$app\examples\sample\evidence" --hash sha256,md5 --out $out --progress none --no-timestamp `
  --dkim-keys "$app\examples\sample\dkim-keys.txt" --own-domain acme.example
$LASTEXITCODE                                  # 3: the sample holds tampered messages (expected_findings.json)
rv-mailauth verify-log (Get-ChildItem "$out\logs" | Select-Object -Last 1).FullName   # OK … chain intact
```

Expected summary: **19 items (16 files + 3 mbox messages), 0 errors, findings high 2, medium 13, low 7, info 10**,
exit code **3** — two messages whose body no longer matches its DKIM signature (`03-body-edited.eml` and message 2
of `12-mailbox.mbox`); the exact codes per item are in `examples\sample\expected_findings.json` and the table in
[examples/README.md](../examples/README.md). Without `--dkim-keys` the summary differs (signatures become
`DKIM_KEY_NOT_AVAILABLE`), so always pass the sample key file. The SHA-256 column of `hashes.csv` must equal
`examples\sample\expected_hashes.csv` (computed independently with Python), for example:

| File | Size | SHA-256 |
| --- | --: | --- |
| `01-clean-rsa.eml` | 1464 | `d774e6fb20d569075f2767ee4dd92136071f6c2fa81ce0979600069b89596f59` |
| `02-clean-ed25519.eml` | 1063 | `35736d319dd2c2b75b04a48253a5f39c4d3c2a3a65a7479b9f30bde0e1c42f1d` |

`run.ps1` / `run.sh` make both comparisons themselves: they compare every item's finding codes and status with
`expected_findings.json` (`findings and status match expected_findings.json (19 items)`), and size, SHA-256 and
MD5 of every file with `expected_hashes.csv` (`hashes.csv matches expected_hashes.csv (16 files: size, SHA-256,
MD5)`), and exit 3 on any difference. For the installer (no script installed), compare `$out\logs\<RUN-ID>\hashes.csv`
with the source tree's `expected_hashes.csv`, or run `python tests\verify_chain.py <log folder>` from the source
tree, which re-hashes every file of `hashes.csv` and every output the audit log records.

Keep the console output and the run folder as the record of this verification.

## 7. Offline and air-gapped use

Besides the optional release check ([Release check](#release-check)), the network is used in two places only: the
RFC 3161 timestamp request (one HTTP POST of a 32-byte hash to the TSA,
[src/core/src/trust.rs](../src/core/src/trust.rs)), and, only with `analyze --online` (GUI: *Fetch today's DNS
keys*), DNS TXT lookups of the missing DKIM keys `selector._domainkey.domain` through the system resolver, in the
main process ([src/core/src/dnsfetch.rs](../src/core/src/dnsfetch.rs)); the worker processes contain no network
code. `--online` is off by default, and each lookup reveals to the DNS which domains are examined. There is no
telemetry or licence check.

| To disable the timestamp | How |
| --- | --- |
| One CLI run | `--no-timestamp` |
| All CLI runs on this PC / session | `$env:RV_NO_TIMESTAMP = "1"` (or set it as a user environment variable) |
| GUI | untick **4. Trust → Trusted timestamp** before *Start review* |
| DKIM key lookups | never happen unless `--online` is given (GUI: *5. Options → Fetch today's DNS keys*) |

An offline run with the timestamp enabled still completes: it logs `timestamp_pending` and the statistics report
shows a warning. Later, on a machine that can reach the TSA, run `rv-mailauth timestamp <log folder>` (it
re-verifies the chain, then appends `timestamp_obtained`). To use an internal or qualified TSA, pass `--tsa-url`
(see [admissibility.md](admissibility.md#63-eidas--regulation-eu-9102014-as-amended-by-eu-20241183-time-stamps)). The timestamp is
eIDAS-qualified only if the TSA address is that of a qualified trust service provider (QTSP) on an EU trusted list;
the default address (DigiCert) is not one. The network
restriction is not enforced by the OS; on a connected workstation, a Windows Firewall outbound rule for
`rv-mailauth.exe` / `rv-mailauth-gui.exe` allowing only the TSA host enforces it.

## 8. Build from source for auditors

### Toolchain

| Item | Version |
| --- | --- |
| Rust | Pinned by [rust-toolchain.toml](../rust-toolchain.toml): **1.99.1** with rustfmt and clippy; `rustup` installs and selects it automatically inside the source tree. `Cargo.toml` declares `rust-version = "1.98"` (edition 2024) as the minimum, set by mail-parser 1.0 ([development.md](development.md#toolchain-pin)). To match a release exactly, use the compiler recorded in that release's `environment.json` → `tool.rustc` (e.g. `rustc 1.99.1 (58cf8f9c3 2026-10-13)`). |
| Windows linker | Visual Studio 2022 Build Tools, workload *Desktop development with C++* (MSVC + Windows SDK); target `x86_64-pc-windows-msvc`. Static CRT is set in `.cargo/config.toml`. |
| Linux | No system packages needed to build the CLI. |
| Optional | Python 3.12 with `blake3 jsonschema pyhanko dkimpy pynacl` for the independent verifiers, the DKIM oracle and the trust tests (`RV_TEST_PYTHON=python`). |

### Build

```powershell
git clone https://github.com/Panacota96/rv-mailauth.git
cd rv-mailauth
git checkout v0.1.0                       # the tag of the release under review
rustc --version                           # must print the pinned 1.99.1
cargo build --release --locked -p rv-mailauth-cli -p rv-mailauth-gui
.\target\release\rv-mailauth.exe self-test
.\examples\sample\run.ps1 -Bin .\target\release\rv-mailauth.exe
cargo test --workspace --locked            # unit + integration tests (trust tests skip without pyhanko, the DKIM oracle without dkimpy)
```

```bash
# Linux
cargo build --release --locked -p rv-mailauth-cli
target/release/rv-mailauth self-test && examples/sample/run.sh target/release/rv-mailauth
python3 tests/verify_chain.py examples/sample/out/logs/$(ls examples/sample/out/logs | tail -n 1)
# cross-profile: a case folder written by the forge's Python profile must verify with this build
python3 tests/golden/unpack.py tests/golden/case-by-python.zip.b64 /tmp/golden
target/release/rv-mailauth verify-case /tmp/golden/CASE-GOLDEN
```

`--locked` refuses to build if `Cargo.lock` would change, so the dependency set equals the one listed in
`environment.json` → `dependencies` and in `sbom.cdx.json`. The product version comes from `version.txt`; the
crate versions in `Cargo.toml` stay fixed, so a release never changes the lock file.

### Reproducing the release hashes

Be precise about what can and cannot match bit for bit in this version (gap G22):

| Artefact | Bit-identical to the release? | How to check |
| --- | --- | --- |
| `docs/`, `examples/` files | Yes (from git; LF line endings except `*.ps1`, `*.iss`) | `git ls-files` + `Get-FileHash` against the extracted zip |
| `rv-mailauth.exe`, `rv-mailauth-gui.exe` | **Not guaranteed**: paths are not remapped and the PE header carries link-time data. The compiler is the one pinned in `rust-toolchain.toml` (both workflows run `rustup toolchain install`, which reads that file; confirm with `environment.json` → `tool.rustc` of a release run) | Provenance attestation (step 3) binds the released binary to the workflow and commit; then compare behaviour (below) |
| zip, installer | No (archive timestamps) | Attestation (step 3) |

**Functional equivalence** — run the sample with the release binary and with your build, then compare the digests
and findings of every item:

```bash
python - "<release-out>/reports/<RUN-ID>" "<your-out>/reports/<RUN-ID>" <<'EOF'
import glob, json, sys
def load(run):
    out = {}
    for p in sorted(glob.glob(f"{run}/items/*/technical.json")):
        t = json.load(open(p, encoding="utf-8"))
        out[t["item"]["file_name"]] = (t["hashes"], t["item"]["detected_type"],
                                       [(f["code"], f["severity"], f["params"]) for f in t["findings"]])
    return out
a, b = load(sys.argv[1]), load(sys.argv[2])
print("identical findings and digests" if a == b else "DIFFERENT: " + ", ".join(k for k in a if a.get(k) != b.get(k)))
EOF
```

Run the sample with `--dkim-keys examples/sample/dkim-keys.txt --own-domain acme.example` on both sides.

## 9. Where things live

| What | Location |
| --- | --- |
| Program (installer) | `%LOCALAPPDATA%\Programs\Rakvor\RV MailAuth\` (`rv-mailauth.exe`, `rv-mailauth-gui.exe`, `docs\`, `examples\sample\evidence\`, `examples\sample\dkim-keys.txt`, `unins000.exe`) |
| Program (portable) | the folder you extracted |
| PATH entry (installer task) | user environment variable `Path` (`HKCU\Environment`) |
| Run outputs | `--out` (default `.\rakvor-out` **relative to the current folder**): `logs\<RUN-ID>\` (with `review.jsonl` once messages are opened in the viewer), `reports\<RUN-ID>\`. With `--case-dir`: `<CASE>\runs\rv-mailauth\<RUN-ID>\`. The GUI uses its *Output folder* field (or the case folder) |
| Case folder | wherever you create it with `--case-dir` (`case.json`, `case-log.jsonl`, `evidence\`, `runs\`) |
| GUI settings | not persisted: each start uses the defaults; every change made before a run is recorded in that run's audit log (`ui_*`) |
| Signing certificate | wherever you keep it; only its path, subject and SHA-256 fingerprint are logged, never the password |
| DKIM key files | wherever you keep them; `keys import` writes the key file you name and its own `logs\<RUN-ID>\` under `--out` |
| Local data, caches, temporary files | none (worker processes write only into the item folders of the run) |

## 10. Uninstall

- **Installer:** *Settings → Apps → Installed apps → RV MailAuth → Uninstall*, or run
  `"%LOCALAPPDATA%\Programs\Rakvor\RV MailAuth\unins000.exe"`. It removes the installed files and shortcuts. The user
  **PATH entry is not removed** in this version; remove it with:

  ```powershell
  $dir = "$env:LOCALAPPDATA\Programs\Rakvor\RV MailAuth"
  $p = [Environment]::GetEnvironmentVariable("Path", "User").Split(";") | Where-Object { $_ -and $_ -ne $dir }
  [Environment]::SetEnvironmentVariable("Path", ($p -join ";"), "User")
  ```

- **Portable:** delete the folder.
- **Kept on purpose** (both cases): run outputs and case folders (case material). Keep the release zip and
  `SHA256SUMS` of every version used in a case, so it can be re-run.

## 11. Installation troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| SmartScreen "Windows protected your PC" (unknown publisher) | SmartScreen judges a file by the **reputation** of a publicly trusted certificate; the internal Rakvor root is not one, so the warning appears even when the signature is `Valid` (and always when `NotSigned`). Only after steps 2–4 pass: *More info → Run anyway*, or remove the downloaded-file mark first with `Unblock-File .\<file>` (do this on the zip **before** extracting it). It goes away for good only with a public certificate (see `docs/release-process.md` §5). |
| `rv-mailauth` is not recognised | PATH task not selected, or the terminal was opened before installing: open a new terminal or use the full path. |
| `self-test` prints `FAIL` | Do not use this build for evidence; re-download and repeat steps 2–4. |
| Sample summary differs from step 6 | Wrong version or modified sample files; compare `environment.json` with the release notes and the sample digests with `expected_hashes.csv`. |
| GUI window blank or very slow on a VM | No GPU driver: software rendering is used; give the VM more CPU. |
| Building from source downloads another compiler | Expected: rustup installs the pinned 1.99.1 from `rust-toolchain.toml`. Offline, install it beforehand (`rustup toolchain install 1.99.1 --profile minimal`). |

## Release check

Is a newer release published? The tool can tell you; it never updates itself.

| | |
| --- | --- |
| When | The desktop app checks once at start-up, in the background (a banner with the release page appears only when a newer release exists). The CLI checks only with `rv-mailauth update-check` (`--json` for scripts; exit 0 = latest, 3 = newer release, 1 = could not check). No other command contacts the network for it. RV Hub checks every tool it lists. |
| What is sent | One HTTPS GET of `https://github.com/Panacota96/rv-mailauth/releases/latest` (the redirect is read, not followed) with `User-Agent: rv-mailauth/<version>` and no other header, cookie or parameter: nothing about the case, the evidence, the examiner or the machine. |
| What it does | It names the newer version and its release page. It never downloads or installs anything: download the release and verify it (`SHA256SUMS`, Authenticode chain to the Rakvor root) as in [Verify the download](#2-verify-the-download) before use. |
| Audit | The check is not part of a run and is not written to any audit log; a failed or slow check (offline, 5 s timeout) never blocks the tool. |
| Turn it off | `RV_NO_UPDATE_CHECK=1` (any value but empty or `0`), or the file `update-check-off` in `%APPDATA%\Rakvor` (RV Hub's setting writes it): off for every Rakvor tool on this PC. |
| Code | [src/core/src/update.rs](../src/core/src/update.rs) (shared, byte-identical, by every Rakvor tool) |
