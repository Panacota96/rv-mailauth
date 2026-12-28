# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Entries are generated from
[Conventional Commits](https://www.conventionalcommits.org/) by release-please and reviewed by a human.

## [0.4.1](https://github.com/Panacota96/rv-mailauth/compare/v0.4.0...v0.4.1) (2026-12-28)


### Bug Fixes

* check a case the same way in every tool ([#38](https://github.com/Panacota96/rv-mailauth/issues/38)) ([e2ae5fb](https://github.com/Panacota96/rv-mailauth/commit/e2ae5fbacf5154ff3f3d8543db2c8b95d7d0cd7b))
* **gui:** end the audit log when the window closes during a run ([#34](https://github.com/Panacota96/rv-mailauth/issues/34)) ([4c45578](https://github.com/Panacota96/rv-mailauth/commit/4c455781d72a9de71770453de9071980b7871793))
* keep the review log and registered paths on the named folder ([#45](https://github.com/Panacota96/rv-mailauth/issues/45)) ([907a93a](https://github.com/Panacota96/rv-mailauth/commit/907a93aff79cd8e39bf134813d75ee853fa264ce))
* name serious findings, keep results visible and protect evidence folders ([#37](https://github.com/Panacota96/rv-mailauth/issues/37)) ([a7e9f64](https://github.com/Panacota96/rv-mailauth/commit/a7e9f64487d53ea70df5907847e6fb729659eec2))

## [0.4.0](https://github.com/Panacota96/rv-mailauth/compare/v0.3.4...v0.4.0) (2026-12-23)


### Features

* **gui:** in-app How to use help (R-045) ([#29](https://github.com/Panacota96/rv-mailauth/issues/29)) ([b21b06c](https://github.com/Panacota96/rv-mailauth/commit/b21b06c149a0031cd98d0f8fa5e8bc40417a1978))


### Bug Fixes

* **gui:** never show a run under another case ([#33](https://github.com/Panacota96/rv-mailauth/issues/33)) ([7210241](https://github.com/Panacota96/rv-mailauth/commit/7210241409d13aac0ab34f1bdc96f0728c8c91c6))
* report dead workers, skipped links and files dropped during a run ([#32](https://github.com/Panacota96/rv-mailauth/issues/32)) ([cdec3df](https://github.com/Panacota96/rv-mailauth/commit/cdec3dfec9883fbde60b3e8d3db1db2c0f2bb079))

## [0.3.4](https://github.com/Panacota96/rv-mailauth/compare/v0.3.3...v0.3.4) (2026-12-15)


### Bug Fixes

* **core:** compare log paths case-insensitively on Windows (R-047) ([#28](https://github.com/Panacota96/rv-mailauth/issues/28)) ([445ca52](https://github.com/Panacota96/rv-mailauth/commit/445ca520a2b6299f54111ef4eb77f52a52243890))
* **gui:** open links in the browser ([#26](https://github.com/Panacota96/rv-mailauth/issues/26)) ([394ebda](https://github.com/Panacota96/rv-mailauth/commit/394ebdadd1ac310c5ed960bb30216e8c6c5c7934))

## [0.3.3](https://github.com/Panacota96/rv-mailauth/compare/v0.3.2...v0.3.3) (2026-12-08)


### Bug Fixes

* **deps:** bump curve25519-dalek to 5.1.0 for RUSTSEC-2026-0620 ([#20](https://github.com/Panacota96/rv-mailauth/issues/20)) ([590200d](https://github.com/Panacota96/rv-mailauth/commit/590200d0dc5653a11f368007986b9aa1e3be2219))
* **deps:** bump serde_json to 1.0.157 for RUSTSEC-2026-0649/0650 (R-036) ([#24](https://github.com/Panacota96/rv-mailauth/issues/24)) ([a7b4a5c](https://github.com/Panacota96/rv-mailauth/commit/a7b4a5c816f12d768078b76e754db9e5f915d914))
* **deps:** bump yanked pin-project-lite 0.2.17 to 0.2.19 (R-034) ([#23](https://github.com/Panacota96/rv-mailauth/issues/23)) ([ef08242](https://github.com/Panacota96/rv-mailauth/commit/ef08242ff32885cfa51f38d71bb7e9acb7f22b02))

## [0.3.2](https://github.com/Panacota96/rv-mailauth/compare/v0.3.1...v0.3.2) (2026-11-25)


### Bug Fixes

* **trust:** accept leap seconds only at 23:59:60; test imprint and nonce bounds ([#18](https://github.com/Panacota96/rv-mailauth/issues/18)) ([7c8358d](https://github.com/Panacota96/rv-mailauth/commit/7c8358df69dcd8ed50c260b1e1e4d3c916ce0012))
* **trust:** reject malformed timestamp times instead of panicking; require the nonce ([#16](https://github.com/Panacota96/rv-mailauth/issues/16)) ([b0e4d92](https://github.com/Panacota96/rv-mailauth/commit/b0e4d9268e1a7894c98cce27e3ad48ae6256b8e7))

## [0.3.1](https://github.com/Panacota96/rv-mailauth/compare/v0.3.0...v0.3.1) (2026-11-24)


### Performance Improvements

* **verify:** stream the audit log instead of holding every entry ([#13](https://github.com/Panacota96/rv-mailauth/issues/13)) ([1609fd7](https://github.com/Panacota96/rv-mailauth/commit/1609fd79b9ca007e486b4240e2aeea2cdbcd5474))

## [0.3.0](https://github.com/Panacota96/rv-mailauth/compare/v0.2.2...v0.3.0) (2026-11-21)


### Features

* **update:** check for a newer release (update-check, start-up banner) ([#11](https://github.com/Panacota96/rv-mailauth/issues/11)) ([9b826d4](https://github.com/Panacota96/rv-mailauth/commit/9b826d4374be23893b4a1f511e01cd787b7c2e5c))

## [0.2.2](https://github.com/Panacota96/rv-mailauth/compare/v0.2.1...v0.2.2) (2026-11-19)


### Bug Fixes

* **deps:** drop the unmaintained chrono dependency (RUSTSEC-2026-0543); every date written or read is golden-tested byte-identical ([37e4df7](https://github.com/Panacota96/rv-mailauth/commit/37e4df73f7932e4a057cf5696e5efbe23f7b4e6a))

## [0.2.1](https://github.com/Panacota96/rv-mailauth/compare/v0.2.0...v0.2.1) (2026-11-14)


### Bug Fixes

* **core:** late audit entries and redirected run folders cannot hide an edited output ([9539338](https://github.com/Panacota96/rv-mailauth/commit/953933800b667ca633e9ad3e2202f35164b43234))
* **core:** re-hash the outputs a run's audit log records in verify-log and verify-case ([51c089c](https://github.com/Panacota96/rv-mailauth/commit/51c089ce449b403a3dc1622fbc3ab3debc93941d))
* verify-log and verify-case re-hash the outputs the audit log records ([2e1c6f4](https://github.com/Panacota96/rv-mailauth/commit/2e1c6f4e8ccd7cfd1a66cd7fec4b937c9d74f118))

## [0.2.0](https://github.com/Panacota96/rv-mailauth/compare/v0.1.0...v0.2.0) (2026-11-12)


### Features

* RV MailAuth v0.1 — email authenticity signals (core, CLI, GUI, docs) ([#3](https://github.com/Panacota96/rv-mailauth/issues/3)) ([639abbb](https://github.com/Panacota96/rv-mailauth/commit/639abbb01a54dc13163af3468c1fca74cb49f534))

## [Unreleased]

### Added
- Project scaffolded with rakvor-tool-forge (rust profile) on 2026-11-11.
- Email analysis of `.eml`, Outlook `.msg` and `.mbox` (each mbox message a derived item citing the mbox digest,
  its number and byte offset): DKIM and ARC verified offline with examiner-supplied keys (`--dkim-keys`), optional
  audited `--online` key lookup flagged as weaker evidence, Received hops, dates and time zones, Message-ID,
  attachments with SHA-256 and embedded dates (`--extract-attachments`), BEC signals (lookalike domains with a
  pinned Public Suffix List, Reply-To / Return-Path, display-name spoofing, payment-details wording).
- `keys import` and `keys show`: DKIM key files from archived DNS records, with an audited import.
- One worker process per message with time and memory limits (`--isolation`, `--worker-timeout`,
  `--worker-memory-mb`); `--item-reports flagged`; size limits for messages and mboxes.
- Desktop app with a message viewer that checks `headers.json` and `dkim.json` against the audit log and records
  each viewing in a hash-chained `review.jsonl`.
- Documentation written from the code: theory (plain-language and expert parts), reports with the findings
  catalogue generated from the English catalogue, admissibility (draft pending a lawyer's review), usage, GUI,
  installation, development, architecture, case folder, HANDOFF and ADRs 0002–0004.

### Fixed
- `verify-log` verifies the run's `review.jsonl` (chain, link to the run's `run_finished`, entry count); an edited
  or misplaced review log fails. `verify-case` prints the review entries it verified.
- With `--item-reports flagged`, the statistics reports (HTML, PDF, JSON, every language) no longer link to item
  reports that were not written; they show the item's status and finding counts and say why.
- `headers.json` of an mbox message cites the mbox path and digests.
- The `--dkim-keys` help no longer says that every signature is unchecked without a key (a body-hash mismatch is
  found anyway); `keys import` names `--key-file` in its error; the installer ships the sample key file.
