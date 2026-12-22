# find_secrets

**Hardcoded Secrets & Endpoint Scanner for Mobile Apps**
Author: [Jordan Bonagura](https://www.linkedin.com/in/jordan-bonagura) | [Secure Ideas - Professionally Evil](https://www.secureideas.com) | Version: 0.4.1

Fast, low-noise triage of hardcoded secrets, tokens and endpoints in **APK**, **IPA** and native binaries.

`find_secrets.py` unpacks the app, extracts strings from the code, libraries, assets and plists, and ranks what it finds by signal instead of volume. A short text report, a grouped URL list, an optional JSON/SARIF report and an optional tabbed HTML report come out the other end.

> **v0.3.0 is a full port to Python.** The tool is now pure Python 3 standard library -
> no `pip install`, and (unlike the previous bash version) no `unzip`/`strings`/`binutils`
> either: `zipfile` and a byte-level regex replace them, and `plistlib` reads an IPA's
> `Info.plist` (XML or binary) natively instead of shelling out to `plutil`. Every
> detection rule, severity and output format is unchanged. The old bash version is kept
> in `legacy/find_secrets.sh` for reference but is no longer maintained.
>
> **v0.3.6 - v0.4.1 are a round of hardening driven by real-world scans**, tightening
> false positives/negatives found while running the tool against real mobile apps (see
> [Changelog](#changelog) below): wrapped/nested-zip and zip-of-zip handling, JS/font-bundle
> string-fusion fixes, a fix for pathologically huge "matches" coming from sourcemaps with
> escaped newlines, several minified-JS false-positive filters, and a new per-category Risk
> column with generic impact notes for every finding category.

> **For authorized security testing and research only.** Only scan apps you own or have written permission to assess.

## HTML Report Preview

![find_secrets HTML report preview](docs/report_preview.png)

> Actual screenshots of `-H report.html` output, run against a fictional app (top: "All Findings" tab; bottom: "By Group" tab). The full interactive report is in [`sample_report.html`](sample_report.html).

## Why

A grep for `password`, `token` and `secret` across an APK returns thousands of lines: UI labels, log messages, class names, SDK constants. When the list is that long, nobody reads it, and the real finding hides in the volume.

This script is built around one rule: **every false positive is a bug in the rules**. It requires a keyword, an assignment and a value that looks like a secret, trusts well-known token formats, decodes JWTs before judging them, validates hosts before listing them, and annotates ambiguous cases instead of hiding them.

It is a triage tool, not a verdict. It tells you where to look. Validation stays human: `openssl`, the provider's API, a real privilege test.

## Features

- **APK, IPA or any binary** as input, with the app's package or bundle ID detected when possible
- **Wrapped/nested-archive handling**: an IPA or APK mailed as a plain `.zip` (e.g. because a mail filter blocks `.ipa`/`.apk` attachments) is auto-unwrapped up to 3 layers deep before scanning, and macOS's `__MACOSX/._*` AppleDouble resource-fork entries are never mistaken for a second copy of the real package
- **Keyword + assignment + value** rule: the value must end the string and contain a digit or a symbol, so log lines and identifiers do not match. Several minified-JS false-positive shapes are filtered out of this rule specifically: bare property-access chains (`a.b.c`), lowercase path/route-like strings (`services/content.en-us.json`), Azure AD B2C policy names (`B2C_1A_...`), and `//`/`/* */` comment lines
- **Known token formats**: AWS, Google, Stripe, GitHub, Slack, JWT and `PRIVATE KEY` blocks
- **Google/Firebase API key triage**: a key found specifically inside a canonical `GoogleService-Info.plist` or `google-services.json` is downgraded to **low**, since these files are meant to ship client-side and are normally restricted by bundle/package ID in the Google Cloud Console; a Google API key hardcoded anywhere else (app JS, a manually-initialized SDK, etc.) stays **high**
- **JWT decoding**: shows `alg`, claim names, a short payload preview and expiry. Signed policy files with an `x5c` certificate chain are filed as low, tokens carrying a secret-like claim (`key`, `secret`, `password`...) as high. Very long tokens are sha256-fingerprinted and truncated for display
- **Private key triage**: separates mbedTLS/PolarSSL marker constants from real keys with a base64 body
- **Credentials embedded in URLs** (`user:pass@host`)
- **Valid HTTP/HTTPS hosts only**: `https://token` or `https://:%d` are discarded. Each URL appears once, with the files that contain it. URLs glued to following text by minifiers/bundlers (duplicated license-URL text, a bare host run straight into following prose with no separator) are trimmed back to the real URL instead of producing a garbled multi-hundred-character match
- **Pathologically huge "match" protection**: a sourcemap or whole source file embedded with escaped `\n` sequences instead of real newlines can otherwise turn a single keyword/token hit into a 600KB+ "line." Any candidate string over 2000 characters is windowed down to ~400 characters of context around the actual match, with a note explaining the truncation, so the real secret is still visible without flooding the report
- **Noise filters** for common third-party libraries, SDK internals, XML namespaces, captive-portal checks and license links (including common font-foundry/OFL-license hosts and Apple certificate-chain hosts)
- **Risk column**: every finding category now carries an impact note - a match-specific one where the tool can be precise (a decoded JWT's claims, a private-key marker, the Firebase-key rationale), and a generic category-level note otherwise (what an AWS key grants, why a cleartext endpoint matters, why an internal/non-prod host is worth a look, etc.). When a collapsed finding bundles several matches under one generic note, the identical sentence is shown once instead of once per line
- **HTML report** (`-H`) with severity counters, an attention panel, a tabbed view (**All Findings** / **By Group**), merged duplicates, a collapsible view per rule, the new Risk column and clickable links

## Requirements

**Python 3.8+. Standard library only** - no `pip install`, no `unzip`, no `strings`/`binutils`, no external binary of any kind. This is a deliberate improvement over the old bash version: `unzip` and `strings` are external binaries that are routinely missing on WSL, minimal containers and locked-down client boxes (this is exactly what prompted the Python rewrite), while `zipfile`, a byte-level regex and `plistlib` cover the same ground from Python's standard library.

Tested on Linux, WSL and macOS. Any system with `python3` on `PATH` works - no OS-specific setup.

## Quick start

```bash
git clone https://github.com/jbonagura/find_secrets.git
cd find_secrets

python3 find_secrets.py app.apk
python3 find_secrets.py -H report.html app.ipa
```

## Usage

```
python3 find_secrets.py [options] <file.apk | file.ipa | binary>
```

| Option | Description |
| --- | --- |
| `-o <file>` | Text report output file. **Opt-in since v0.3.6**: only written if you pass `-o` explicitly, or if none of `-H`/`-J`/`-S` was given (so a plain no-flags run still produces something); default name when opted in is `secrets_findings.txt` |
| `-u <file>` | Full URL list output file. Same opt-in rule as `-o`; default name `urls_found.txt` |
| `-H <file>` | Also write a tabbed HTML report (All Findings / By Group) |
| `-J <file>` | Also write a JSON report (one object per grouped finding, each with a `risk_notes` array aligned 1:1 with `matches`) |
| `-S <file>` | Also write a SARIF 2.1.0 report, for GitHub Code Scanning and other SARIF-aware tooling |
| `-f <level>` | Exit non-zero (`2`) if a finding at or above this severity exists: `critical`\|`high`\|`medium`\|`low`\|`any`. Without `-f`, the exit code is always `0`, even when findings are found (unchanged from before) |
| `-x <regex>` | Skip files whose path matches this extended regex, e.g. `-x 'VendorSDK\|Frameworks/Realm'` |
| `-a` | Disable the noise filters and scan third-party libs and SDKs too |
| `-h` | Show help |

Examples:

```bash
python3 find_secrets.py app.apk
python3 find_secrets.py -o report.txt -u urls.txt app.ipa
python3 find_secrets.py -H report.html app.apk
python3 find_secrets.py -J report.json -S report.sarif app.apk
python3 find_secrets.py -f high app-release.apk   # exit 2 if a high/critical finding exists
python3 find_secrets.py -x 'VendorSDK|Frameworks/Realm' -H report.html app.ipa
python3 find_secrets.py -a libnative.so
```

## Input handling

The input doesn't have to be a bare `.apk`/`.ipa`. Content is sniffed first (a `Payload/*.app/` entry means IPA, an `AndroidManifest.xml` means APK), extension second, so a renamed or `.zip`-wrapped file is still detected correctly. If a file is a zip whose only real member is a single `.ipa`/`.apk` (common when a mail filter blocks those extensions and the sender just zips the already-built package), it is automatically unwrapped - up to 3 layers deep - before scanning. macOS's `__MACOSX/._*` AppleDouble entries, which `Compress` and Archive Utility add alongside the real file when zipping, are recognized and ignored rather than being treated as a second candidate package.

## Report sections

| # | Section | What it catches |
| --- | --- | --- |
| 0 | Hits inside the app's own package | Secret-related keywords in the app's own code (only if the package name is detected) |
| 1 | Keyword + assignment + value | `api_key = "abc12345..."`, `"client_secret": "..."`, Android `<string name="..._key">` entries |
| 2 | Known token formats | AWS, Google, Stripe, GitHub, Slack, JWT, `PRIVATE KEY` (annotated) |
| 3 | URLs with embedded credentials | `https://user:pass@host/...` |
| 4 | Unique HTTP/HTTPS hosts | One line per host with URL and file counts. Full list in `urls_found.txt` |

## Severity (HTML report)

| Severity | Examples |
| --- | --- |
| **Critical** | Private key with a real base64 body, Stripe live key, GitHub token |
| **High** | AWS access key ID, Google API key (outside a canonical Firebase config file), Slack token, credentials in a URL, assignments named like `password`/`private_key`/`client_secret`, JWT carrying a secret-like claim |
| **Medium** | Other secret-like assignments, JWT, Stripe test key, inconclusive private key marker, cleartext HTTP endpoints, internal/private addresses, non-production hosts |
| **Low** | Hits in the app's own package, TLS-library key markers, signed JWS with an `x5c` chain, expired JWT, Google/Firebase API key found specifically inside `GoogleService-Info.plist` or `google-services.json` |

Severity comes from the rules in `Scanner.classify()` inside the script. Adjust it there if your threat model differs. Loopback addresses (`localhost`, `127.x`) are ignored on purpose, since hybrid apps routinely serve their own assets from `https://localhost/`.

## The Risk column

Every finding - in both the HTML report and the `risk_notes` field of the JSON report - now carries an impact note, not just a severity label. Two kinds of note exist:

- **Match-specific notes**, produced by actually looking at the match: a decoded JWT's claims and expiry, a private-key marker's confidence level, or why a given Google API key was (or wasn't) downgraded.
- **Category-level generic notes** (`CATEGORY_RISK_NOTES` in the script), used as a fallback whenever a category has no match-specific annotation mechanism - e.g. what a leaked AWS key, GitHub token, or Slack token actually grants, why a cleartext HTTP endpoint matters, or why a non-production/internal host is worth flagging in the report.

A match-specific note always wins over the generic one. When a collapsed finding (shown as `... x6` in the report) bundles several matches that all fell back to the exact same generic sentence, that sentence is shown once instead of being repeated once per line - a genuinely mixed set of notes (e.g. two different JWTs with different claims) is left untouched.

## Example output

Text report (excerpt):

```
### 1. Keyword + assignment + value (8+ chars) ###
[assets/config.json] "client_secret": "Demo-Secret-1234567",
[assets/config.json] api_key = "demo1234abcd5678"

### 2. Known token formats ###
[assets/config.json] -----BEGIN RSA PRIVATE KEY-----  <-- [WARNING: long base64 body after marker - may be a real key, extract and validate with openssl]
[assets/policies/policy_1.jws] eyJhbGciOiJSUzUxMiIs...[3387 chars]  <-- [JWT alg=RS512, x5c certificate chain: signed JWS (policy/config), not a credential]

### 4. Unique HTTP/HTTPS hosts (full URLs and files in urls_found.txt) ###
https://api.example.com  (2 URLs, 2 files)
http://staging.example.com  (1 URL, 2 files)
```

URL list (grouped by host, each URL once):

```
=== https://api.example.com ===
https://api.example.com/v1/login?client=android&lang=en
    - assets/config.json
    - res/xml/endpoints.txt
```

A full interactive report built from a fictional app is in [`sample_report.html`](sample_report.html). Download it and open it in a browser, or [preview it online](https://htmlpreview.github.io/?https://github.com/jbonagura/find_secrets/blob/main/sample_report.html).

## The HTML report

`-H report.html` produces a dark-themed, self-contained report with:

- A header with severity counters and an "attention panel" highlighting the highest-severity findings first.
- Two tabs: **All Findings** (every finding, one table, with Severity / Category / Origin file / Match / Risk columns) and **By Group** (the same findings broken out per section/category, matching the text report's structure, with a Risk column on section 2's token findings).
- Collapsible rows for findings that repeat across many files/ABIs (`... x6`), so one real finding doesn't look like six.
- Clickable links wherever a match is itself a URL.

## Tuning the noise

The filters are plain module-level constants near the top of the script, so tuning does not require touching the logic:

| Variable | Purpose |
| --- | --- |
| `EXCLUDE_LIBS_REGEX` | Well-known native libs and frameworks skipped by default |
| `NOISE_REGEX` | Third-party SDK package names filtered out of keyword/token hits |
| `URL_NOISE` | XML namespaces, license and schema URLs hidden from the URL list |
| `BENIGN_HTTP_HOSTS` | Cleartext hosts that do not raise an alert (captive-portal checks, library project pages, font-foundry/OFL-license hosts, Apple certificate-chain hosts) |
| `SECRET_NAMES` | Keyword list used by the assignment rule |
| `CATEGORY_RISK_NOTES` | The generic, per-category Risk-column text used when a match has no more specific annotation |

For one-off cases, `-x` is faster than editing the script.

## Using it in CI

By default the exit code is always `0`, even when the scan finds something — this keeps a plain, no-flags run safe to script around. Use `-f <level>` to make the exit code reflect severity instead:

```bash
python3 find_secrets.py -o report.txt -u urls.txt -S report.sarif -f high app-release.apk
```

This fails the build (exit code `2`) only when a `high` or `critical` finding exists, while still writing the usual reports. `-f critical`, `-f medium`, `-f low` and `-f any` (equivalent to `low`, since it is the least severe tier) are also accepted, so a pipeline can gate on whatever bar fits its risk tolerance.

Since v0.3.0 is pure standard-library Python, CI needs nothing beyond a `python3` interpreter on the runner - no `apt install unzip binutils` step, no extra `pip install`.

For GitHub Actions / GitHub Code Scanning, the SARIF output (`-S`) uploads directly:

```yaml
- name: Scan APK for hardcoded secrets
  run: python3 find_secrets.py -S report.sarif -f high app-release.apk
  continue-on-error: true   # let the SARIF upload run even if -f fails the step

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: report.sarif
```

`-J` writes the same findings as plain JSON, for any other pipeline that would rather parse a flat findings list than SARIF or the text report. Each JSON finding's `risk_notes` array is the same length as its `matches` array (see [The Risk column](#the-risk-column)).

## Limitations

- **String-level only.** It does not decompile, follow data flow or run the app. A key assembled at runtime from fragments will walk past it.
- **Letters-only values are skipped** by the assignment rule, because they are almost always identifiers or log text. A long all-letters passphrase can slip through.
- **In `.dex` files, string constants are usually separate strings**, so the assignment rule hits more often in JSON, XML, plist and JS. Real secrets in bytecode depend on the known token formats.
- **The minified-JS false-positive filters are deliberately conservative.** The property-access-chain filter requires at least one dot, so a single-segment identifier (e.g. `DomRendererFactory2`) is not filtered and can still show up as a "Secret-like assignment." The path-like filter only matches an all-lowercase string, so a mixed-case path (e.g. one containing a camelCase segment) is not filtered either. Both tradeoffs are intentional: a missed false positive is noise; a wrongly-filtered real secret (which both regexes were tuned against, including a real AWS-style secret containing `/`) is a false negative, and that's the worse failure mode.
- **Severity is a heuristic.** A JWT with a `key` claim may be a public SDK identifier, and a "private key marker" may be a library constant. Always validate the finding.
- **The Risk column's generic notes are category-level, not finding-level.** They describe what that class of finding generally means, not whether this specific instance is exploitable - that judgment is still on you.
- Tools like [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) cover far more (manifest review, crypto, dynamic analysis). This script is a quick first pass that runs locally with no server and no upload, and it complements them.

## Handling the reports

Reports contain the matched strings, which means they can contain **real secrets** if the scan finds any. Treat them as sensitive and never commit a report from a real app. This repository ignores them by default (see [`.gitignore`](.gitignore)):

```
secrets_findings.txt
urls_found.txt
report*.txt
*.html
!sample_report.html
*.apk
*.ipa
```

## Changelog

- **0.4.1** - Deduped the generic Risk-column note across a collapsed finding's repeated matches (shown once instead of once per line).
- **0.4.0** - Added the Risk column: match-specific notes where one already existed (JWT, private key, Firebase key), plus new `CATEGORY_RISK_NOTES` generic fallbacks for every other category (AWS/GitHub/Slack/Stripe tokens, credentials-in-URL, internal/private address, non-production host, cleartext HTTP endpoint, generic secret-like assignment, generic token pattern), in both the HTML report and the JSON `risk_notes` field.
- **0.3.10** - Added false-positive filters for minified-JS "Secret-like assignment" noise: bare property-access chains, lowercase path/route-like strings, Azure AD B2C policy names, and comment lines.
- **0.3.9** - Added protection against pathologically huge "match" strings (sourcemaps/whole files embedded with escaped `\n` instead of real newlines), windowing them down to the context around the actual token.
- **0.3.8** - Added cleanup for JS/font-bundle string-fusion in URLs (a duplicated/glued-together URL, or a bare host glued directly to following prose with no separator).
- **0.3.7** - Tightened `URL_FIND_RE`'s stop-character class and added a length cap, to stop template-literal/compiled-bytecode fusion from producing huge garbled URL matches in the first place.
- **0.3.6** - Google/Firebase API key downgrade (low severity) when found specifically inside a canonical `GoogleService-Info.plist` or `google-services.json`; added font-foundry/OFL-license hosts and Apple certificate-chain hosts to `BENIGN_HTTP_HOSTS`; made `-o`/`-u` opt-in instead of always-on; added the tabbed HTML UI (All Findings / By Group); added wrapped/nested-zip auto-unwrapping and `__MACOSX`/AppleDouble metadata-entry handling.
- **0.3.0** - Full port to Python (see note at the top of this file).

## Disclaimer

This tool is provided for authorized security testing, research and education. You are responsible for complying with the law and with the terms of your engagement. The authors accept no liability for misuse.

## License

Released under the MIT License. See [LICENSE](LICENSE).

## Author

Jordan Bonagura, [Secure Ideas - Professionally Evil](https://www.secureideas.com)
