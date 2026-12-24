# find_secrets

**Hardcoded Secrets & Endpoint Scanner for Mobile Apps**
Author: [Jordan Bonagura](https://www.linkedin.com/in/jordan-bonagura) | [Secure Ideas - Professionally Evil](https://www.secureideas.com) | Version: 0.4.11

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
| `-V` | Attempt live validation of found credentials without asking first (see [Live credential validation](#live-credential-validation) below) |
| `--no-validate` | Never attempt live validation and never ask about it |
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
python3 find_secrets.py -H report.html -V app.apk   # also attempt live credential validation
```

## Live credential validation

For a credential whose format is well-defined enough to call its issuing service - a GitHub token, a Slack token, a Stripe secret key, a Google API key, an AWS access key paired with a secret key found nearby in the same file, or a JWT - `find_secrets.py` can make **one minimal, read-only API call (or, for a JWT, a signature check) per unique credential** to tell "still live" apart from "already revoked/rotated". That's usually the single biggest thing separating an actionable finding from a dead one.

A JWT is checked differently from the others: instead of calling a fixed provider endpoint, it decodes the token's `iss` claim, discovers that issuer's public JWKS (via the standard OIDC discovery document that Auth0 and AWS Cognito both publish, or Firebase's fixed JWKS URL), and verifies the token's own RS256 signature against it - entirely with the standard library (no `cryptography`/`pyjwt` package; the RSA PKCS#1 v1.5 verification is hand-written with `hashlib`/`pow()`, the same "no dependency" approach used for AWS SigV4 below). This tells apart "well-formed JWT" from "actually signed by a real, currently-reachable issuer". Other signing algorithms (HS256, ES256, ...) are reported as `unknown` rather than skipped silently. A collapsed row representing several JWTs (see [Report sections](#report-sections)) is validated one token at a time and summarized, e.g. `3 JWTs: 2 live, 1 unknown`.

This is **never automatic**. It makes real network calls (to the issuing service for GitHub/Slack/Stripe/Google/AWS, or to the issuer's own JWKS endpoint for a JWT) using the exact credential found, which can count against that account's own rate limits/quotas and show up in its own audit/access logs. Only run it against systems or accounts you are authorized to test.

- With neither `-V` nor `--no-validate`, and at least one validatable credential was found, you're asked interactively, with a short risk/authorization notice, before anything is checked. This is automatically skipped (no prompt, no network calls) when stdin isn't a terminal - a CI run or a piped/redirected invocation never blocks waiting for an answer.
- `-V` skips the prompt and validates immediately.
- `--no-validate` skips validation entirely and never asks.

Results land as a `Validity` column in the HTML report's "All Findings" table and a `validity` field per finding in the JSON/SARIF reports - `live`, `revoked/invalid`, or `unknown (...)` with a short reason (network error, HTTP status; for AWS, no paired secret key found nearby in the same file, since only the access key ID has a fixed, matchable shape; for a JWT, an unsupported signing algorithm or an issuer with no discoverable JWKS). The plain-text report and the HTML report's "By Group" tab do not carry this column.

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

Live credential validation (`-V`, see [Live credential validation](#live-credential-validation)) already auto-skips with no prompt when stdin isn't a terminal, so a CI run is safe by default even without `--no-validate`; pass `--no-validate` explicitly if you'd rather silence its one-line skip notice too.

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

- **0.4.11** - Detection and live validation added for four more providers commonly seen in mobile apps: Twilio (Account SID `AC...`, paired with a nearby Auth Token found the same way AWS's secret key is - best-effort proximity search for a 32-char hex value near an `auth_token`-looking variable name), SendGrid (`SG.xxx.xxx` API key - a successful check also surfaces the key's granted scopes, same idea as the GitHub `X-OAuth-Scopes` enrichment in 0.4.10), Mailgun (classic `key-xxxxxxxx...` API key; checked against the US-region API only - an EU-region-only key will show as `revoked/invalid` here even if it's live on Mailgun's EU endpoint), and Mapbox (`pk.`/`sk.` tokens - secret tokens are flagged `high`, public tokens `low` since they're meant to ship client-side, same reasoning as a Firebase/Google client config key). Algolia was considered but not added: its API keys have no fixed, distinguishing format (a bare 32-character alphanumeric string), so they can't be reliably detected the same way as the others without a much higher false-positive rate - they still show up generically under "Secret-like assignment" when a nearby variable name is suggestive (e.g. `algolia_api_key`), just without a dedicated category or live validation.
- **0.4.10** - GitHub token live validation now also surfaces the token's granted OAuth scopes (from the `X-OAuth-Scopes` response header on a successful check), e.g. `live (scopes: repo, read:org)`, instead of a bare `live`/`revoked/invalid`. A classic PAT with no scopes at all, or a fine-grained PAT / GitHub App installation token (neither of which set this header), is reported as `live (no scopes header - fine-grained PAT or GitHub App token)` rather than being mistaken for an error. Internally, `_http_check()` now also returns the response headers so other validators can read headers the same way in the future.
- **0.4.9** - Fixes a bug in JWT live validation (introduced in 0.4.8) that caused some real, well-formed RS256 JWTs to incorrectly report `unknown (could not decode header/payload)` instead of being validated. The bug: a long JWT's displayed line carries a truncated preview (`<60-char prefix>...[N chars, sha256:FP]`), and the JWT-matching regex used during validation could accidentally match across the truncation's `...` ellipsis - treating part of that truncated preview itself as if it were a complete 3-part token, instead of recovering the real, full token (which was already being kept, reachable by that same fingerprint, for exactly this purpose). Validation now always recovers the full token by its fingerprint first whenever a truncated preview is present, before ever attempting an inline regex match. Confirmed against two real-world JWTs from an actual scan that were misreported this way before the fix.
- **0.4.8** - Live credential validation (`-V`) now covers JWT findings ("JWT", "JWT (expired)", "JWT carrying a secret-like claim"): the token's `iss` claim is used to discover its issuer's public JWKS (standard OIDC discovery, or Firebase's fixed JWKS URL), and its RS256 signature is verified against it - entirely with the standard library, no `cryptography`/`pyjwt` dependency (hand-written RSA PKCS#1 v1.5 verification with `hashlib`/`pow()`, unit-tested against an OpenSSL-signed real RSA key pair and a local JWKS/discovery server). A collapsed row with several JWTs is validated token-by-token and summarized (e.g. "3 JWTs: 2 live, 1 unknown"). Other algorithms (HS256, ES256, ...) report `unknown` rather than being silently skipped. Also fixes a latent cap: the stdlib HTTP helper used by all validators capped every response body at 2000 bytes, fine for the other providers' tiny replies but tight for a JWKS document with several rotation keys - raised to 20KB/64KB for the discovery document/JWKS fetch specifically.
- **0.4.7** - Two noise fixes found during a real scan: (1) URL extraction now filters standard XMP/IPTC/Dublin-Core metadata namespace-declaration URLs (e.g. `purl.org/dc/elements`, `ns.adobe.com`/the real-world typo `ns.abobe.com`, `ns.useplus.org`, `iptc.org/std/Iptc4xmp*`, `www.extensis.com/meta/FontSense`) that image-editing and font-embedding tools write as fixed boilerplate into every JPEG/TTF they produce - these aren't endpoints the app talks to and were showing up as "Cleartext HTTP endpoint" noise; (2) the "JWT" category (plain, non-expired, no secret-like claim) now collapses same-severity findings into one row the same way "Cleartext HTTP endpoint"/host categories already do, so near-identical JWTs that differ only in a volatile claim (e.g. a timestamp a few seconds apart, from the same token-issuing flow observed repeatedly) show as one row with a count instead of N separate rows - every individual decoded claims/payload line is still shown, just stacked in one cell. "JWT (expired)" and "JWT carrying a secret-like claim" are unaffected and remain their own rows.
- **0.4.6** - Fixed the new Validity column's CSS: it used `white-space:nowrap` (copied from the short, fixed-text Severity badge), which forced a long validity message (e.g. "unknown (no paired secret key found nearby)") onto one unbroken line and overflowed the column instead of wrapping like every other cell.
- **0.4.5** - Three false-positive/noise fixes found during a real scan: (1) section 0 ("hits inside the app's own package") now runs the same noise filter as sections 1/2 - it previously had none, so a React Native/Metro internal error-serialization dump (`[Circular]`/`[Getter/Setter]`/`UnexpectedJSONParseError`/`formatValueCalls`) that happened to mention the app's own package name and a secret-sounding keyword was shown whole as a finding; (2) `assign_match()` no longer flags a string-interpolation placeholder (`$deviceToken`, `${deviceToken}`) as a secret-like value - a real secret is never a bare `$` followed by only an identifier; (3) `_detrim_fused_url()` gained a third case: when a recognized TLD (`.com`/`.org`/`.net`/`.info`/`.biz`/`.edu`/`.gov`) is glued directly to more letters with no separator at two or more points in the same URL (not just at a bare host, as the existing case already caught), it's cut at the first such point - a single such hit is left alone (too weak a signal on its own; it's how an ordinary word like "mycompany.com" can look), since a real URL's own TLD is reliably followed by `/`, `?`, `#` or the string's end, never a bare letter.
- **0.4.4** - Added opt-in live credential validation (`-V` / `--no-validate`): for GitHub, Slack, Stripe, Google API key and AWS access key findings, makes one minimal read-only API call per unique credential to tell "still live" from "already revoked/rotated", shown as a new Validity column/field in the HTML/JSON/SARIF reports. Off by default; asks interactively (with a risk/authorization notice) unless running non-interactively, where it silently skips.
- **0.4.3** - Added the missing Risk-column note for the "Keyword inside app package" category (section 0), closing the one category that had been left out of the 0.4.0 Risk-column rollout.
- **0.4.2** - Pylint cleanliness pass (now 10.00/10 with the included `.pylintrc`): removed unused variables and a dead code block, simplified two redundant parenthesized conditions, switched a dict-lookup loop to `.items()`, and documented the two intentionally-broad `except Exception` blocks.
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