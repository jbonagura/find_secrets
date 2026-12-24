#!/usr/bin/env python3
"""
find_secrets.py
Author: Jordan Bonagura
Secure Ideas - Professionally Evil

Fast, low-noise triage of hardcoded secrets, tokens and endpoints in APK,
IPA and native binaries. Unpacks the app, extracts strings from the code,
libraries, assets and plists, and ranks what it finds by signal instead
of volume.

Python 3 port of find_secrets.sh (v0.2.0). Uses ONLY the Python standard
library - no `pip install`, no `unzip`/`strings`/`binutils` required.
`zipfile` replaces `unzip`, a byte-regex replaces the external `strings`
binary, and `plistlib` replaces `plutil` (and reads both XML and binary
plists natively, which the old `plutil`/`strings` fallback could not do
reliably). This removes every external-binary dependency the bash version
had, rather than adding new ones.

Intended for authorized security testing and research only.
"""

import argparse
import base64
import datetime
import hashlib
import hmac
import html
import io
import json
import os
import plistlib
import re
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

SCRIPT_VERSION = "0.4.11"

AUTHOR = "Jordan Bonagura"
ORG = "Secure Ideas - Professionally Evil"
AUTHOR_URL = "https://www.linkedin.com/in/jordan-bonagura"
ORG_URL = "https://www.secureideas.com"
REPO_URL = "https://github.com/jbonagura/find_secrets"

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

UNIT_SEP = "\037"  # same separator used in the bash version's grouped findings


# ---------------------------------------------------------------------------
# Banner / usage
# ---------------------------------------------------------------------------

def print_banner(stream=sys.stderr):
    lines = [
        f"find_secrets  v{SCRIPT_VERSION}",
        "Hardcoded Secrets & Endpoint Scanner for Mobile Apps",
        "Jordan Bonagura",
        "Secure Ideas - Professionally Evil",
    ]
    maxlen = max(len(l) for l in lines)
    width = maxlen + 6
    top = "\u250c" + ("\u2500" * (width - 2)) + "\u2510"
    bot = "\u2514" + ("\u2500" * (width - 2)) + "\u2518"
    print(top, file=stream)
    for l in lines:
        pad = width - 2 - len(l)
        left = pad // 2
        right = pad - left
        print("\u2502" + (" " * left) + l + (" " * right) + "\u2502", file=stream)
    print(bot, file=stream)


USAGE_BODY = """find_secrets.py - hardcoded secrets scanner for mobile apps and binaries

USAGE
  python3 find_secrets.py [options] <file.apk | file.ipa | binary>

OPTIONS
  -o <file>   Report output file (default: secrets_findings.txt, but skipped
              unless you pass -o or none of -H/-J/-S is given)
  -u <file>   Full URL list output file (default: urls_found.txt, same rule)
  -H <file>   Also write an HTML report (dark theme, attention panel, clickable links)
  -J <file>   Also write a JSON report (one object per grouped finding)
  -S <file>   Also write a SARIF 2.1.0 report (GitHub Code Scanning, etc.)
  -f <level>  Exit non-zero (2) if a finding at or above this severity exists:
              critical | high | medium | low | any
              (default: do not fail the exit code on findings, like before)
  -x <regex>  Skip files whose path matches this extended regex
              (e.g. -x 'VendorSDK|Frameworks/Realm')
  -a          Disable noise filters (scan third-party libs/SDKs too)
  -V          Attempt live validation of found credentials (GitHub, Slack,
              Stripe, Google API key, AWS access key, Twilio, SendGrid,
              Mailgun, Mapbox) without asking first.
              Makes real network calls to the issuing service using the
              exact credential found - only use on in-scope, authorized
              engagements. With neither -V nor --no-validate, and a
              validatable credential was found, you are asked interactively
              (skipped automatically when not running in a terminal).
  --no-validate
              Never attempt live validation and never ask about it.
  -h          Show this help

EXAMPLES
  python3 find_secrets.py app.apk
  python3 find_secrets.py -o report.txt -u urls.txt app.ipa
  python3 find_secrets.py -H report.html app.apk
  python3 find_secrets.py -J report.json -S report.sarif -f high app-release.apk
  python3 find_secrets.py -a libnative.so
  python3 find_secrets.py -H report.html -V app.apk

REPORT SECTIONS
  0. Hits inside the app's own package (only if the package name is detected)
  1. Keyword + assignment + value  (e.g. api_key = "abc12345...")
  2. Known token formats (AWS, Google, Stripe, GitHub, Slack, JWT, PRIVATE KEY)
  3. URLs with embedded credentials (user:pass@host)
  4. Unique HTTP/HTTPS hosts (full URL list goes to the URLs file)

REQUIREMENTS
  Python 3.8+. Standard library only - no unzip/strings/binutils, no pip install.
"""


def usage(stream=sys.stdout):
    print_banner(stream)
    print("", file=stream)
    print(USAGE_BODY, file=stream)


# ---------------------------------------------------------------------------
# Filters / rules (ported 1:1 from find_secrets.sh; POSIX [[:space:]] -> \s)
# ---------------------------------------------------------------------------

EXCLUDE_LIBS_REGEX = (
    r"lib(c\+\+_shared|ssl|crypto|sqlite|sqlcipher|png|jpeg|webp|gif|yoga|hermes|jsc|v8|"
    r"fbjni|reactnativejni|flipper|barhopper|gpu|tensorflowlite|mlkit)\.so$|"
    r"^(GoogleMobileAds|FirebaseCore|FirebaseAnalytics|GoogleUtilities|FBLPromises|"
    r"GTMSessionFetcher|Realm|SDWebImage|Alamofire|Kingfisher|Lottie|SwiftyJSON)\.framework$"
)

NOISE_REGEX = (
    r"(Lkotlin|Lkotlinx|Landroidx|Landroid/support|Lcom/google/(android|firebase|gson|protobuf)|"
    r"Lokhttp3|Lokio|Lretrofit2|Lcom/squareup|Lio/reactivex|Lcom/facebook|Lorg/chromium|"
    r"Lcom/bumptech/glide|Lcom/airbnb/lottie|Lio/netty|Lio/grpc)/|"
    r"(^|[^a-zA-Z0-9_.])(kotlin|kotlinx|androidx|com\.google\.(android|firebase|gson|protobuf)|"
    r"okhttp3|okio|retrofit2|com\.squareup|io\.reactivex|com\.facebook|org\.chromium|"
    r"com\.bumptech\.glide|com\.airbnb\.lottie|io\.netty|io\.grpc)\.|"
    # A React Native / Metro bundler internal error-serialization dump
    # (Node's util.inspect "[Circular]"/"[Getter/Setter]" placeholders when
    # stringifying an object graph, or Metro's own JSON-parse-error
    # formatter) is debug noise, not app secret/endpoint data - it just
    # happens to often mention the app's own module/bundle path (which is
    # exactly section 0's trigger condition) and/or a secret-sounding
    # keyword somewhere inside the dumped object graph.
    r"\[Circular\]|\[Getter/Setter\]|UnexpectedJSONParseError|formatValueCalls"
)

MBEDTLS_NOISE = (
    r"TLS-EC(DHE?|DH)-(ECDSA|RSA|PSK)-WITH-|"
    r"Usage does not match the (extendedKeyUsage|nsCertType) extension|"
    r"The certificate (is signed with an unacceptable|has expired|has been revoked)"
)

URL_NOISE = (
    r"https?://(schemas\.android\.com|schemas\.xmlsoap\.org|www\.w3\.org|"
    r"www\.apache\.org/licenses|xmlpull\.org|java\.sun\.com|"
    r"www\.apple\.com/DTDs|apache\.org/xml|xml\.org/sax|"
    # Standard XMP/IPTC/Dublin-Core metadata namespace-declaration URLs that
    # image-editing and font-embedding tools write as fixed boilerplate into
    # every JPEG/TTF they produce (observed in a real scan: Dublin Core,
    # IPTC Core/Ext schemas, the PLUS licensing namespace, and Extensis
    # FontSense font-tracking metadata, alongside the Adobe XMP namespace
    # already filtered below). These are schema constants baked in by the
    # authoring tool, not endpoints the app itself talks to - they show up
    # in virtually any app that bundles a JPEG or custom font and add no
    # signal. ns\.a[bd]obe\.com also covers a well-known real-world typo
    # ("ns.abobe.com") that a certain XMP writer has shipped for years -
    # still the same fixed namespace string, not an app-specific host.
    r"purl\.org/dc/elements|iptc\.org/std/Iptc4xmp|ns\.useplus\.org|"
    r"ns\.a[bd]obe\.com|www\.extensis\.com/meta/FontSense)"
)

PLACEHOLDER = r"[=:>]\s*[\"']?(@string/|@\{|%[sd@]|\$\{|\{\{)"

# NOTE: the `token` alternative's prefix is bounded ({0,40}, not unbounded `*`).
# An unbounded `[a-z_]*token` tried via .search()/.finditer() against a long
# string that never matches "token" forces the regex engine to retry that
# prefix at every character position - O(n) work per position, O(n^2) total
# across the string. One real IPA string (hundreds of KB) can turn that into
# minutes of CPU. Real token identifiers (accessToken, refreshToken, ...) are
# never remotely 40+ chars, so bounding it changes no realistic match.
KEYWORDS = (
    r"secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|[a-z_]{0,40}token|bearer|"
    r"private[_-]?key|client[_-]?secret|aws[_-]?(access|secret)|firebase|db[_-]?(pass|password)|"
    r"encryption[_-]?key|signing[_-]?key|jwt|oauth|credential|webhook"
)

SECRET_NAMES = (
    r"secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|[a-z0-9_]{0,40}token|bearer|"
    r"private[_-]?key|client[_-]?secret|aws[_-]?(access|secret)[a-z_]*|db[_-]?pass(word)?|"
    r"encryption[_-]?key|signing[_-]?key|credential"
)
VALUE_CLASS = r"[A-Za-z0-9+/_=.@!#$%^&*~-]"
VALUE_CLASS_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_=.@!#$%^&*~-")
IDENTIFIER_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-")
HASVAL_RE = re.compile(r"[0-9+/=@#!$%^&*~]")  # "contains a digit or symbol" check

# Three more false-positive shapes real minified-JS scans turned up, none of
# which the plain "value isn't letters-only" check above catches because each
# one contains a digit or symbol somewhere, just not in a way that makes it a
# real secret value:
#   - a minifier-renamed local var used as the "value" via a dotted
#     property-access chain (`client_secret: _this51.options.clientSecret`,
#     `this.viewPassword = !this.viewPassword`) - requiring at least one dot
#     is deliberate: a real secret can also be a plain alphanumeric string
#     with no dots/underscores at all (a Google API key, a hex token, ...),
#     and we'd rather miss a bare single-word code reference like `token:
#     SomeDIToken2` than risk filtering out a real key that happens to look
#     "identifier-shaped";
#   - a value that's just a URL/route or content-key path
#     (`"ccaToken": "cca/token"`, `"pwd": "mobile/account/pwd/options/..."`) -
#     slash-separated path segments, not a credential;
#   - an Azure AD B2C custom policy name (`"ChangePassword":
#     "B2C_1A_MobileApp_Changepassword"`) - these follow a fixed "B2C_1A_"
#     naming convention and are passed as a policy identifier, not a secret,
#     however secret-sounding the JSON key next to them looks.
_JS_IDENTIFIER_CHAIN_RE = re.compile(r"^!?[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
# Lowercase-only is deliberate: a real base64/hex secret that happens to
# contain a "/" (very common in AWS secret access keys, e.g. the well-known
# "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") is mixed-case, while a route or
# content-key path ("cca/token", "mobile/account/pwd/options/multiple") is
# conventionally all lowercase - restricting the charset to lowercase keeps
# the path check from eating real secrets that merely contain a slash.
_PATH_LIKE_RE = re.compile(r"^[a-z0-9_.-]+(/[a-z0-9_.-]+)+$")
_B2C_POLICY_RE = re.compile(r"^B2C_1A_", re.IGNORECASE)
# A fourth false-positive shape: a function signature/call fragment where the
# "value" after the colon is actually a string-interpolation placeholder, not
# a literal - Dart/Kotlin `$deviceToken`/`${deviceToken}`, Swift/JS template
# syntax, etc. (`unregisterTokenForUser(deviceToken: $deviceToken)`). A real
# secret is never a bare "$" followed by nothing but an identifier.
_INTERPOLATION_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")

# NOTE: the bash version's ASSIGN_HASVAL and XML_HASVAL each had two adjacent,
# heavily-overlapping starred character classes (e.g. [A-Za-z_.-]*...VALUE_CLASS*,
# and [^<\s]*...[^<\s]* around a required middle char). That shape is a textbook
# catastrophic-backtracking (ReDoS) pattern: on a long, almost-but-not-quite
# matching string (long localized UI text, base64 blobs, etc. - exactly what a
# real IPA's hundreds of thousands of extracted strings contain), the regex
# engine can take exponential time trying every way to split the overlap before
# giving up. grep/awk's DFA-style engines mostly dodge this; Python's `re`
# (backtracking engine) does not. Rather than relying on a possessive-quantifier
# workaround (not available on Python < 3.11), section 1's "value must contain a
# digit/symbol, not just letters" check is implemented directly below in plain,
# linear-time Python (see assign_match()/xml_match()) instead of as a regex.
SECRET_NAME_RE = re.compile(SECRET_NAMES, re.IGNORECASE)
ASSIGN_OP_RE = re.compile(r"[\"']?\s*(=>|=|:)\s*[\"']?")
XML_NAME_RE = re.compile(rf'name="[a-z0-9_.]*(?:{SECRET_NAMES})[a-z0-9_.]*"', re.IGNORECASE)
XML_VALUE_RE = re.compile(r"[^<\s]{8,}(?=</)")


def assign_match(s: str) -> bool:
    """Keyword + assignment + 8+ char value whose value is not letters-only
    (ports ASSIGN_REGEX && ASSIGN_HASVAL without the ReDoS-prone regex)."""
    for m in SECRET_NAME_RE.finditer(s):
        rest = s[m.end():]
        op_m = ASSIGN_OP_RE.match(rest)
        if not op_m:
            continue
        value = rest[op_m.end():]
        trimmed = value.rstrip("\"';,)")
        if len(trimmed) < 8:
            continue
        if any(c not in VALUE_CLASS_CHARS for c in trimmed):
            continue
        if all(c in IDENTIFIER_CHARS for c in trimmed):
            continue  # letters/dot/dash/underscore only - not a real "value"
        if _JS_IDENTIFIER_CHAIN_RE.match(trimmed):
            continue  # bare identifier / property-access chain, not a literal
        if _PATH_LIKE_RE.match(trimmed):
            continue  # looks like a URL/route or content-key path
        if _B2C_POLICY_RE.match(trimmed):
            continue  # Azure AD B2C policy name, not a credential
        if _INTERPOLATION_RE.match(trimmed):
            continue  # string-interpolation placeholder ($var/${var}), not a literal
        return True
    return False


def xml_match(s: str) -> bool:
    """Android XML: name="...keyword..." ...>value</ , value 8+ chars with no
    whitespace, containing a digit/symbol (ports XML_REGEX && XML_HASVAL)."""
    for m in XML_NAME_RE.finditer(s):
        rest = s[m.end():]
        gt = rest.find(">")
        if gt == -1:
            continue
        after = rest[gt + 1:]
        vm = XML_VALUE_RE.match(after)
        if not vm:
            continue
        value = vm.group(0)
        if HASVAL_RE.search(value):
            return True
    return False

BENIGN_HTTP_HOSTS = (
    r"^(captive\.apple\.com|connectivitycheck\.(gstatic|android)\.com|clients3\.google\.com|"
    r"detectportal\.firefox\.com|www\.msftconnecttest\.com|www\.msftncsi\.com|"
    r"asm\.ow2\.(io|org)|bytebuddy\.net|www\.gnu\.org|opensource\.org|www\.eclipse\.org|"
    r"creativecommons\.org|www\.mozilla\.org|www\.slf4j\.org|www\.json\.org|"
    # Apple code-signing/cert-chain infrastructure (CRL/OCSP/intermediate-cert
    # fetch URLs) - these are embedded in every codesigned iOS binary as part
    # of the certificate chain, not something the app itself talks to, so
    # they're guaranteed noise on every single .ipa scanned.
    r"certs\.apple\.com|crl\.apple\.com|ocsp\.apple\.com|www\.apple\.com|"
    # Font-foundry/license attribution URLs bundled with every custom icon
    # font (OFL-licensed fonts are extremely common in React Native/Flutter
    # apps) - these are copyright/license text, not app behavior.
    r"fontawesome\.io|fontello\.com|fontforge\.sf\.net|scripts\.sil\.org|"
    r"www\.ascendercorp\.com|www\.type-together\.com|www\.fontisto\.com|"
    r"www\.unicode\.org|code\.google\.com)$"
)

BAD_TLD = {
    "java", "kt", "kts", "class", "xml", "json", "png", "jpg", "jpeg", "gif", "webp", "svg",
    "dex", "js", "css", "html", "htm", "txt", "properties", "plist", "smali", "cpp", "swift",
    "jar", "aar", "apk", "ipa", "gz", "bin", "dat", "log", "yml", "yaml", "ttf", "otf", "woff",
    "mp3", "mp4", "pdf",
}

TOKEN_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"sk_live_[0-9a-zA-Z]{24,}",
    r"sk_test_[0-9a-zA-Z]{24,}",
    r"ghp_[0-9a-zA-Z]{36}",
    r"github_pat_[0-9a-zA-Z_]{22,}",
    r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}",
    r"AC[a-f0-9]{32}",  # Twilio Account SID
    r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",  # SendGrid API key
    r"key-[a-f0-9]{32}",  # Mailgun API key (classic format; newer-format
    # Mailgun keys look like a generic hex/hyphen blob with no fixed prefix
    # and aren't covered here)
    r"(?:sk|pk)\.eyJ1[A-Za-z0-9._-]{60,}",  # Mapbox secret/public token - not
    # a true JWT (only two dot-separated segments, no signature algorithm
    # header), but its base64 payload reliably starts 'eyJ1' because it
    # always begins {"u":... (username claim)
]
JWT_TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(\.[A-Za-z0-9_-]*)?")
DUP_RE = re.compile(
    r"(AKIA|ASIA)[0-9A-Z]|AIza|sk_live_|sk_test_|ghp_|github_pat_|xox[baprs]-|eyJ|"
    r"AC[a-f0-9]{32}|SG\.[A-Za-z0-9_-]{22}\.|key-[a-f0-9]{32}|(?:sk|pk)\.eyJ1"
)
PRIVATE_KEY_RE = re.compile(r"BEGIN (RSA |EC |DSA )?PRIVATE KEY-----")
CREDS_IN_URL_RE = re.compile(r"https?://[^:/\s]+:[^@/\s]+@")
# Minified JS bundles (React Native's main.jsbundle, Hermes bytecode, Flutter
# snapshots) have no null-terminators between adjacent strings the way native
# binaries do, so a real URL can end up byte-adjacent to unrelated code with
# no separator at all - a URL ending in a template-literal backtick, or a URL
# immediately followed by another identifier/URL with nothing between them.
# Stop at a backtick too (common template-literal terminator the old pattern
# missed) and cap the match length: a run that long is almost certainly two+
# unrelated strings fused together, not one real URL.
URL_FIND_RE = re.compile(r"https?://[^\]\s\"<>)'`\\]{1,300}")
STRINGS_RE = re.compile(rb"[\x20-\x7e]{6,}")

# Font/license-text tables (.otf/.ttf) and other binary metadata blocks are a
# second, very common source of fused strings even when they're well under the
# 300-char cap above: an embedded URL has no null/space terminator before the
# next adjacent string, so a short URL ends up glued to a second copy of itself
# (observed repeatedly in real scans as "...pdfhttp://...pdfArrows") or to a
# trailing word of surrounding license prose with zero separator
# ("...type-together.comFor"). Two cheap, high-precision post-processing
# checks catch both without touching any normal URL:
_SECOND_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)
_BARE_HOST_RE = re.compile(r"^(https?)://([^/\s]+)$", re.IGNORECASE)
_TLD_GLUED_RE = re.compile(r"\.(com|org|net|io|edu|gov|co|info|biz|app|dev)([A-Z].*)$")
# Deliberately a narrower TLD list than _TLD_GLUED_RE above, and no "io"/"co"/
# "app"/"dev"/"me": those are short enough to collide with the start of
# ordinary English words ("coming", "application", "comfort", "community"),
# which would misfire on a real path/fragment that merely contains one of
# those words after a dot. "com"/"org"/"net"/etc. can still collide
# ("mycompany.com"), which is exactly why this is only used as a count-based
# signal below (a lone hit is too weak; two is not).
_MIDSTRING_TLD_GLUED_RE = re.compile(r"\.(com|org|net|info|biz|edu|gov)(?=[A-Za-z])")


def _detrim_fused_url(url: str) -> str:
    # Case A: a second "http(s)://" embedded later in the match is a clear sign
    # two adjacent strings (often the very same URL, duplicated) got fused with
    # no separator - cut at the second occurrence.
    seconds = list(_SECOND_SCHEME_RE.finditer(url))
    if len(seconds) > 1:
        url = url[: seconds[1].start()]
    # Case B: a match with NO path at all (just scheme+host-looking text) whose
    # "host" ends in a known TLD immediately followed by an uppercase letter
    # isn't a real domain continuation - it's prose/another token glued onto
    # the host with no separator. Cut right after the TLD.
    bm = _BARE_HOST_RE.match(url)
    if bm:
        tm = _TLD_GLUED_RE.search(bm.group(2))
        if tm:
            url = f"{bm.group(1)}://{bm.group(2)[: tm.start(2)]}"
            return url
    # Case C: the same "known TLD glued directly to more letters, no
    # separator" signal as Case B, but found deeper in the URL - after a
    # path/fragment/query, not only in a bare host - e.g. a localized string
    # table or unrelated identifier run on directly after a real URL with no
    # byte between them in the binary. A real URL's own TLD is reliably
    # followed by "/", "?", "#" or the end of the string, not a bare letter,
    # so a SINGLE hit here is usually that real host (harmless lone false
    # hit from a word like "mycompany.com" followed by "/..."). Requiring a
    # SECOND, separate hit is what tells "this is fused with something else"
    # apart from an ordinary word or domain, and is why only the first hit's
    # end is used as the cut point once two are confirmed.
    hits = list(_MIDSTRING_TLD_GLUED_RE.finditer(url))
    if len(hits) >= 2:
        url = url[: hits[0].end()]
    return url

_compiled = {
    "exclude_libs": re.compile(EXCLUDE_LIBS_REGEX),
    "noise": re.compile(NOISE_REGEX),
    "mbedtls": re.compile(MBEDTLS_NOISE),
    "url_noise": re.compile(URL_NOISE),
    "placeholder": re.compile(PLACEHOLDER, re.IGNORECASE),
    "keywords": re.compile(KEYWORDS, re.IGNORECASE),
    "benign_hosts": re.compile(BENIGN_HTTP_HOSTS),
    "token_any": re.compile("|".join(TOKEN_PATTERNS)),
    "pkg_line": re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$"),
    "nonprod_host": re.compile(
        r"(^|[.-])(stg|stage|staging|test|qa|uat|sandbox|internal|intranet|admin|preprod|beta|corp|lan)([.-]|$)|"
        # "dev" only counts as a non-prod signal when it's a subdomain/segment
        # (dev.example.com, api-dev.example.com) - NOT when it's the final
        # label, since ".dev" is itself a legitimate public gTLD (protobuf.dev,
        # web.dev, etc.) and flagging every ".dev" site as "internal" is noise.
        r"(^|[.-])dev[.-]|"
        r"\.(local|internal|corp|lan|intranet)$"
    ),
    "private_range": re.compile(r"^(10\.|192\.168\.|169\.254\.)"),
    "private_range_172": re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),
    "abi_prefix": re.compile(r"^lib/(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|mips64|mips)/"),
}

COLLAPSIBLE_CATS = {
    "Private key marker (TLS library constant)",
    # Same reasoning as the TLS-constant case: a native lib shipped per-ABI
    # (arm64-v8a/armeabi-v7a/x86/x86_64, or multiple .so copies) produces one
    # "inconclusive" marker per architecture build. Without collapsing, those
    # look like N distinct findings instead of 1 finding seen in N places -
    # the risk_note text embeds the per-arch path, which otherwise defeats
    # the usual "identical match line" dedup.
    "Private key marker (inconclusive)",
    "Signed JWS with certificate chain (not a credential)",
    "Cleartext HTTP endpoint",
    "Internal/private address",
    "Non-production or internal-looking host",
    # A real scan turned up 6 JWTs that were structurally identical (same
    # alg, same claim names, same embedded auth URL) and differed only in a
    # "createTime"-style timestamp claim a few seconds apart - clearly one
    # token-issuing flow observed repeatedly during a session/build, not 6
    # distinct findings. Collapsing "JWT" the same way as the URL/host
    # categories above merges same-severity JWTs into one row (still showing
    # every individual decoded claims/payload line, just stacked in one
    # cell instead of N separate rows) without losing any detail. Only the
    # plain "JWT" category collapses - "JWT (expired)" and "JWT carrying a
    # secret-like claim" are distinct, more actionable categories and stay
    # as their own rows.
    "JWT",
}


def apply_all_flag(args_all):
    """-a disables noise filters, same as the bash version."""
    if args_all:
        _compiled["exclude_libs"] = re.compile(r"(?!x)x")  # never matches
        _compiled["noise"] = re.compile(r"(?!x)x")
        _compiled["url_noise"] = re.compile(r"(?!x)x")


def normalize_origin(origin: str) -> str:
    return _compiled["abi_prefix"].sub("lib/*/", origin)


# ---------------------------------------------------------------------------
# JWT helpers
# ---------------------------------------------------------------------------

def b64url_decode(s: str) -> str:
    s = s.replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad == 2:
        s += "=="
    elif pad == 3:
        s += "="
    try:
        return base64.b64decode(s, validate=False).decode("utf-8", "replace")
    except Exception:  # pylint: disable=broad-exception-caught
        # Arbitrary bytes extracted from a real app can raise almost anything
        # here (binascii.Error, ValueError, ...); any of them just means "not
        # a JWT segment", so treat them all alike rather than crash mid-scan.
        return ""


_HUGE_CANDIDATE_CHARS = 2000  # a genuine keyword/token line is never this long


def _bound_huge_candidate(s: str, pat: "re.Pattern") -> str:
    """Window a pathologically long candidate string down to the context
    around its actual token match.

    Some assets (a sourcemap, or a whole TS/HTML/JS file embedded as one
    escaped JSON string value) store every real newline as the two literal
    characters backslash+'n' rather than an actual newline byte. Both of
    those characters are printable ASCII, so the byte-level printable-run
    extraction (STRINGS_RE) never breaks on them and can pull in an entire
    multi-hundred-KB file as a single "string". If a known-token pattern
    (an API key, AWS key, etc.) happens to appear anywhere inside that blob,
    keeping the whole string as the finding's "match" text produces a
    multi-hundred-KB entry that's unusable in a report - seen for real
    against a hardcoded Google API key embedded inside ~660KB of Angular/
    Ionic source. Show a bounded window around the actual match instead.
    """
    if len(s) <= _HUGE_CANDIDATE_CHARS:
        return s
    m = pat.search(s)
    if not m:
        return f"{s[:_HUGE_CANDIDATE_CHARS]}...[truncated, {len(s)} chars total]"
    pad = 200
    start = max(0, m.start() - pad)
    end = min(len(s), m.end() + pad)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(s) else ""
    return (
        f"{prefix}{s[start:end]}{suffix}"
        f"  <-- [huge string ({len(s)} chars) truncated to the context around "
        "the match - likely a whole source/sourcemap file embedded with "
        "escaped newlines rather than a normal keyword/token line]"
    )


def annotate_jwt(line: str, now: int, fp_store: dict = None) -> str:
    m = JWT_TOKEN_RE.search(line)
    if not m:
        return line
    tok = m.group(0)
    parts = tok.split(".")
    hdr = b64url_decode(parts[0]) if len(parts) > 0 else ""
    pld = b64url_decode(parts[1]) if len(parts) > 1 else ""

    alg_m = re.search(r'"alg"\s*:\s*"([^"]*)"', hdr)
    alg = alg_m.group(1) if alg_m else "?"
    note = f"JWT alg={alg}"

    has_x5c = '"x5c"' in hdr
    if has_x5c:
        note += ", x5c certificate chain: signed JWS (policy/config), not a credential"

    claim_names = re.findall(r'"([A-Za-z0-9_:./-]+)"\s*:', pld)
    claims = sorted(set(claim_names))[:12]
    claims_joined = ",".join(claims)
    if claims_joined:
        note += f", claims: {claims_joined}"

    if not has_x5c:
        preview = re.sub(r"[\r\n\t]", "", pld)[:160]
        if preview:
            note += f", payload: {preview}"

    exp_m = re.search(r'"exp"\s*:\s*(\d+)', pld)
    if exp_m:
        exp = int(exp_m.group(1))
        note += ", EXPIRED" if exp < now else ", not expired"

    if len(tok) > 300:
        # Two distinct JWTs can share an identical alg + leading claims (so
        # the same first-60-chars prefix and even the same length), only
        # diverging later in the payload/signature - without a fingerprint,
        # the truncated preview makes them look like the same finding
        # duplicated, hiding that the decoded claim values actually differ
        # (see the per-token "claims"/"payload" note above, which IS unique).
        fp = hashlib.sha256(tok.encode("utf-8", "replace")).hexdigest()[:8]
        short = f"{tok[:60]}...[{len(tok)} chars, sha256:{fp}]"
        line = line.replace(tok, short, 1)
        if fp_store is not None:
            # Keeps the real token reachable (by this same fingerprint
            # already shown to the user) for later live-validation/JWKS
            # signature checks - the truncated preview above is for display
            # only and is not itself enough to verify a signature.
            fp_store[fp] = tok

    return f"{line}  <-- [{note}]"


# ---------------------------------------------------------------------------
# Package extraction
# ---------------------------------------------------------------------------

def strings_from_bytes(data: bytes):
    for m in STRINGS_RE.finditer(data):
        yield m.group(0).decode("ascii", "replace")


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}GB"


class Heartbeat:
    """Prints a reassuring 'still working' line to stderr every `interval`
    seconds while a block of code runs, so a long, silent phase (classifying
    hundreds of thousands of strings, rendering a big HTML report, ...) never
    looks like it hung. No-op if the phase finishes before the first tick."""

    def __init__(self, message: str, interval: float = 15.0):
        self.message = message
        self.interval = interval
        self._stop = threading.Event()
        self._thread = None

    def _run(self):
        start = time.monotonic()
        while not self._stop.wait(self.interval):
            elapsed = time.monotonic() - start
            print(f"[*] {self.message} (still working, {elapsed:.0f}s elapsed)...", file=sys.stderr, flush=True)

    def __enter__(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        return False


def _is_macos_metadata_entry(name: str) -> bool:
    """macOS's Archive Utility / Finder "Compress" routinely adds AppleDouble
    resource-fork entries (__MACOSX/._Foo.apk) alongside the real file when
    zipping. These end in the same extension as the real file and must not be
    counted as a second "candidate" member, or as real package content."""
    base = name.rsplit("/", 1)[-1]
    return name.startswith("__MACOSX/") or base.startswith("._")


def sniff_package_type(path: str):
    """Content first, extension second - see find_secrets.sh for the rationale
    (real IPAs/APKs are routinely renamed/wrapped as .zip). Returns
    (pkg_type, method) where method is "content" or "extension", so callers
    can report accurately instead of assuming content just because the
    extension fallback also happens to return "apk"/"ipa"."""
    names = None
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError) as e:
        print(
            f"[*] Could not read '{path}' as a zip archive ({type(e).__name__}: {e}); "
            "falling back to filename-based detection.",
            file=sys.stderr,
        )
        names = None

    if names is not None:
        real_names = [n for n in names if not _is_macos_metadata_entry(n)]
        if any(re.search(r"Payload/[^/]*\.app/", n) for n in real_names):
            return "ipa", "content"
        if any(re.search(r"AndroidManifest\.xml$", n) for n in real_names):
            return "apk", "content"

    # Filename fallback also covers the common "<name>.ipa.zip" / "<name>.apk.zip"
    # pattern (e.g. a mail filter that blocks .ipa/.apk attachments), not just the
    # bare extension - this matters most exactly when the zip-sniff above failed.
    lower = path.lower()
    if lower.endswith(".apk") or lower.endswith(".apk.zip"):
        return "apk", "extension"
    if lower.endswith(".ipa") or lower.endswith(".ipa.zip"):
        return "ipa", "extension"
    return "generic", "extension"


def resolve_effective_input(path: str, workdir: str, max_depth: int = 3) -> str:
    """Some IPAs/APKs arrive wrapped in an extra zip layer with no Payload/ or
    AndroidManifest.xml at the top level (e.g. a mail filter blocks .ipa/.apk
    attachments, so the sender just zips the already-built file as-is - the
    outer zip's only member is the real .ipa/.apk, not its unpacked contents).
    Unwrap up to `max_depth` such layers before content-sniffing/extracting."""
    current = path
    for _ in range(max_depth):
        try:
            with zipfile.ZipFile(current) as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError):
            return current
        real_names = [n for n in names if not _is_macos_metadata_entry(n)]
        if any(re.search(r"Payload/[^/]*\.app/", n) for n in real_names):
            return current
        if any(re.search(r"AndroidManifest\.xml$", n) for n in real_names):
            return current
        candidates = [n for n in real_names if n.lower().endswith(".ipa") or n.lower().endswith(".apk")]
        if len(candidates) != 1:
            return current
        inner_name = candidates[0]
        kind = "IPA" if inner_name.lower().endswith(".ipa") else "APK"
        print(
            f"[*] '{os.path.basename(current)}' is a zip wrapping a single {kind} "
            f"('{inner_name}') - unwrapping it before scanning...",
            file=sys.stderr,
        )
        out_path = os.path.join(workdir, f"unwrapped_{os.path.basename(inner_name)}")
        try:
            with zipfile.ZipFile(current) as zf, zf.open(inner_name) as src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
        except (zipfile.BadZipFile, OSError) as e:
            print(f"[!] Failed to unwrap '{inner_name}': {type(e).__name__}: {e}", file=sys.stderr)
            return current
        current = out_path
    return current


def extract_zip(path: str, dest: str) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            zf.extractall(dest)
        return True
    except (zipfile.BadZipFile, OSError) as e:
        print(
            f"[!] Failed to extract '{path}' as a zip archive: {type(e).__name__}: {e}",
            file=sys.stderr,
        )
        return False


def collect_apk_files(extract_dir: str):
    files = []
    for root, _dirs, filenames in os.walk(extract_dir):
        for fn in filenames:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, extract_dir).replace(os.sep, "/")
            is_match = (
                rel.endswith(".dex")
                or ("/lib/" in ("/" + rel) and rel.endswith(".so"))
                or ("/assets/" in ("/" + rel))
                or ("/res/" in ("/" + rel))
            )
            if not is_match:
                continue
            if _compiled["exclude_libs"].search("/" + rel):
                continue
            files.append(full)
    return files


def detect_apk_package(extract_dir: str):
    manifest = os.path.join(extract_dir, "AndroidManifest.xml")
    if not os.path.isfile(manifest):
        return ""
    try:
        data = Path(manifest).read_bytes()
    except OSError:
        return ""
    for s in strings_from_bytes(data):
        if _compiled["pkg_line"].match(s):
            return s
    return ""


def collect_ipa_files(extract_dir: str):
    payload_dir = os.path.join(extract_dir, "Payload")
    files = []
    if not os.path.isdir(payload_dir):
        return files
    for root, _dirs, filenames in os.walk(payload_dir):
        for fn in filenames:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, extract_dir).replace(os.sep, "/")
            in_app = ".app/" in (rel + "/") or ".app/" in rel
            is_plist = fn.endswith(".plist")
            if not (in_app or is_plist):
                continue
            if in_app and (fn.endswith(".png") or ".storyboardc" in fn or fn.endswith(".nib")):
                continue
            if _compiled["exclude_libs"].search("/" + rel + "/"):
                continue
            files.append(full)
    return files


def detect_ipa_package(extract_dir: str):
    payload_dir = os.path.join(extract_dir, "Payload")
    plist_path = None
    if os.path.isdir(payload_dir):
        for entry in sorted(os.listdir(payload_dir)):
            candidate = os.path.join(payload_dir, entry, "Info.plist")
            if os.path.isfile(candidate):
                plist_path = candidate
                break
    if not plist_path:
        return ""

    try:
        with open(plist_path, "rb") as f:
            plist = plistlib.load(f)
        bundle_id = plist.get("CFBundleIdentifier", "")
        if bundle_id:
            return bundle_id
    except Exception:  # pylint: disable=broad-exception-caught
        # A real IPA's Info.plist is sometimes malformed/truncated or in a
        # variant binary-plist flavor plistlib rejects; any such failure
        # should fall through to the regex fallback below, not crash the scan.
        pass

    # Fallback for a plist plistlib can't parse: scan for the key/string pair directly.
    try:
        data = Path(plist_path).read_bytes()
        m = re.search(rb"CFBundleIdentifier[^<]*</key>\s*<string>([^<]*)</string>", data)
        if m:
            return m.group(1).decode("utf-8", "replace").strip()
    except OSError:
        pass
    return ""


# ---------------------------------------------------------------------------
# Host validation (ported from the awk valid_host()/triple-building logic)
# ---------------------------------------------------------------------------

def valid_host(h: str) -> bool:
    if not h or len(h) > 253:
        return False
    if h == "localhost":
        return True
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
        parts = h.split(".")
        for p in parts:
            if len(p) > 3 or int(p) > 255:
                return False
        return True
    parts = h.split(".")
    if len(parts) < 2:
        return False
    for label in parts:
        if not 1 <= len(label) <= 63:
            return False
        if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", label):
            return False
    tld = parts[-1]
    if not re.match(r"^[a-z]+$", tld) or not 2 <= len(tld) <= 24:
        return False
    if tld in BAD_TLD:
        return False
    return True


def parse_url_to_triple(origin: str, url: str):
    """Returns (scheme_host, url, origin) if valid, else None (goes to invalid list)."""
    scheme_m = re.match(r"^https?://", url)
    if not scheme_m:
        return None
    scheme = scheme_m.group(0)
    r = url[len(scheme):]
    r = re.sub(r"^[^/@]*@", "", r, count=1)  # drop user:pass@
    r = re.sub(r"[/?#].*$", "", r)
    r = r.lower()

    if r.startswith("["):
        if not re.match(r"^\[[0-9a-f:.]+\]", r):
            return None
        host = re.sub(r"\].*$", "]", r)
        ok = True
    else:
        host = re.sub(r":.*$", "", r)
        host = re.sub(r"\.$", "", host)
        ok = valid_host(host)
        if ok and ":" in r:
            port = r.split(":", 1)[1]
            if not port.isdigit() or int(port) > 65535:
                ok = False

    if ok:
        return (scheme + host, url, origin)
    return None


# ---------------------------------------------------------------------------
# Core scan
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, args):
        self.args = args
        self.input = args.input
        self.effective_input = args.input  # may become an unwrapped inner .ipa/.apk; see extract()
        self.pkg = ""
        self.allstr = []  # list of (origin, text)
        self.sections = []  # list of (num, title, [(origin, text), ...])
        self.urls_tmp = []  # list of (origin, url) after noise filtering, unique+sorted
        self.triples = []  # sorted unique list of (host, url, origin)
        self.invalid_urls = set()
        self.findings = []  # list of (rank, sev, cat, origins_037, match_037)
        self.section_rows = []  # list of (sec, sev, cat, origin, match) deduped+sorted
        self.total = 0
        self.url_count = 0
        self.host_count = 0
        self.invalid_count = 0
        self._build_findings_done = False
        self.validity = {}  # {(cat, match): "live"/"revoked/invalid"/...}, filled by -V
        # A JWT over 300 chars gets its full token replaced in the displayed
        # match line by a short "tok[:60]...[N chars, sha256:FP]" preview (see
        # annotate_jwt()) so the report stays readable - but live validation
        # needs the actual full token to check its signature. This keeps the
        # real token available by its own fingerprint for exactly that later
        # step, without ever displaying it.
        self.jwt_full_by_fp = {}  # {sha256_fp_8hex: full_token}

    # -- extraction -----------------------------------------------------

    def extract(self, workdir: str):
        extract_dir = os.path.join(workdir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)
        effective_input = resolve_effective_input(self.input, workdir)
        self.effective_input = effective_input
        pkg_type, pkg_method = sniff_package_type(effective_input)
        files = []

        if pkg_type == "apk":
            print(f"[*] APK detected (by {pkg_method}), extracting...", file=sys.stderr)
            if extract_zip(effective_input, extract_dir):
                files = collect_apk_files(extract_dir)
                self.pkg = detect_apk_package(extract_dir)
        elif pkg_type == "ipa":
            print(f"[*] IPA detected (by {pkg_method}), extracting...", file=sys.stderr)
            if extract_zip(effective_input, extract_dir):
                files = collect_ipa_files(extract_dir)
                self.pkg = detect_ipa_package(extract_dir)
        else:
            print("[*] Generic file, treating it as a single binary", file=sys.stderr)
            files = [effective_input]

        if self.args.user_exclude:
            ux = re.compile(self.args.user_exclude)
            kept = []
            for f in files:
                rel = os.path.basename(effective_input) if f == effective_input else os.path.relpath(f, extract_dir).replace(os.sep, "/")
                if not ux.search(rel):
                    kept.append(f)
            files = kept

        if self.pkg:
            print(f"[*] Package/bundle detected: {self.pkg}", file=sys.stderr)

        if not files:
            print("[!] No relevant files found to scan.", file=sys.stderr)
            if effective_input != self.input:
                print(f"    (unwrapped/effective input used: {effective_input})", file=sys.stderr)
            if pkg_type in ("apk", "ipa"):
                print(
                    f"    (detected as {pkg_type} by {pkg_method}, but extraction + "
                    f"{'collect_apk_files' if pkg_type == 'apk' else 'collect_ipa_files'}() found nothing "
                    "- likely the zip's internal layout isn't what was expected)",
                    file=sys.stderr,
                )
            try:
                with zipfile.ZipFile(effective_input) as zf:
                    names = zf.namelist()
                print(f"    ({len(names)} entries inside '{os.path.basename(effective_input)}', first 20 shown):", file=sys.stderr)
                for n in names[:20]:
                    print(f"      {n}", file=sys.stderr)
                if len(names) > 20:
                    print(f"      ... and {len(names) - 20} more", file=sys.stderr)
            except (zipfile.BadZipFile, OSError):
                pass
            return False

        total_files = len(files)
        sizes = []
        for f in files:
            try:
                sizes.append(os.path.getsize(f))
            except OSError:
                sizes.append(0)
        print(
            f"[*] Extracting strings from {total_files} file(s) "
            f"({human_size(sum(sizes))} total)...",
            file=sys.stderr,
        )

        start_all = time.monotonic()
        for i, f in enumerate(files, 1):
            rel = os.path.basename(self.effective_input) if f == self.effective_input else os.path.relpath(f, extract_dir).replace(os.sep, "/")
            print(f"    [{i}/{total_files}] {rel} ({human_size(sizes[i - 1])})", file=sys.stderr, flush=True)
            t0 = time.monotonic()
            try:
                data = Path(f).read_bytes()
            except OSError:
                continue
            for s in strings_from_bytes(data):
                self.allstr.append((rel, s))
            elapsed = time.monotonic() - t0
            if elapsed > 3:
                print(f"        ({elapsed:.1f}s - large/slow file)", file=sys.stderr, flush=True)
        print(
            f"[*] String extraction done in {time.monotonic() - start_all:.1f}s "
            f"({len(self.allstr)} strings extracted)",
            file=sys.stderr,
        )
        return True

    # -- sections 0-3 -----------------------------------------------------

    def build_sections(self):
        # Section 0: hits inside the app's own package
        sec0 = []
        if self.pkg:
            pkg_smali = self.pkg.replace(".", "/")
            pkg_re = re.compile(re.escape(self.pkg) + "|" + re.escape(pkg_smali))
            seen = set()
            for origin, s in self.allstr:
                if pkg_re.search(s) and _compiled["keywords"].search(s):
                    if _compiled["noise"].search(s):
                        continue
                    line = f"[{origin}] {s}"
                    if line not in seen:
                        seen.add(line)
                        sec0.append((origin, s))
        sec0 = self._sort_unique(sec0)
        self.sections.append((0, f"0. Hits inside the app's own package ({self.pkg})" if self.pkg else "0.", sec0))
        if not self.pkg:
            self.sections[-1] = None  # placeholder removed below
            self.sections.pop()

        # Section 1: keyword + assignment + value
        sec1 = []
        seen = set()
        for origin, s in self.allstr:
            cond1 = assign_match(s)
            cond2 = xml_match(s)
            if not (cond1 or cond2):
                continue
            if _compiled["noise"].search(s):
                continue
            if _compiled["placeholder"].search(s):
                continue
            # A bundled third-party SDK's own JSDoc/comment block showing an
            # EXAMPLE API call (e.g. "* // ?token=abcdefg123456789") is
            # documentation, not a runtime secret - skip source comment lines.
            stripped = s.lstrip()
            if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
                continue
            line = f"[{origin}] {s}"
            if line not in seen:
                seen.add(line)
                sec1.append((origin, s))
        sec1 = self._sort_unique(sec1)
        self.sections.append((1, "1. Keyword + assignment + value (8+ chars)", sec1))

        # Section 2: known token formats + PRIVATE KEY (annotated)
        now = int(datetime.datetime.now().timestamp())
        sec2 = []
        seen = set()
        for origin, s in self.allstr:
            if _compiled["token_any"].search(s) and not _compiled["noise"].search(s):
                s = _bound_huge_candidate(s, _compiled["token_any"])
                annotated = annotate_jwt(s, now, self.jwt_full_by_fp)
                line = f"[{origin}] {annotated}"
                if line not in seen:
                    seen.add(line)
                    sec2.append((origin, annotated))

        for i, (origin, s) in enumerate(self.allstr):
            if PRIVATE_KEY_RE.search(s):
                ctx_lines = self.allstr[i:i + 16]
                ctx_text = "\n".join(f"[{o}] {t}" for o, t in ctx_lines)
                if _compiled["mbedtls"].search(ctx_text):
                    note = "likely mbedTLS/PolarSSL constant, not a real key - confirm manually"
                elif re.search(r"^\[.*\] *[A-Za-z0-9+/]{40,}", ctx_text, re.MULTILINE):
                    note = "WARNING: long base64 body after marker - may be a real key, extract and validate with openssl"
                else:
                    note = f"inconclusive, check manually: [{origin}]"
                annotated = f"{s}  <-- [{note}]"
                line = f"[{origin}] {annotated}"
                if line not in seen:
                    seen.add(line)
                    sec2.append((origin, annotated))
        sec2 = self._sort_unique(sec2)
        self.sections.append((2, "2. Known token formats", sec2))

        # Section 3: URLs with embedded credentials
        sec3 = []
        seen = set()
        for origin, s in self.allstr:
            if CREDS_IN_URL_RE.search(s):
                line = f"[{origin}] {s}"
                if line not in seen:
                    seen.add(line)
                    sec3.append((origin, s))
        sec3 = self._sort_unique(sec3)
        self.sections.append((3, "3. URLs with embedded credentials (user:pass@host)", sec3))

        self.total = sum(len(body) for num, _title, body in self.sections if num in (0, 1, 2, 3))

    @staticmethod
    def _sort_unique(items):
        """Sort by the composed '[origin] text' display line, like bash's `sort -u`."""
        pairs = {(f"[{o}] {t}"): (o, t) for o, t in items}
        return [pairs[k] for k in sorted(pairs.keys())]

    # -- section 4: URLs / hosts -----------------------------------------

    def build_urls(self):
        raw = []
        for origin, s in self.allstr:
            for m in URL_FIND_RE.finditer(s):
                url = m.group(0)
                url = _detrim_fused_url(url)
                url = re.sub(r"[.,;:]+$", "", url)
                if _compiled["url_noise"].search(url):
                    continue
                raw.append((origin, url))
        self.urls_tmp = sorted(set(raw))

        triples = set()
        invalid = set()
        for origin, url in self.urls_tmp:
            t = parse_url_to_triple(origin, url)
            if t:
                triples.add(t)
            else:
                invalid.add(url)
        self.triples = sorted(triples)
        self.invalid_urls = invalid
        self.invalid_count = len(invalid)
        self.url_count = len({(u) for _h, u, _o in self.triples})
        self.host_count = len({h for h, _u, _o in self.triples})

    def write_urls_file(self, path):
        lines = [
            f"# HTTP/HTTPS URLs found in: {self.input}",
            "# Grouped by host. Each URL appears once, with the files that contain it.",
            f"# Invalid/placeholder URLs discarded (e.g. https://token, https://:%d): {self.invalid_count}",
            "",
        ]
        cur_host = None
        cur_url = None
        for host, url, origin in self.triples:
            if host != cur_host:
                if cur_host is not None:
                    lines.append("")
                cur_host = host
                cur_url = None
                lines.append(f"=== {host} ===")
            if url != cur_url:
                cur_url = url
                lines.append(url)
            lines.append(f"    - {origin}")
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")

    def host_summary_lines(self):
        nu = {}
        nf = {}
        seen_u = set()
        seen_f = set()
        for host, url, origin in self.triples:
            if (host, url) not in seen_u:
                seen_u.add((host, url))
                nu[host] = nu.get(host, 0) + 1
            if (host, origin) not in seen_f:
                seen_f.add((host, origin))
                nf[host] = nf.get(host, 0) + 1
        lines = []
        for host in sorted(nu.keys()):
            u, f = nu[host], nf.get(host, 0)
            lines.append(f"{host}  ({u} URL{'' if u == 1 else 's'}, {f} file{'' if f == 1 else 's'})")
        return lines

    # -- findings classification ------------------------------------------

    def classify(self, sec, text):
        if sec == 0:
            return "low", "Keyword inside app package", False
        if sec == 1:
            dup = bool(DUP_RE.search(text))
            lm = text.lower()
            sev = "high" if re.search(
                r"(password|passwd|pwd|private[_-]?key|client[_-]?secret|aws[_-]?(access|secret))", lm
            ) else "medium"
            return sev, "Secret-like assignment", dup
        if sec == 2:
            m = text
            if "PRIVATE KEY" in m:
                if "WARNING: long base64" in m:
                    return "critical", "Possible real private key", False
                if "likely mbedTLS" in m:
                    return "low", "Private key marker (TLS library constant)", False
                return "medium", "Private key marker (inconclusive)", False
            if "sk_live_" in m:
                return "critical", "Stripe live secret key", False
            if "ghp_" in m or "github_pat_" in m:
                return "critical", "GitHub token", False
            if re.search(r"(AKIA|ASIA)[0-9A-Z]", m):
                return "high", "AWS access key ID", False
            if "AIza" in m:
                return "high", "Google API key", False
            if re.search(r"xox[baprs]-", m):
                return "high", "Slack token", False
            if "sk_test_" in m:
                return "medium", "Stripe test key", False
            if re.search(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", m):
                return "critical", "SendGrid API key", False
            if re.search(r"key-[a-f0-9]{32}", m):
                return "critical", "Mailgun API key", False
            if re.search(r"sk\.eyJ1[A-Za-z0-9._-]{60,}", m):
                return "high", "Mapbox secret token", False
            if re.search(r"pk\.eyJ1[A-Za-z0-9._-]{60,}", m):
                # Public tokens are meant to ship inside client apps (same
                # design as a Firebase/Google client config key above) - not a
                # leak by itself, but still worth a live check since a scoped-
                # down or revoked one is a sign of misconfiguration either way.
                return "low", "Mapbox public token", False
            if re.search(r"AC[a-f0-9]{32}", m):
                return "high", "Twilio Account SID", False
            if "eyJ" in m:
                cl_m = re.search(r"claims: ([A-Za-z0-9_:./,-]+)", m)
                cl = f",{cl_m.group(1)}," if cl_m else ""
                if "x5c certificate chain" in m:
                    return "low", "Signed JWS with certificate chain (not a credential)", False
                if ", EXPIRED]" in m:
                    return "low", "JWT (expired)", False
                if re.search(
                    r",(key|secret|password|passwd|pwd|apikey|api_key|client_secret|"
                    r"access_token|refresh_token|credential),",
                    cl,
                ):
                    return "high", "JWT carrying a secret-like claim", False
                return "medium", "JWT", False
            return "medium", "Token pattern", False
        if sec == 3:
            return "high", "Credentials embedded in URL", False
        return "medium", "Finding", False

    def build_findings(self):
        if self._build_findings_done:
            return
        self._build_findings_done = True

        raw = []  # (sev, cat, origin, match) pre-group, dup excluded
        section_rows = []  # (sec, sev, cat, origin_norm, match) - everything, incl. dup

        for sec, _title, body in self.sections:
            if sec not in (0, 1, 2, 3):
                continue
            for origin, match in body:
                sev, cat, dup = self.classify(sec, match)
                # A Google/Firebase client API key shipped inside the
                # platform's own Firebase config file (GoogleService-Info.plist
                # on iOS, google-services.json on Android) is not a credential
                # leak - Google's own docs state these keys are meant to ship
                # inside the app and are restricted by package name/bundle ID
                # plus API restrictions in Cloud Console, not by secrecy. Flag
                # it at low severity with an explanatory note instead of
                # treating it the same as a real leaked API key.
                if cat == "Google API key" and os.path.basename(origin) in (
                    "GoogleService-Info.plist", "google-services.json",
                ):
                    sev = "low"
                    match = (
                        f"{match}  <-- [Firebase/Google client config key - "
                        "not a secret by design (restricted by bundle ID/package "
                        "name + API restrictions in Google Cloud Console, not by "
                        "secrecy); confirm the restrictions are actually configured "
                        "rather than treating this as a leaked credential]"
                    )
                o2 = normalize_origin(origin)
                section_rows.append((sec, sev, cat, o2, match))
                if not dup:
                    raw.append((sev, cat, origin, match))

        # Host flags: internal / non-prod / cleartext HTTP
        if self.triples:
            firstfile, firsturl, httpurl, httpfile = {}, {}, {}, {}
            for host, url, origin in self.triples:  # already sorted
                if host not in firstfile:
                    firstfile[host] = origin
                    firsturl[host] = url
                if url.startswith("http://") and host not in httpurl:
                    httpurl[host] = url
                    httpfile[host] = origin
            for host, origin in firstfile.items():
                h = re.sub(r"^https?://", "", host)
                if h == "localhost" or h.startswith("127."):
                    continue
                if _compiled["private_range"].match(h) or _compiled["private_range_172"].match(h):
                    raw.append(("medium", "Internal/private address", origin, firsturl[host]))
                elif _compiled["nonprod_host"].search(h):
                    raw.append(("medium", "Non-production or internal-looking host", origin, firsturl[host]))
                if host in httpurl and not _compiled["benign_hosts"].match(h):
                    raw.append(("medium", "Cleartext HTTP endpoint", httpfile[host], httpurl[host]))

        # Group duplicates
        groups = {}
        order = []
        for sev, cat, origin, match in raw:
            o2 = normalize_origin(origin)
            collapsible = cat in COLLAPSIBLE_CATS
            gk = (sev, cat) if collapsible else (sev, cat, match)
            if gk not in groups:
                groups[gk] = {"sev": sev, "cat": cat, "collapsible": collapsible,
                              "origins": [], "origins_seen": set(),
                              "matches": [], "matches_seen": set()}
                order.append(gk)
            g = groups[gk]
            if o2 not in g["origins_seen"]:
                g["origins_seen"].add(o2)
                g["origins"].append(o2)
            if collapsible and match not in g["matches_seen"]:
                g["matches_seen"].add(match)
                g["matches"].append(match)

        findings = []
        for gk in order:
            g = groups[gk]
            origins_joined = UNIT_SEP.join(g["origins"])
            if g["collapsible"]:
                matches_joined = UNIT_SEP.join(g["matches"])
                cat_display = g["cat"] + (f" x{len(g['matches'])}" if len(g["matches"]) > 1 else "")
                match_field = matches_joined
            else:
                cat_display = g["cat"]
                match_field = gk[2]
            rank = SEV_RANK[g["sev"]]
            findings.append((rank, g["sev"], cat_display, origins_joined, match_field))

        findings.sort(key=lambda r: (r[0], r[2], r[4]))
        self.findings = findings

        # SECTION_ROWS: dedup full rows, sort by sec, rank, match
        seen_rows = set()
        rows2 = []
        for sec, sev, cat, origin, match in section_rows:
            key = (sec, sev, cat, origin, match)
            if key in seen_rows:
                continue
            seen_rows.add(key)
            rows2.append((sec, SEV_RANK[sev], sev, cat, origin, match))
        rows2.sort(key=lambda r: (r[0], r[1], r[5]))
        self.section_rows = [(sec, sev, cat, origin, match) for sec, _rank, sev, cat, origin, match in rows2]

    def cnt(self, sev):
        return sum(1 for f in self.findings if f[1] == sev)


# ---------------------------------------------------------------------------
# Optional live credential validation (-V / --no-validate; off by default)
# ---------------------------------------------------------------------------
#
# For a credential whose format is well-defined enough to call its issuing
# service (GitHub, Slack, Stripe, Google, AWS, Twilio, SendGrid, Mailgun,
# Mapbox), make ONE minimal, read-only
# API call per unique credential to tell "still live" apart from "already
# revoked/rotated" - the single biggest thing that turns a long list of
# maybe-secrets into a short, prioritized action list on a real engagement.
# This never runs on its own: it makes real network calls to third-party
# services using the exact credential found, which can count against that
# account's own quotas and show up in its own audit/access logs, so it only
# belongs in-scope, authorized testing. See run_validation_interactive()
# for the opt-in gate in front of it.

VALIDATABLE_CATEGORIES = {
    "GitHub token",
    "Slack token",
    "Stripe live secret key",
    "Stripe test key",
    "Google API key",
    "AWS access key ID",
    "Twilio Account SID",
    "SendGrid API key",
    "Mailgun API key",
    "Mapbox secret token",
    "Mapbox public token",
    # These three go through validate_jwt_group() below, not the generic
    # single-token extract_secret_value()/provider-call path the others use
    # - a JWT finding checks its own signature against its issuer's JWKS
    # rather than calling a fixed provider endpoint, and a collapsed row can
    # hold several distinct tokens at once (see COLLAPSIBLE_CATS).
    "JWT",
    "JWT (expired)",
    "JWT carrying a secret-like claim",
}

_VALUE_EXTRACT_RE = {
    "GitHub token": re.compile(r"(ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+)"),
    "Slack token": re.compile(r"(xox[baprs]-[0-9A-Za-z-]+)"),
    "Stripe live secret key": re.compile(r"(sk_live_[A-Za-z0-9]+)"),
    "Stripe test key": re.compile(r"(sk_test_[A-Za-z0-9]+)"),
    "Google API key": re.compile(r"(AIza[0-9A-Za-z_\-]{35})"),
    "AWS access key ID": re.compile(r"((?:AKIA|ASIA)[0-9A-Z]{16})"),
    "Twilio Account SID": re.compile(r"(AC[a-f0-9]{32})"),
    "SendGrid API key": re.compile(r"(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"),
    "Mailgun API key": re.compile(r"(key-[a-f0-9]{32})"),
    "Mapbox secret token": re.compile(r"(sk\.eyJ1[A-Za-z0-9._-]{60,})"),
    "Mapbox public token": re.compile(r"(pk\.eyJ1[A-Za-z0-9._-]{60,})"),
}

_AWS_SECRET_CANDIDATE_RE = re.compile(r"[A-Za-z0-9/+=]{40}")
_AWS_SECRET_HINT_RE = re.compile(r"secret", re.IGNORECASE)


def extract_secret_value(cat: str, match_text: str):
    """Pulls the bare credential out of a classified match line, which also
    carries surrounding context such as a variable name or file path."""
    rx = _VALUE_EXTRACT_RE.get(cat)
    if not rx:
        return None
    m = rx.search(match_text)
    return m.group(1) if m else None


def find_aws_secret_near(scanner, access_key: str, origin: str, window: int = 40):
    """AWS validation needs BOTH the access key ID and its paired secret
    access key, but only the access key ID has a fixed, matchable shape
    (AKIA/ASIA + 16 chars) - the secret is just a 40-char base64-ish blob
    indistinguishable from dozens of other strings on its own. Best-effort
    fix: look a few dozen strings either side of the access key, in the same
    origin file, for a candidate that both has the right shape AND sits near
    the word "secret" (as in `aws_secret_access_key = "..."`)."""
    idxs = [i for i, (o, s) in enumerate(scanner.allstr) if o == origin and access_key in s]
    for i in idxs:
        lo, hi = max(0, i - window), min(len(scanner.allstr), i + window)
        for j in range(lo, hi):
            o2, s2 = scanner.allstr[j]
            if o2 != origin or access_key in s2:
                continue
            if _AWS_SECRET_HINT_RE.search(s2):
                m = _AWS_SECRET_CANDIDATE_RE.search(s2)
                if m:
                    return m.group(0)
    return None


_TWILIO_AUTHTOKEN_CANDIDATE_RE = re.compile(r"[a-f0-9]{32}")
_TWILIO_AUTHTOKEN_HINT_RE = re.compile(r"auth[_-]?token", re.IGNORECASE)


def find_twilio_auth_token_near(scanner, account_sid: str, origin: str, window: int = 40):
    """Same problem/approach as find_aws_secret_near() above: Twilio
    validation needs BOTH the Account SID and its paired Auth Token, but only
    the SID has a fixed, matchable shape (AC + 32 lowercase hex chars) - the
    Auth Token is just a bare 32-char lowercase hex string, indistinguishable
    on its own from dozens of other hashes/IDs in a binary. Best-effort fix:
    look a few dozen strings either side of the SID, in the same origin
    file, for a candidate that both has the right shape AND sits near the
    word "auth_token"/"authtoken" (as in `TWILIO_AUTH_TOKEN = "..."`)."""
    idxs = [i for i, (o, s) in enumerate(scanner.allstr) if o == origin and account_sid in s]
    for i in idxs:
        lo, hi = max(0, i - window), min(len(scanner.allstr), i + window)
        for j in range(lo, hi):
            o2, s2 = scanner.allstr[j]
            if o2 != origin or account_sid in s2:
                continue
            if _TWILIO_AUTHTOKEN_HINT_RE.search(s2):
                m = _TWILIO_AUTHTOKEN_CANDIDATE_RE.search(s2)
                if m:
                    return m.group(0)
    return None


def _http_check(url: str, headers=None, timeout=6, max_bytes=2000):
    """Minimal stdlib GET. Returns (status_code_or_None, body_bytes_or_None,
    response_headers_or_None); None status means the request itself failed
    (DNS, TLS, timeout, no egress from a locked-down tester box, proxy
    block, etc.). response_headers is an email.message.Message (what
    http.client/urllib already give us) so callers can do a plain
    .get("Some-Header") on it - case-insensitively, as HTTP headers require.
    max_bytes defaults to a small cap that's plenty for the other providers'
    tiny JSON responses, but a JWKS document with several rotation keys
    (each RSA "n" alone is ~340 base64 chars) can run well past that -
    callers that expect a bigger body (discover_jwks_uri/fetch_jwks_keys)
    raise it."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(max_bytes), resp.headers
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:  # pylint: disable=broad-exception-caught
            # Reading an HTTPError's body is best-effort only; a handful of
            # providers return a non-seekable or already-closed stream here.
            body = None
        return e.code, body, e.headers
    except Exception:  # pylint: disable=broad-exception-caught
        # Any failure here just means "couldn't check" - never "the
        # credential is invalid" - so report it as such, don't crash.
        return None, None, None


def validate_github_token(token: str) -> str:
    status, _body, resp_headers = _http_check(
        "https://api.github.com/user",
        headers={"Authorization": f"token {token}", "User-Agent": "find_secrets"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        # Classic PATs return their granted scopes in this response header
        # (comma-separated, e.g. "repo, read:org"); fine-grained PATs and
        # GitHub Apps don't set it at all, which isn't an error - it just
        # means this header-based scope model doesn't apply to that token.
        scopes = resp_headers.get("X-OAuth-Scopes") if resp_headers else None
        if scopes:
            return f"live (scopes: {scopes})"
        return "live (no scopes header - fine-grained PAT or GitHub App token)"
    if status == 401:
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_slack_token(token: str) -> str:
    status, body, _headers = _http_check(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {token}"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200 and body and b'"ok":true' in body.replace(b" ", b""):
        return "live"
    if status == 200:
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_stripe_key(token: str) -> str:
    basic = base64.b64encode(f"{token}:".encode("utf-8")).decode("ascii")
    status, _body, _headers = _http_check(
        "https://api.stripe.com/v1/balance",
        headers={"Authorization": f"Basic {basic}"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status == 401:
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_google_key(key: str) -> str:
    # The Discovery API is free, read-only, and accepts almost any valid
    # Google API key regardless of which other APIs it's meant for - the
    # one exception is a key explicitly API-restricted away from it, which
    # reads as "revoked/invalid" here even though it may still work for
    # whatever API it actually is restricted to.
    status, _body, _headers = _http_check(
        f"https://www.googleapis.com/discovery/v1/apis/discovery/v1/rest?key={key}"
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status in (400, 403):
        return "revoked/invalid (or restricted away from this check)"
    return f"unknown (HTTP {status})"


def _aws_sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _aws_sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _aws_sign(k_date, region)
    k_service = _aws_sign(k_region, service)
    return _aws_sign(k_service, "aws4_request")


def validate_aws_keypair(access_key: str, secret_key: str) -> str:
    """Signs a bare sts:GetCallerIdentity by hand with SigV4 (stdlib hmac/
    hashlib only, no boto3) - the standard "is this AWS key pair still live"
    check: it needs no IAM permission beyond authenticating, and it doesn't
    touch or enumerate any account resource."""
    region, service = "us-east-1", "sts"
    host = f"{service}.amazonaws.com"
    amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    canonical_querystring = "Action=GetCallerIdentity&Version=2011-06-15"
    canonical_headers = f"host:{host}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-date"
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_request = "\n".join(
        ["GET", "/", canonical_querystring, canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _aws_signing_key(secret_key, date_stamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    status, _body, _headers = _http_check(
        f"https://{host}/?{canonical_querystring}",
        headers={"x-amz-date": amz_date, "Authorization": auth_header},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status == 403:
        return "revoked/invalid (or explicitly denied)"
    return f"unknown (HTTP {status})"


def validate_twilio_credentials(account_sid: str, auth_token: str) -> str:
    basic = base64.b64encode(f"{account_sid}:{auth_token}".encode("utf-8")).decode("ascii")
    status, _body, _headers = _http_check(
        f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}.json",
        headers={"Authorization": f"Basic {basic}"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status in (401, 403):
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_sendgrid_key(key: str) -> str:
    status, body, _headers = _http_check(
        "https://api.sendgrid.com/v3/scopes",
        headers={"Authorization": f"Bearer {key}"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        # A successful call to /v3/scopes returns the exact permission scopes
        # this key was granted - same "surface what the credential can
        # actually do" value as the GitHub X-OAuth-Scopes header above.
        scopes = None
        if body:
            try:
                scopes = json.loads(body.decode("utf-8", "replace")).get("scopes")
            except Exception:  # pylint: disable=broad-exception-caught
                scopes = None
        if scopes:
            preview = ", ".join(scopes[:6]) + (", ..." if len(scopes) > 6 else "")
            return f"live (scopes: {preview})"
        return "live"
    if status in (401, 403):
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_mailgun_key(key: str) -> str:
    """Only checks the US-region API (api.mailgun.net) - an EU-region-only
    Mailgun key will come back as "revoked/invalid" here even if it's live on
    api.eu.mailgun.net, since the key format alone doesn't indicate region."""
    basic = base64.b64encode(f"api:{key}".encode("utf-8")).decode("ascii")
    status, _body, _headers = _http_check(
        "https://api.mailgun.net/v3/domains",
        headers={"Authorization": f"Basic {basic}"},
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status in (401, 403):
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def validate_mapbox_token(token: str) -> str:
    status, _body, _headers = _http_check(
        f"https://api.mapbox.com/styles/v1/mapbox/streets-v11?access_token={token}"
    )
    if status is None:
        return "unknown (network error)"
    if status == 200:
        return "live"
    if status in (401, 403):
        return "revoked/invalid"
    return f"unknown (HTTP {status})"


def _b64url_decode_bytes(s: str) -> bytes:
    """Like b64url_decode(), but returns raw bytes instead of a decoded text
    string - needed for a JWT signature segment and for JWKS n/e values,
    which are binary, not UTF-8 text."""
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def _b64url_to_int(s: str) -> int:
    return int.from_bytes(_b64url_decode_bytes(s), "big")


# DER-encoded ASN.1 DigestInfo prefix for SHA-256, as used by PKCS#1 v1.5
# signatures (RFC 8017 section 9.2) - a fixed constant, not something that
# depends on the key or message.
_SHA256_DIGESTINFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _rsa_pkcs1_sha256_verify(signing_input: bytes, signature: bytes, n: int, e: int) -> bool:
    """From-scratch RSASSA-PKCS1-v1_5 signature verification (stdlib hashlib/
    hmac + plain big-int pow() only - no cryptography/pyjwt package), the
    same "hand-written instead of a dependency" approach already used for
    AWS SigV4 in validate_aws_keypair(). Verifying (unlike signing) needs no
    private-key math: decrypt the signature with the PUBLIC exponent/modulus
    via modular exponentiation, then check the resulting EMSA-PKCS1-v1_5
    padding and DigestInfo frame against a fresh SHA-256 of the actual
    signing input."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False
    em = pow(sig_int, e, n).to_bytes(k, "big")
    if len(em) < 3 or em[0:2] != b"\x00\x01":
        return False
    sep = em.find(b"\x00", 2)
    if sep < 0 or any(b != 0xFF for b in em[2:sep]):
        return False
    digest_info = em[sep + 1:]
    if not digest_info.startswith(_SHA256_DIGESTINFO_PREFIX):
        return False
    actual_hash = digest_info[len(_SHA256_DIGESTINFO_PREFIX):]
    expected_hash = hashlib.sha256(signing_input).digest()
    return hmac.compare_digest(actual_hash, expected_hash)


# Firebase/GCIP ID tokens use a fixed, well-known JWKS URL rather than
# standard OIDC discovery for their issuer - this is the one documented,
# Google-published exception worth hardcoding; every other issuer below goes
# through the generic OIDC discovery document.
_FIREBASE_ISS_PREFIX = "https://securetoken.google.com/"
_FIREBASE_JWKS_URL = (
    "https://www.googleapis.com/service_accounts/v1/jwk/"
    "securetoken@system.gserviceaccount.com"
)


def discover_jwks_uri(iss: str, timeout: float = 6):
    """Best-effort: find the JWKS endpoint for a JWT's issuer. Covers the
    standard OIDC discovery document (what Auth0 and AWS Cognito user pools
    both publish at '<issuer>/.well-known/openid-configuration') plus
    Firebase's one documented fixed-URL exception above. Returns None (never
    raises) for any issuer this can't resolve - an unrecognized/unreachable
    issuer is simply reported as "unknown", not an error."""
    if iss.startswith(_FIREBASE_ISS_PREFIX):
        return _FIREBASE_JWKS_URL
    status, body, _headers = _http_check(
        f"{iss.rstrip('/')}/.well-known/openid-configuration", timeout=timeout, max_bytes=20000
    )
    if status != 200 or not body:
        return None
    try:
        return json.loads(body.decode("utf-8", "replace")).get("jwks_uri")
    except Exception:  # pylint: disable=broad-exception-caught
        # A malformed/non-JSON discovery document just means "can't resolve
        # this issuer's JWKS", same as a network failure - not a crash.
        return None


def fetch_jwks_keys(jwks_uri: str, timeout: float = 6):
    status, body, _headers = _http_check(jwks_uri, timeout=timeout, max_bytes=65536)
    if status != 200 or not body:
        return None
    try:
        return json.loads(body.decode("utf-8", "replace")).get("keys") or []
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def validate_jwt_token(token: str) -> str:
    """Checks one JWT's signature against its issuer's own published JWKS -
    the difference between "well-formed JWT" (already shown via the decoded
    claims/payload note) and "currently signed by a real, reachable issuer".
    RS256 only for now (the overwhelming majority of real-world OIDC/mobile-
    SDK issuers, and the only alg seen in real scans so far); any other alg
    is reported as unknown rather than silently skipped."""
    parts = token.split(".")
    if len(parts) != 3:
        return "unknown (not a 3-part JWT)"
    hdr_raw, pld_raw, sig_raw = parts
    try:
        hdr = json.loads(b64url_decode(hdr_raw))
        pld = json.loads(b64url_decode(pld_raw))
    except Exception:  # pylint: disable=broad-exception-caught
        return "unknown (could not decode header/payload)"
    alg = hdr.get("alg")
    if alg != "RS256":
        return f"unknown (alg={alg or '?'} signature check not supported yet)"
    iss = pld.get("iss")
    if not isinstance(iss, str) or not iss.startswith(("http://", "https://")):
        return "unknown (no recognizable issuer claim)"
    jwks_uri = discover_jwks_uri(iss)
    if not jwks_uri:
        return "unknown (issuer has no discoverable JWKS)"
    keys = fetch_jwks_keys(jwks_uri)
    if not keys:
        return "unknown (could not fetch issuer JWKS)"
    kid = hdr.get("kid")
    candidates = [k for k in keys if k.get("kty") == "RSA" and (not kid or k.get("kid") == kid)]
    if not candidates:
        candidates = [k for k in keys if k.get("kty") == "RSA"]
    if not candidates:
        return "unknown (no RSA key in issuer JWKS)"
    try:
        signature = _b64url_decode_bytes(sig_raw)
    except Exception:  # pylint: disable=broad-exception-caught
        return "unknown (malformed signature segment)"
    signing_input = f"{hdr_raw}.{pld_raw}".encode("ascii")
    for k in candidates:
        try:
            n, e = _b64url_to_int(k["n"]), _b64url_to_int(k["e"])
        except Exception:  # pylint: disable=broad-exception-caught
            continue
        if _rsa_pkcs1_sha256_verify(signing_input, signature, n, e):
            return "live (signature verified against issuer JWKS)"
    return "revoked/invalid (signature does not match any current issuer key)"


def validate_jwt_group(scanner, match_text: str) -> str:
    """A collapsed "JWT"/"JWT (expired)"/"JWT carrying a secret-like claim"
    row can represent several distinct tokens joined with UNIT_SEP (see
    COLLAPSIBLE_CATS) - validate each one individually (recovering the full
    token from scanner.jwt_full_by_fp when the displayed line only carries a
    truncated preview+fingerprint) and summarize, rather than silently
    validating only the first one."""
    lines = match_text.split(UNIT_SEP) if match_text else [match_text]
    results = []
    for line in lines:
        tok = None
        # Check for the truncation fingerprint FIRST. A truncated preview
        # ("<60-char prefix>...[N chars, sha256:FP]") still starts with a
        # valid-looking "eyJ...eyJ" prefix, and the "..." ellipsis right
        # after it supplies a literal "." that JWT_TOKEN_RE's optional,
        # unbounded third-segment group (\.[A-Za-z0-9_-]*)? is happy to
        # swallow as an empty signature - so the regex below would
        # "match" on the truncated preview itself (full header + a
        # chopped-off payload fragment) and never reach this fingerprint
        # recovery at all, silently failing to decode a token that is
        # perfectly valid in full. Recovering by fingerprint first avoids
        # that trap entirely whenever a truncated preview is present.
        fp_m = re.search(r"sha256:([0-9a-f]{8})", line)
        if fp_m:
            tok = scanner.jwt_full_by_fp.get(fp_m.group(1))
        else:
            m = JWT_TOKEN_RE.search(line)
            if m:
                tok = m.group(0)
        results.append("unknown (could not recover full token)" if not tok else validate_jwt_token(tok))
    if len(results) == 1:
        return results[0]
    tally = {}
    for r in results:
        key = r.split(" (", 1)[0]
        tally[key] = tally.get(key, 0) + 1
    summary = ", ".join(f"{count} {key}" for key, count in sorted(tally.items()))
    return f"{len(results)} JWTs: {summary}"


def run_validation(scanner) -> dict:
    """Validates every unique credential in a validatable category and
    returns a {(category, match_text): result} lookup consumed by the HTML/
    JSON/SARIF writers. Never raises - one provider erroring or timing out
    only affects that single row's result."""
    scanner.build_findings()
    validity = {}
    for _rank, _sev, cat, origins, match in scanner.findings:
        if cat not in VALIDATABLE_CATEGORIES:
            continue
        if cat in ("JWT", "JWT (expired)", "JWT carrying a secret-like claim"):
            validity[(cat, match)] = validate_jwt_group(scanner, match)
            continue
        token = extract_secret_value(cat, match)
        if not token:
            validity[(cat, match)] = "unknown (could not extract token)"
            continue
        if cat == "GitHub token":
            validity[(cat, match)] = validate_github_token(token)
        elif cat == "Slack token":
            validity[(cat, match)] = validate_slack_token(token)
        elif cat in ("Stripe live secret key", "Stripe test key"):
            validity[(cat, match)] = validate_stripe_key(token)
        elif cat == "Google API key":
            validity[(cat, match)] = validate_google_key(token)
        elif cat == "AWS access key ID":
            origin = origins.split(UNIT_SEP)[0] if origins else ""
            secret = find_aws_secret_near(scanner, token, origin)
            validity[(cat, match)] = (
                validate_aws_keypair(token, secret) if secret
                else "unknown (no paired secret key found nearby)"
            )
        elif cat == "Twilio Account SID":
            origin = origins.split(UNIT_SEP)[0] if origins else ""
            auth_token = find_twilio_auth_token_near(scanner, token, origin)
            validity[(cat, match)] = (
                validate_twilio_credentials(token, auth_token) if auth_token
                else "unknown (no paired auth token found nearby)"
            )
        elif cat == "SendGrid API key":
            validity[(cat, match)] = validate_sendgrid_key(token)
        elif cat == "Mailgun API key":
            validity[(cat, match)] = validate_mailgun_key(token)
        elif cat in ("Mapbox secret token", "Mapbox public token"):
            validity[(cat, match)] = validate_mapbox_token(token)
    return validity


VALIDATION_WARNING = """
=====================================================================
 LIVE CREDENTIAL VALIDATION
=====================================================================
 {count} potentially live credential(s) were found that support online
 validation: {cats}.

 Validating means making real authenticated API calls to the issuing
 service (GitHub, Slack, Stripe, Google, AWS, Twilio, SendGrid, Mailgun
 and/or Mapbox) using these exact credentials. This can:
   - count against that account's own rate limits/quotas
   - appear in the target's own audit/access logs
   - only be done against systems/accounts you are AUTHORIZED to test

 Do NOT validate secrets found outside your engagement's scope.
=====================================================================
"""


def run_validation_interactive(scanner, force_yes: bool, force_no: bool) -> dict:
    """The opt-in gate in front of run_validation(). Never runs without an
    explicit yes: force_no always wins, force_yes skips the prompt, and
    everything else asks - unless stdin isn't a terminal (CI/pipe/redirect),
    in which case it silently skips rather than hanging on input()."""
    scanner.build_findings()
    present = sorted({
        cat for _r, _s, cat, _o, _m in scanner.findings if cat in VALIDATABLE_CATEGORIES
    })
    if not present or force_no:
        return {}
    if not force_yes:
        if not sys.stdin.isatty():
            print(
                "[i] Skipping live credential validation (non-interactive session; "
                "pass -V to force it on, or --no-validate to silence this message).",
                file=sys.stderr,
            )
            return {}
        print(VALIDATION_WARNING.format(count=len(present), cats=", ".join(present)), file=sys.stderr)
        try:
            answer = input("Attempt live validation now? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"
        if answer not in ("y", "yes"):
            return {}
    print("[*] Validating credentials live (one request per unique credential)...", file=sys.stderr)
    return run_validation(scanner)


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------

def write_text_report(scanner: Scanner, path: str):
    lines = [f"=== Hardcoded Secrets Scan: {scanner.input} ===", f"Date: {datetime.datetime.now()}", ""]
    for _sec, title, body in scanner.sections:
        lines.append(f"### {title} ###")
        if body:
            for origin, text in body:
                lines.append(f"[{origin}] {text}")
        else:
            lines.append("(none)")
        lines.append("")
    host_lines = scanner.host_summary_lines()
    lines.append(f"### 4. Unique HTTP/HTTPS hosts (full URLs and files in {scanner.args.urls_out}) ###")
    if host_lines:
        lines.extend(host_lines)
    else:
        lines.append("(none)")
    lines.append("")
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_no_files_report(scanner: Scanner, path: str):
    text = (
        f"=== Hardcoded Secrets Scan: {scanner.input} ===\n"
        f"Date: {datetime.datetime.now()}\n\n"
        "No relevant files found inside the package.\n"
    )
    Path(path).write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# JSON / SARIF
# ---------------------------------------------------------------------------

def slugify(s: str) -> str:
    s = s.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s)
    return s.strip("-")


def render_json(scanner: Scanner, path: str):
    scanner.build_findings()
    doc = {
        "tool": "find_secrets.py",
        "tool_version": SCRIPT_VERSION,
        "author": AUTHOR,
        "organization": ORG,
        "input": scanner.input,
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "findings_sections_0_3": scanner.total,
            "urls_total": scanner.url_count,
            "hosts_total": scanner.host_count,
        },
        "findings": [
            {
                "severity": sev,
                "category": cat,
                "origins": origins.split(UNIT_SEP) if origins else [],
                "matches": [split_risk(m)[0] for m in (matches.split(UNIT_SEP) if matches else [])],
                "risk_notes": dedupe_repeated_generic_risk([
                    risk_note_for(cat, split_risk(m)[1])
                    for m in (matches.split(UNIT_SEP) if matches else [])
                ]),
                "validity": scanner.validity.get((cat, matches), ""),
            }
            for _rank, sev, cat, origins, matches in scanner.findings
        ],
        # Full per-host/per-URL/per-file inventory, same data as urls_found.txt -
        # included here so JSON stays a complete artifact even when -o/-u aren't
        # written (they're opt-in once -H/-J/-S are used, see the CLI help).
        "urls": _urls_json(scanner),
    }
    Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _urls_json(scanner: Scanner):
    hosts = {}
    order = []
    for host, url, origin in scanner.triples:
        if host not in hosts:
            hosts[host] = {}
            order.append(host)
        hosts[host].setdefault(url, [])
        if origin not in hosts[host][url]:
            hosts[host][url].append(origin)
    return [
        {"host": host, "urls": [{"url": u, "files": files} for u, files in hosts[host].items()]}
        for host in order
    ]


def render_sarif(scanner: Scanner, path: str):
    scanner.build_findings()
    rules = {}
    results = []
    for _rank, sev, cat, origins, matches in scanner.findings:
        rule_id = slugify(cat)
        if rule_id not in rules:
            rules[rule_id] = {"id": rule_id, "name": cat, "shortDescription": {"text": cat}}
        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        origin_list = [o for o in (origins.split(UNIT_SEP) if origins else []) if o != "-"]
        if origin_list:
            locations = [
                {"physicalLocation": {"artifactLocation": {"uri": o}}} for o in origin_list
            ]
        else:
            locations = [{"physicalLocation": {"artifactLocation": {"uri": scanner.input}}}]
        message = "; ".join(matches.split(UNIT_SEP)) if matches else ""
        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "locations": locations,
        }
        validity_val = scanner.validity.get((cat, matches))
        if validity_val:
            result["properties"] = {"validity": validity_val}
        results.append(result)

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "find_secrets",
                        "organization": ORG,
                        "informationUri": REPO_URL,
                        "version": SCRIPT_VERSION,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

def esc(s: str) -> str:
    return html.escape(str(s), quote=True)


def linkify(s: str) -> str:
    out = []
    last = 0
    pat = re.compile(r"https?://[^ \t\"<>']+")
    for m in pat.finditer(s):
        url = m.group(0)
        while url and url[-1] in ".,;:)":
            url = url[:-1]
        out.append(esc(s[last:m.start()]))
        out.append(f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(url)}</a>')
        last = m.start() + len(url)
    out.append(esc(s[last:]))
    return "".join(out)


RISK_SPLIT_RE = re.compile(r"^(.*?)  <-- \[(.*)\]$", re.DOTALL)


def split_risk(text: str):
    """Splits an annotated match ('...value...  <-- [note]') into (value, note).
    Returns (text, '') for a match with no annotation."""
    m = RISK_SPLIT_RE.match(text)
    if m:
        return m.group(1), m.group(2)
    return text, ""


_CAT_SUFFIX_RE = re.compile(r" x\d+$")

# A handful of categories (JWT, private-key markers, the Firebase-config
# Google-key case) already carry a specific, per-match "<-- [note]"
# annotation generated when the finding itself is built. Every other
# category never had one - the Risk column was simply blank for it - even
# though the category itself implies a fairly well-known, generic impact
# (cleartext traffic can be intercepted, a leaked Stripe key grants account
# access, etc.). Give those a canned, category-level explanation instead of
# leaving the column empty, so every row in the report says *why* it matters
# without the consultant having to write that out by hand each time.
CATEGORY_RISK_NOTES = {
    "Keyword inside app package": (
        "A secret-related keyword shows up in a string that also references "
        "the app's own package/namespace - same risk as a 'Secret-like "
        "assignment' once you confirm there's an actual value attached, not "
        "just a class/field name that happens to contain the word."
    ),
    "Secret-like assignment": (
        "A secret-shaped value assigned to a sensitive-sounding key; if it's "
        "a real, active credential it grants whatever access that "
        "credential has without needing to compromise the backend - confirm "
        "by hand whether it is live."
    ),
    "Stripe live secret key": (
        "A live Stripe secret key grants full account access (charges, "
        "refunds, payouts, customer data) to whoever holds it; rotate "
        "immediately if confirmed."
    ),
    "GitHub token": (
        "A GitHub token can grant read/write access to private repositories, "
        "CI secrets, and package registries depending on its scopes; treat "
        "as compromised and revoke if confirmed."
    ),
    "AWS access key ID": (
        "An AWS access key can grant access to cloud resources (scope "
        "depends on the attached IAM policy) once paired with its secret "
        "key; confirm whether it's active and what it's scoped to."
    ),
    "Google API key": (
        "A Google/Firebase API key used outside a standard platform config "
        "file may not have the usual bundle ID/package restrictions "
        "configured; confirm in Google Cloud Console whether it's "
        "restricted, since an unrestricted key can be abused for billing/"
        "quota abuse."
    ),
    "Slack token": (
        "A Slack token can read or post messages, or access workspace data, "
        "depending on its scopes; treat as compromised and revoke if "
        "confirmed."
    ),
    "Stripe test key": (
        "A Stripe TEST key has no direct financial impact on its own, but "
        "its presence often means the matching live key exists somewhere "
        "else in the same codebase/CI."
    ),
    "Token pattern": (
        "A token-shaped value with no further context; validate manually "
        "whether it is active and what it authorizes before dismissing it."
    ),
    "Credentials embedded in URL": (
        "A username:password embedded directly in a URL is routinely "
        "logged by default - proxies, browser history, server access logs, "
        "and CDN/WAF logs all tend to capture full request URLs."
    ),
    "Internal/private address": (
        "A hardcoded private/internal IP is usually a forgotten dev/debug "
        "endpoint; if the production app ever reaches it, it can expose an "
        "internal service or reveal internal network layout."
    ),
    "Non-production or internal-looking host": (
        "Suggests a staging/dev/internal environment reachable from the "
        "production app; non-prod environments often have weaker controls, "
        "test data, or verbose debugging enabled, and the hostname itself "
        "reveals internal naming."
    ),
    "Cleartext HTTP endpoint": (
        "Traffic to this host is unencrypted; anything sent to or received "
        "from it (including session tokens or credentials) can be "
        "intercepted or modified in transit on an untrusted network (MITM)."
    ),
}


def risk_note_for(cat: str, note: str) -> str:
    """A match's own note (if any) always wins; otherwise fall back to the
    category-level generic note, if one is defined for this category."""
    if note:
        return note
    return CATEGORY_RISK_NOTES.get(_CAT_SUFFIX_RE.sub("", cat), "")


def dedupe_repeated_generic_risk(risks: list) -> list:
    """A collapsed finding ("...host x6") lists several matches side by side,
    each annotated via risk_note_for(). When every one of them fell back to
    the exact same category-level generic sentence (as opposed to a distinct
    per-match annotation, e.g. each JWT's own decoded claims), repeating that
    identical sentence once per line is just noise - keep it on the first
    line only and leave the rest blank. A genuinely mixed set of notes (or a
    single match) is returned unchanged."""
    non_empty = {r for r in risks if r}
    if len(risks) > 1 and len(non_empty) == 1:
        only = next(iter(non_empty))
        return [only] + [""] * (len(risks) - 1)
    return risks


def render_matches_with_risk(cat: str, joined: str, cap: int):
    """Like render_matches, but also splits off a parallel 'risk' column from
    any '<-- [note]' annotation (PRIVATE KEY / JWT findings) - or, absent
    one, a category-level generic note (see CATEGORY_RISK_NOTES) - so the raw
    match and the human-readable explanation of why it matters sit in their
    own table cells instead of being crammed into one long string."""
    parts = joined.split(UNIT_SEP) if joined else [""]
    bases, risks = [], []
    for p in parts:
        b, r = split_risk(p)
        bases.append(b)
        risks.append(risk_note_for(cat, r))
    risks = dedupe_repeated_generic_risk(risks)
    match_html = render_matches(UNIT_SEP.join(bases), cap)
    risk_html = render_matches(UNIT_SEP.join(risks), cap) if any(risks) else ""
    return match_html, risk_html


def render_matches(joined: str, cap: int) -> str:
    parts = joined.split(UNIT_SEP) if joined else [""]
    out = []
    hidden = []
    for i, p in enumerate(parts):
        if i < cap:
            if i > 0:
                out.append("<br>")
            out.append(linkify(p))
        else:
            if i > cap:
                hidden.append("<br>")
            hidden.append(linkify(p))
    html_out = "".join(out)
    if len(parts) > cap:
        html_out += (
            f'<details class="more"><summary><span class="m-closed">+ {len(parts) - cap} more</span>'
            f'<span class="m-open">&minus; less</span></summary>{"".join(hidden)}</details>'
        )
    return html_out


HTML_STYLE = """
  :root {
    --bg:#031B26; --surface:#01161E; --surface2:#063348; --border:#0a4a63;
    --teal:#004E63; --teal-lt:#006b87; --red:#D32027; --red-dk:#a81820;
    --orange:#e07b00; --green:#00a878;
    --text:#cdd9e0; --text-dim:#7a9aaa; --muted:#3d6070;
    --hot:rgba(211,32,39,.08); --radius:5px;
    color-scheme: dark;
  }
  *, *::before, *::after { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--text); font-family:'Lato',system-ui,-apple-system,"Segoe UI",sans-serif; font-size:13px; line-height:1.6; min-height:100vh; }
  a { color:var(--teal-lt); text-decoration:none; transition:color .15s; }
  a:hover { color:#fff; text-decoration:underline; }
  code, .mono { font-family:'Share Tech Mono',ui-monospace,Menlo,Consolas,monospace; }

  .header { background:linear-gradient(160deg,#020f18 0%,var(--teal) 100%); border-bottom:3px solid var(--red); padding:36px 48px 28px; position:relative; overflow:hidden; }
  .header::before { content:""; position:absolute; inset:0; background:repeating-linear-gradient(0deg,transparent,transparent 39px,rgba(0,78,99,.15) 40px),repeating-linear-gradient(90deg,transparent,transparent 39px,rgba(0,78,99,.15) 40px); pointer-events:none; }
  .header::after { content:""; position:absolute; right:-60px; top:-60px; width:320px; height:320px; border-radius:50%; background:radial-gradient(circle,rgba(211,32,39,.18) 0%,transparent 70%); pointer-events:none; }
  .header-inner { position:relative; z-index:1; }
  .logo { font-size:11px; letter-spacing:.22em; text-transform:uppercase; color:rgba(255,255,255,.55); margin-bottom:8px; font-family:'Share Tech Mono',monospace; }
  h1 { font-size:42px; font-weight:900; color:#fff; letter-spacing:-1px; line-height:1; text-transform:uppercase; }
  h1 .red { color:var(--red); }
  .subtitle { font-size:12px; color:rgba(255,255,255,.45); margin-top:8px; font-family:'Share Tech Mono',monospace; letter-spacing:.04em; }
  .subtitle a { color:rgba(255,255,255,.65); border-bottom:1px solid rgba(255,255,255,.2); padding-bottom:1px; }
  .subtitle a:hover { color:#fff; border-color:#fff; text-decoration:none; }

  .alert { margin:0 48px 8px; border:1px solid var(--border); border-left:5px solid var(--muted); border-radius:var(--radius); background:var(--surface); padding:16px 20px; }
  .alert-danger { border-left-color:var(--red); background:linear-gradient(90deg,rgba(211,32,39,.14),var(--surface) 55%); border-color:rgba(211,32,39,.5); }
  .alert-warn   { border-left-color:var(--orange); background:linear-gradient(90deg,rgba(224,123,0,.12),var(--surface) 55%); }
  .alert-ok     { border-left-color:var(--green); background:linear-gradient(90deg,rgba(0,168,120,.12),var(--surface) 55%); }
  .alert-title { font-size:15px; font-weight:900; color:#fff; letter-spacing:.02em; text-transform:uppercase; }
  .alert-sub { color:var(--text-dim); font-size:12px; margin-top:2px; }
  .alert-list { list-style:none; margin-top:12px; }
  .alert-item { padding:8px 0; border-top:1px solid rgba(10,74,99,.6); }
  .alert-item strong { color:#fff; margin:0 8px 0 6px; }
  .alert-origin { color:var(--text-dim); font-family:'Share Tech Mono',monospace; font-size:11px; }
  .alert-match { font-family:'Share Tech Mono',monospace; font-size:11px; color:var(--text); margin-top:3px; word-break:break-all; }
  .alert-risk { font-size:11px; color:var(--orange); margin-top:4px; }
  .alert-more { margin-top:8px; color:var(--text-dim); font-size:12px; }

  .stats { display:flex; gap:16px; padding:24px 48px; flex-wrap:wrap; }
  .stat-card { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); padding:18px 24px; min-width:140px; flex:1; position:relative; overflow:hidden; }
  .stat-card::before { content:""; position:absolute; top:0; left:0; right:0; height:3px; background:var(--border); }
  .stat-card.teal::before { background:var(--teal-lt); }
  .stat-card.danger::before { background:var(--red); }
  .stat-card.warn::before { background:var(--orange); }
  .stat-card.neutral::before { background:var(--muted); }
  .stat-label { font-size:10px; text-transform:uppercase; letter-spacing:.18em; color:var(--text-dim); font-weight:700; }
  .stat-value { font-size:46px; font-weight:900; color:#fff; line-height:1; margin-top:6px; letter-spacing:-2px; }
  .stat-card.teal .stat-value { color:var(--teal-lt); }
  .stat-card.danger .stat-value { color:var(--red); }
  .stat-card.warn .stat-value { color:var(--orange); }

  .sec-title { padding:8px 48px 10px; font-size:12px; font-weight:900; letter-spacing:.2em; text-transform:uppercase; color:var(--teal-lt); }

  /* tabs: "All findings" vs "By group" */
  .tabbar { display:flex; gap:8px; padding:20px 48px 0; border-bottom:2px solid var(--teal); }
  .tab-btn { background:transparent; border:1px solid var(--border); border-bottom:none; color:var(--text-dim); padding:10px 22px; border-radius:6px 6px 0 0; font-size:12px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; cursor:pointer; font-family:'Lato',sans-serif; position:relative; top:2px; transition:all .15s; }
  .tab-btn:hover { color:#fff; }
  .tab-btn.active { background:var(--teal); border-color:var(--teal-lt); color:#fff; top:0; padding-top:12px; }
  .tab-btn.active::after { content:""; position:absolute; left:0; right:0; bottom:-2px; height:2px; background:var(--red); }
  .tab-panel.hidden-tab { display:none; }
  .sec-note { padding:0 48px 10px; color:var(--text-dim); font-size:12px; }
  .toolbar { padding:0 48px 18px; display:flex; gap:10px; flex-wrap:wrap; align-items:center; border-bottom:1px solid var(--border); }
  .filter-btn { background:var(--surface); border:1px solid var(--border); color:var(--text-dim); padding:6px 16px; border-radius:20px; cursor:pointer; font-size:11px; font-family:'Lato',sans-serif; font-weight:700; letter-spacing:.06em; text-transform:uppercase; transition:all .15s; }
  .filter-btn:hover { border-color:var(--teal-lt); color:#fff; }
  .filter-btn.active { background:var(--teal); border-color:var(--teal-lt); color:#fff; }
  .filter-btn.active-danger { background:var(--red-dk); border-color:var(--red); color:#fff; }
  #search { margin-left:auto; background:var(--surface); border:1px solid var(--border); color:var(--text); padding:7px 14px; border-radius:var(--radius); font-size:12px; font-family:'Lato',sans-serif; width:260px; outline:none; transition:border .15s; }
  #search:focus { border-color:var(--teal-lt); }
  #search::placeholder { color:var(--muted); }

  .table-wrap { padding:16px 48px 24px; overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  thead tr { background:var(--surface2); border-bottom:2px solid var(--teal); }
  th { padding:11px 12px; text-align:left; font-size:10px; text-transform:uppercase; letter-spacing:.14em; color:var(--teal-lt); font-weight:700; white-space:nowrap; }
  td { padding:10px 12px; border-bottom:1px solid rgba(10,74,99,.5); vertical-align:top; }
  tr:hover td { background:rgba(0,78,99,.12); }
  .row-hot td { background:var(--hot); }
  .row-hot:hover td { background:rgba(211,32,39,.14); }
  .td-mono { font-family:'Share Tech Mono',monospace; color:var(--text-dim); font-size:11px; word-break:break-all; max-width:240px; }
  .td-match { font-family:'Share Tech Mono',monospace; font-size:11px; word-break:break-all; color:var(--text); }
  tr.hidden, details.hidden { display:none; }

  /* Fixed column widths for the merged findings table: without this, one
     cell with a very long unbroken string (e.g. a fused/no-space URL from a
     minified-JS false-positive) forces the whole table wider, squeezing
     every other column down to a sliver - at which point normal prose in
     Risk/Validity, which word-break:break-all will still try to fit, ends
     up wrapped one or two characters per line instead of at word
     boundaries. table-layout:fixed plus explicit percentages keep every
     column's width stable regardless of any single cell's content length;
     overly long content then wraps/scrolls within its own column instead. */
  #findings { table-layout: fixed; }
  #findings th:nth-child(1), #findings td:nth-child(1) { width:7%; }
  #findings th:nth-child(2), #findings td:nth-child(2) { width:13%; }
  #findings th:nth-child(3), #findings td:nth-child(3) { width:15%; }
  #findings th:nth-child(4), #findings td:nth-child(4) { width:33%; }
  #findings th:nth-child(5), #findings td:nth-child(5) { width:24%; }
  #findings th:nth-child(6), #findings td:nth-child(6) { width:8%; }
  .empty { padding:18px 48px; color:var(--text-dim); font-style:italic; }

  .sev { display:inline-block; padding:2px 9px; border-radius:3px; font-size:9px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; white-space:nowrap; }
  .sev-critical { background:var(--red); color:#fff; }
  .sev-high { background:rgba(211,32,39,.22); color:#f07070; border:1px solid rgba(211,32,39,.45); }
  .sev-medium { background:rgba(224,123,0,.18); color:var(--orange); border:1px solid rgba(224,123,0,.4); }
  .sev-low { background:rgba(61,96,112,.35); color:var(--text-dim); }

  .validity { display:inline-block; padding:2px 9px; border-radius:3px; font-size:9px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; white-space:normal; word-break:break-word; }
  .validity-live { background:var(--red); color:#fff; }
  .validity-revoked { background:rgba(61,96,112,.35); color:var(--text-dim); }
  .validity-unknown { background:rgba(224,123,0,.18); color:var(--orange); border:1px solid rgba(224,123,0,.4); }

  .hosts { padding:12px 48px 48px; }
  details.group { margin:8px 48px; background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); }
  details.group > summary { cursor:pointer; padding:12px 16px; display:flex; align-items:center; gap:12px; list-style:none; }
  details.group > summary::-webkit-details-marker { display:none; }
  .gtoggle { width:22px; height:22px; flex:none; display:inline-flex; align-items:center; justify-content:center; border:1px solid var(--border); border-radius:4px; background:var(--surface2); color:var(--teal-lt); font:700 15px/1 'Share Tech Mono',monospace; }
  .gtoggle::before { content:"+"; }
  details.group[open] > summary .gtoggle::before { content:"\\2212"; }
  details.group > summary:hover .gtoggle { border-color:var(--teal-lt); color:#fff; }
  details.more { display:block; margin-top:4px; }
  details.more > summary { cursor:pointer; display:inline-block; list-style:none; font-size:11px; font-weight:700; color:var(--teal-lt); border:1px solid var(--border); border-radius:999px; padding:1px 10px; }
  details.more > summary::-webkit-details-marker { display:none; }
  details.more > summary:hover { color:#fff; border-color:var(--teal-lt); }
  details.more .m-open { display:none; }
  details.more[open] .m-open { display:inline; }
  details.more[open] .m-closed { display:none; }
  details.more[open] > summary { margin-bottom:6px; }
  details.more.more-block { margin-top:10px; }
  .group-title { font-size:12px; font-weight:900; letter-spacing:.06em; text-transform:uppercase; color:var(--teal-lt); }
  details.group .table-wrap { padding:0 16px 16px; }
  details.group .sec-note, details.group .empty { padding-left:16px; padding-right:16px; }
  .hosts-inner { padding:4px 16px 16px; }
  .host-search { display:block; width:100%; max-width:320px; margin:0 0 8px; background:var(--bg); border:1px solid var(--border); color:var(--text); padding:7px 14px; border-radius:var(--radius); font-size:12px; font-family:'Lato',sans-serif; outline:none; }
  .host-search:focus { border-color:var(--teal-lt); }
  .host-search::placeholder { color:var(--muted); }
  details.host { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); margin:6px 0; padding:8px 14px; }
  details.host[open] { border-color:var(--teal-lt); }
  details.host summary { cursor:pointer; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  details.host summary a { font-family:'Share Tech Mono',monospace; color:#fff; font-size:12px; }
  .badge { font-size:10px; font-weight:700; padding:2px 9px; border-radius:999px; border:1px solid var(--border); background:var(--surface2); color:var(--text-dim); }
  .url { margin:10px 0 0 4px; }
  .url a { font-family:'Share Tech Mono',monospace; font-size:11px; word-break:break-all; }
  .url ul { margin:4px 0 0; padding-left:22px; color:var(--text-dim); font-size:11px; font-family:'Share Tech Mono',monospace; }

  .footer { text-align:center; padding:24px 48px; font-size:11px; color:var(--muted); letter-spacing:.04em; border-top:1px solid var(--border); }
  .footer a { color:var(--text-dim); border-bottom:1px solid var(--muted); padding-bottom:1px; }
  @media (max-width:700px) { .header,.stats,.alert,.table-wrap,.hosts,.toolbar,.sec-title,.sec-note,details.group { padding-left:18px; padding-right:18px; margin-left:0; margin-right:0; } .alert { margin:0 18px 8px; } h1 { font-size:30px; } #search { width:100%; margin-left:0; } }
"""

HTML_SCRIPT = """
  let sevFilter = 'all', query = '';
  function applyFilters() {
    let visible = 0;
    document.querySelectorAll('#findings tbody tr.frow').forEach(r => {
      const okSev = sevFilter === 'all' || r.dataset.sev === sevFilter;
      const okQ = !query || r.textContent.toLowerCase().includes(query);
      const show = okSev && okQ;
      r.classList.toggle('hidden', !show);
      if (show) visible++;
    });
    const nm = document.getElementById('no-match');
    if (nm) nm.style.display = visible === 0 ? 'block' : 'none';
  }
  function setSev(s, btn) {
    sevFilter = s;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active', 'active-danger'));
    btn.classList.add(s === 'critical' || s === 'high' ? 'active-danger' : 'active');
    applyFilters();
  }
  function setQuery(v) { query = v.toLowerCase(); applyFilters(); }
  function filterHosts(v) {
    v = v.toLowerCase();
    document.querySelectorAll('details.host').forEach(d => {
      const hide = !!v && !d.textContent.toLowerCase().includes(v);
      d.classList.toggle('hidden', hide);
      if (v && !hide) d.open = true;
    });
  }
  function showTab(name, btn) {
    document.getElementById('tab-all').classList.toggle('hidden-tab', name !== 'all');
    document.getElementById('tab-group').classList.toggle('hidden-tab', name !== 'group');
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }
"""


def alert_item_html(sev, cat, origins, matches):
    match_html, risk_html = render_matches_with_risk(cat, matches, 4)
    risk_row = f'<div class="alert-risk">{risk_html}</div>' if risk_html else ""
    return (
        f'<li class="alert-item"><span class="sev sev-{sev}">{sev.upper()}</span>'
        f'<strong>{esc(cat)}</strong><div class="alert-origin">{render_matches(origins, 2)}</div>'
        f'<div class="alert-match">{match_html}</div>{risk_row}</li>\n'
    )


def render_html(scanner: Scanner, path: str):
    scanner.build_findings()
    crit, high, med, low = (scanner.cnt(s) for s in ("critical", "high", "medium", "low"))
    total = crit + high + med + low
    esc_in = esc(scanner.input)

    out = io.StringIO()
    out.write("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
    out.write('<meta charset="UTF-8"/>\n<meta name="viewport" content="width=device-width,initial-scale=1"/>\n')
    out.write("<title>Hardcoded Secrets Report</title>\n")
    out.write('<link rel="preconnect" href="https://fonts.googleapis.com"/>\n')
    out.write('<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin/>\n')
    out.write('<link href="https://fonts.googleapis.com/css2?family=Lato:wght@300;400;700;900&family=Share+Tech+Mono&display=swap" rel="stylesheet"/>\n')
    out.write(f"<style>{HTML_STYLE}</style>\n</head>\n<body>\n\n")

    out.write('<div class="header">\n  <div class="header-inner">\n')
    out.write('    <div class="logo">&#9632; Secure Ideas · Professionally Evil</div>\n')
    out.write('    <h1>Hardcoded <span class="red">Secrets</span> Scanner</h1>\n')
    out.write(
        f'    <div class="subtitle">\n      Mobile Binary Secrets &amp; Endpoint Report &nbsp;&middot;&nbsp; v{esc(SCRIPT_VERSION)}\n'
        f"      &nbsp;&middot;&nbsp;\n"
        f'      <a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">{AUTHOR}</a>\n'
        f"      &nbsp;&middot;&nbsp;\n"
        f'      <a href="{ORG_URL}" target="_blank" rel="noopener noreferrer">{ORG}</a>\n'
        f"    </div>\n"
    )
    out.write(f'    <div class="subtitle">{esc_in} &nbsp;&middot;&nbsp; {esc(datetime.datetime.now())}</div>\n')
    out.write("  </div>\n</div>\n")

    out.write('<div class="stats">\n')
    out.write(f'  <div class="stat-card danger"><div class="stat-label">Critical</div><div class="stat-value">{crit}</div></div>\n')
    out.write(f'  <div class="stat-card danger"><div class="stat-label">High</div><div class="stat-value">{high}</div></div>\n')
    out.write(f'  <div class="stat-card warn"><div class="stat-label">Medium</div><div class="stat-value">{med}</div></div>\n')
    out.write(f'  <div class="stat-card neutral"><div class="stat-label">Low</div><div class="stat-value">{low}</div></div>\n')
    out.write("</div>\n")

    critical_findings = [f for f in scanner.findings if f[1] == "critical"]
    if critical_findings:
        n = len(critical_findings)
        out.write('<div class="alert alert-danger"><div class="alert-title">&#9888; Critical findings - needs attention</div>\n')
        out.write(
            f'<div class="alert-sub">{n} critical finding{"" if n == 1 else "s"}. '
            f"High/medium/low findings are in All findings below.</div>\n<ul class=\"alert-list\">\n"
        )
        for _rank, sev, cat, origins, matches in critical_findings[:10]:
            out.write(alert_item_html(sev, cat, origins, matches))
        out.write("</ul>\n")
        if n > 10:
            rest = n - 10
            out.write(
                f'<details class="more more-block"><summary><span class="m-closed">+ {rest} more</span>'
                f'<span class="m-open">&minus; less</span></summary><ul class="alert-list">\n'
            )
            for _rank, sev, cat, origins, matches in critical_findings[10:]:
                out.write(alert_item_html(sev, cat, origins, matches))
            out.write("</ul></details>\n")
        out.write("</div>\n")
    elif total > 0:
        out.write(
            '<div class="alert alert-ok"><div class="alert-title">&#10003; No critical findings</div>'
            f'<div class="alert-sub">{high} high &middot; {med} medium &middot; {low} low '
            "&mdash; see All findings below.</div></div>\n"
        )
    else:
        out.write(
            '<div class="alert alert-ok"><div class="alert-title">&#10003; No findings</div>'
            '<div class="alert-sub">Nothing matched the secret, token or endpoint rules. '
            "This is triage, not proof of absence.</div></div>\n"
        )

    out.write(
        '<div class="tabbar">\n'
        '  <button class="tab-btn active" id="tabbtn-all" onclick="showTab(\'all\',this)">All Findings</button>\n'
        '  <button class="tab-btn" id="tabbtn-group" onclick="showTab(\'group\',this)">By Group</button>\n'
        "</div>\n"
    )

    out.write('<div class="tab-panel" id="tab-all">\n')
    out.write('<div class="sec-title">All findings (merged, worst first)</div>\n')
    if total > 0:
        out.write(
            '<div class="toolbar">\n'
            '  <button class="filter-btn active" onclick="setSev(\'all\',this)">All</button>\n'
            '  <button class="filter-btn" onclick="setSev(\'critical\',this)">Critical</button>\n'
            '  <button class="filter-btn" onclick="setSev(\'high\',this)">High</button>\n'
            '  <button class="filter-btn" onclick="setSev(\'medium\',this)">Medium</button>\n'
            '  <button class="filter-btn" onclick="setSev(\'low\',this)">Low</button>\n'
            '  <input id="search" type="text" placeholder="Search all findings…" oninput="setQuery(this.value)"/>\n'
            "</div>\n"
            '<div class="table-wrap">\n  <table id="findings">\n'
            "    <thead><tr><th>Severity</th><th>Category</th><th>Origin file</th><th>Match</th>"
            "<th>Risk</th><th>Validity</th></tr></thead>\n    <tbody>\n"
        )
        for _rank, sev, cat, origins, matches in scanner.findings:
            hot = " row-hot" if sev in ("critical", "high") else ""
            match_html, risk_html = render_matches_with_risk(cat, matches, 25)
            validity_val = scanner.validity.get((cat, matches), "")
            validity_html = f'<span class="validity validity-{slugify(validity_val.split(" ")[0])}">{esc(validity_val)}</span>' if validity_val else ""
            out.write(
                f'<tr class="frow{hot}" data-sev="{sev}"><td><span class="sev sev-{sev}">{sev.upper()}</span></td>'
                f"<td>{esc(cat)}</td><td class=\"td-mono\">{render_matches(origins, 3)}</td>"
                f'<td class="td-match">{match_html}</td><td class="td-match">{risk_html}</td>'
                f'<td class="td-match">{validity_html}</td></tr>\n'
            )
        out.write("    </tbody></table></div>\n")
        out.write(
            '<div id="no-match" class="empty" style="display:none">No findings match this filter. '
            "Click <strong>All</strong> to see everything.</div>\n"
        )
    else:
        out.write('<div class="empty">(none)</div>\n')
    out.write("</div>\n")  # /tab-all

    out.write('<div class="tab-panel hidden-tab" id="tab-group">\n')
    out.write('<div class="sec-title">Findings by group</div>\n')
    for sec, title, _body in scanner.sections:
        gtitle = esc(title)
        if sec != 4:
            gcount = sum(1 for r in scanner.section_rows if r[0] == sec)
            out.write(
                f'<details class="group" id="g{sec}"><summary><span class="gtoggle"></span>'
                f'<span class="group-title">{gtitle}</span> <span class="badge">{gcount}</span></summary>\n'
            )
            if gcount > 0:
                cat_col = "<th>Category</th>" if sec == 2 else ""
                risk_col = "<th>Risk</th>" if sec == 2 else ""
                out.write(f'<div class="table-wrap"><table><thead><tr><th>Severity</th>{cat_col}<th>Origin file</th><th>Match</th>{risk_col}</tr></thead><tbody>\n')
                for s2, sev, cat, origin, match in scanner.section_rows:
                    if s2 != sec:
                        continue
                    hot = " row-hot" if sev in ("critical", "high") else ""
                    catcell = f"<td>{esc(cat)}</td>" if sec == 2 else ""
                    if sec == 2:
                        base, risk = split_risk(match)
                        risk = risk_note_for(cat, risk)
                        match_cell = linkify(base)
                        risk_cell = f'<td class="td-match">{esc(risk)}</td>' if risk else '<td class="td-match"></td>'
                    else:
                        match_cell = linkify(match)
                        risk_cell = ""
                    out.write(
                        f'<tr class="frow{hot}" data-sev="{sev}"><td><span class="sev sev-{sev}">{sev.upper()}</span></td>'
                        f'{catcell}<td class="td-mono">{esc(origin)}</td><td class="td-match">{match_cell}</td>{risk_cell}</tr>\n'
                    )
                out.write("</tbody></table></div>\n")
            else:
                out.write('<div class="empty">(none)</div>\n')
            out.write("</details>\n")

    # Section 4 group (hosts) - always rendered, regardless of whether other sections had PKG
    out.write(
        f'<details class="group" id="g4"><summary><span class="gtoggle"></span>'
        f'<span class="group-title">4. Unique HTTP/HTTPS hosts (full URLs and files in {esc(scanner.args.urls_out)})</span> '
        f'<span class="badge">{scanner.host_count}</span></summary>\n'
    )
    out.write(
        '<div class="sec-note">Each URL appears once, with the files that contain it. Links open the live URL: '
        "only follow them for targets you are authorized to test.</div>\n"
    )
    out.write(
        '<div class="hosts-inner"><input class="host-search" type="text" '
        'placeholder="Filter hosts / URLs / files…" oninput="filterHosts(this.value)"/>'
    )
    if scanner.triples:
        nu = {}
        seen_u = set()
        for host, url, _origin in scanner.triples:
            if (host, url) not in seen_u:
                seen_u.add((host, url))
                nu[host] = nu.get(host, 0) + 1

        cur_host = None
        cur_url = None
        for host, url, origin in scanner.triples:
            if host != cur_host:
                if cur_host is not None:
                    out.write("</ul></div></details>\n")
                cur_host = host
                cur_url = None
                n = nu[host]
                out.write(
                    f'<details class="host"><summary><a href="{esc(host)}" target="_blank" rel="noopener noreferrer">'
                    f'{esc(host)}</a> <span class="badge">{n} URL{"" if n == 1 else "s"}</span></summary>\n'
                )
            if url != cur_url:
                if cur_url is not None:
                    out.write("</ul></div>\n")
                cur_url = url
                out.write(f'<div class="url"><a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(url)}</a><ul>\n')
            out.write(f"<li>{esc(origin)}</li>\n")
        if cur_host is not None:
            out.write("</ul></div></details>\n")
    else:
        out.write('<div class="empty" style="padding-left:0">(none)</div>\n')
    out.write("</div></details>\n")
    out.write("</div>\n")  # /tab-group

    out.write(f'<div class="footer">\n  Generated by find_secrets.py v{esc(SCRIPT_VERSION)} &nbsp;&middot;&nbsp;\n')
    out.write(f'  <a href="{AUTHOR_URL}" target="_blank" rel="noopener noreferrer">{AUTHOR}</a>\n')
    out.write("  &nbsp;&middot;&nbsp;\n")
    out.write(f'  <a href="{ORG_URL}" target="_blank" rel="noopener noreferrer">{ORG}</a>\n')
    out.write("</div>\n\n")
    out.write(f"<script>{HTML_SCRIPT}</script>\n</body>\n</html>\n")

    Path(path).write_text(out.getvalue(), encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-o", dest="output", default=None)
    parser.add_argument("-u", dest="urls_out", default=None)
    parser.add_argument("-H", dest="html_out", default="")
    parser.add_argument("-J", dest="json_out", default="")
    parser.add_argument("-S", dest="sarif_out", default="")
    parser.add_argument("-x", dest="user_exclude", default="")
    parser.add_argument("-a", dest="all_", action="store_true")
    parser.add_argument("-f", dest="fail_threshold", default="")
    parser.add_argument("-V", dest="validate", action="store_true")
    parser.add_argument("--no-validate", dest="no_validate", action="store_true")
    parser.add_argument("-h", dest="help", action="store_true")
    parser.add_argument("input", nargs="?", default="")
    try:
        return parser.parse_args(argv)
    except SystemExit:
        usage(sys.stderr)
        sys.exit(1)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)

    if args.help:
        usage(sys.stdout)
        return 0

    if args.fail_threshold and args.fail_threshold not in ("critical", "high", "medium", "low", "any"):
        print(
            f"Invalid -f value: '{args.fail_threshold}' (expected critical|high|medium|low|any)",
            file=sys.stderr,
        )
        return 1

    if not args.input:
        usage(sys.stdout)
        return 1
    if not os.path.isfile(args.input):
        print(f"File not found: {args.input}", file=sys.stderr)
        return 1

    print_banner(sys.stderr)
    print("", file=sys.stderr)

    apply_all_flag(args.all_)

    # -o/-u are opt-in now: if the person asked for -H/-J/-S, don't also litter
    # the directory with secrets_findings.txt/urls_found.txt unless they asked
    # for those too. With no structured output requested at all, fall back to
    # writing the plain-text report/URL list (so a bare run still produces
    # something).
    any_structured = bool(args.html_out or args.json_out or args.sarif_out)
    want_text_report = args.output is not None or not any_structured
    want_urls_file = args.urls_out is not None or not any_structured
    if args.output is None:
        args.output = "secrets_findings.txt"
    if args.urls_out is None:
        args.urls_out = "urls_found.txt"

    scanner = Scanner(args)
    workdir = tempfile.mkdtemp(prefix="find_secrets_")
    try:
        ok = scanner.extract(workdir)
        if not ok:
            write_no_files_report(scanner, args.output)
            return 0

        with Heartbeat("Classifying findings"):
            scanner.build_sections()
        with Heartbeat("Extracting and validating URLs"):
            scanner.build_urls()
        if want_urls_file:
            scanner.write_urls_file(args.urls_out)

        scanner.validity = run_validation_interactive(scanner, args.validate, args.no_validate)

        if want_text_report:
            write_text_report(scanner, args.output)

        if args.html_out:
            with Heartbeat("Rendering HTML report"):
                render_html(scanner, args.html_out)
        if args.json_out:
            with Heartbeat("Rendering JSON report"):
                render_json(scanner, args.json_out)
        if args.sarif_out:
            with Heartbeat("Rendering SARIF report"):
                render_sarif(scanner, args.sarif_out)

        print("")
        if want_text_report:
            print(f"Report saved to:   {args.output}")
        if want_urls_file:
            print(f"URL list saved to: {args.urls_out}")
        if args.html_out:
            print(f"HTML report saved to: {args.html_out}")
        if args.json_out:
            print(f"JSON report saved to: {args.json_out}")
        if args.sarif_out:
            print(f"SARIF report saved to: {args.sarif_out}")
        print(f"Findings (sections 0-3): {scanner.total}")
        print(f"URLs: {scanner.url_count} valid and unique across {scanner.host_count} hosts ({scanner.invalid_count} invalid discarded)")

        exit_code = 0
        if args.fail_threshold:
            scanner.build_findings()
            thr_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "any": 3}[args.fail_threshold]
            fail_count = sum(1 for f in scanner.findings if f[0] <= thr_rank)
            if fail_count > 0:
                print(
                    f"[!] {fail_count} finding(s) at or above severity '{args.fail_threshold}' - failing due to -f",
                    file=sys.stderr,
                )
                exit_code = 2
        return exit_code
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())