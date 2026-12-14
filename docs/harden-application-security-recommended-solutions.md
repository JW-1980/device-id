# Harden Application Security — Recommended Solutions

This document compiles all 12 recommended (rank 1) technical solution specifications from the **Harden Application Security** loop for `JW-1980/device-id`. Solutions are ordered by priority (**P2** first, followed by **P3**), and each specification preserves its full context, proposed changes, requirements, constraints, acceptance criteria, and evidence sources.

## Table of Contents

### P2

1. [Reject state tags on claim containers](#1-reject-state-tags-on-claim-containers) — *Problem: State tags on claim containers bypass verdict scoring*
2. [Add length-prefixed framing to PHP and collector canonicalisers](#2-add-length-prefixed-framing-to-php-and-collector-canonicalisers) — *Problem: Unframed strings cause device key collisions*
3. [Validate numeric widths in fontFallback.base before string conversion](#3-validate-numeric-widths-in-fontfallbackbase-before-string-conversion) — *Problem: Nested arrays in font claims trigger PHP warning*

### P3

4. [Enforce strict end-of-string PCRE anchors in input validators](#4-enforce-strict-end-of-string-pcre-anchors-in-input-validators) — *Problem: Unanchored PCRE validators allow trailing newlines in inputs*
5. [Require verified protectedGecko check in SmartSignals::privateMode](#5-require-verified-protectedgecko-check-in-smartsignalsprivatemode) — *Problem: Private mode check trusts unverified Gecko flag*
6. [Compare claimed UA engine family directly in ja4_vs_ua](#6-compare-claimed-ua-engine-family-directly-in-ja4_vs_ua) — *Problem: Dual-token User-Agent bypasses JA4 contradiction rule*
7. [Gate tz_utc_vs_language_region on protectedGecko evidence](#7-gate-tz_utc_vs_language_region-on-protectedgecko-evidence) — *Problem: Unverified Gecko flag silences UTC timezone rule*
8. [Preserve omission challenge floor and ignore weight-zero rules in ModelScorer](#8-preserve-omission-challenge-floor-and-ignore-weight-zero-rules-in-modelscorer) — *Problem: Bounded model scorer bypasses omission challenge band*
9. [Enforce same-origin URLs in collector requests](#9-enforce-same-origin-urls-in-collector-requests) — *Problem: Browser collector leaks XSRF tokens across origins*
10. [Validate run identifiers before writing dataset files](#10-validate-run-identifiers-before-writing-dataset-files) — *Problem: Capture scripts allow path traversal in run IDs*
11. [Validate WebGPU identifiers in DeviceComponents](#11-validate-webgpu-identifiers-in-devicecomponents) — *Problem: Unvalidated WebGPU claims corrupt GPU matching*
12. [Default missing country column in ASN TSV parser](#12-default-missing-country-column-in-asn-tsv-parser) — *Problem: Three-column row in IPtoASN feed crashes refresh*

---

## 1. Reject state tags on claim containers

**Priority:** P2 | **Problem:** State tags on claim containers bypass verdict scoring

### 1. Context and objectives

-   Problem statement: Claim containers carrying `"state": "unavailable"` or `"state": "error"` without `"value"` silence contradiction rules in `src/Rules/EnvironmentConsistency.php:L3008-L3032` while counting as reported in `src/Scoring/ProbeOmission.php:L140-L158` and `src/Scoring/ConfidenceScorer.php:L283-L292`. An unauthenticated client can drop a `block` verdict of 97 to `pass` with score 0, 0 omitted probes, and 99 confidence.
-   Business goal: Preserve contradiction scoring, server-derived integrity checks, confidence penalties, and gated omission challenges against forged claim envelopes.
-   Hypothesis: Treating `tier1`, `tier2`, `integrity`, and `integrity.data` strictly as associative container maps eliminates the parser differential across every ingest and scoring path.
-   Success metrics:
    -   `ClientClaimsEnvelope::parse` rejects envelopes where `tier1`, `tier2`, `integrity`, or `integrity.data` is not an associative map or carries a `ProbeEnvelope` `state` key.
    -   Direct array callers of `EnvironmentConsistency::read` and `DeviceKeyDeriver::stabilise` never collapse container maps when reading probe paths.
    -   Existing honest browser captures and unit suites pass without coverage or verdict regressions.

### 2. User scenarios

-   Scenario: Honest browser visitor submits tier-1 and tier-2 claim envelopes
    -   User intent: Complete registration, password reset, or sign-in while individual browser APIs succeed or fail with `{state: "unavailable"}`.
    -   Desired experience: Individual failed probes still unwrap to `null` in rules and earn half coverage credit without rejecting the envelope.
-   Scenario: Automated client injects `"state": "unavailable"` on top-level claim containers
    -   User intent: Hide JS-versus-transport contradictions and tamper data while keeping 100% probe presence for the omission gate.
    -   Desired experience: Envelope parsing rejects the malformed container shape, and direct scorer calls still evaluate all sibling probes and penalties.

### 3. Functional requirements

-   Requirement 1: Validate `claims.tier1`, `claims.tier2`, `claims.integrity`, and `claims.integrity.data` in `src/Envelope/ClientClaimsEnvelope.php:L102-L131`. Reject list arrays, scalars, and maps carrying a `state` key with a named rejection reason.
-   Requirement 2: Traverse container segments (`tier1`, `tier2`, `integrity`, and `integrity.data`) as plain maps in `src/Rules/EnvironmentConsistency.php:L3008-L3032`. Apply `ProbeEnvelope::unwrap` in `src/Support/ProbeEnvelope.php:L36-L52` only to individual probe nodes and deeper sub-results.
-   Requirement 3: Align container reads in `src/Keys/DeviceKeyDeriver.php:L259-L273`, `src/ProbeRegistry.php:L229-L244`, `src/Scoring/ProbeOmission.php:L140-L158`, and `src/Scoring/ConfidenceScorer.php:L283-L292` so every reader sees the same plain map.

### 4. Constraints and guardrails

-   Individual probes inside `tier1`, `tier2`, and `integrity.data` must continue to support both v3 `{state: "unavailable"|"error"}` failure tags and v2 `{state: "ok", value: ...}` wrappers.
-   Tier-2 envelopes that send `tier1: {}` (`[]` after `json_decode`) in `src/Envelope/ClientClaimsEnvelope.php:L187-L198` must remain accepted as empty maps.
-   Rejection reasons in `ClientClaimsEnvelope::parse` must stay fixed internal codes and never echo client-controlled strings.

### 5. Acceptance criteria

-   `ClientClaimsEnvelope::parse` rejects any v1, v2, or v3 envelope whose `claims.tier1`, `claims.tier2`, `claims.integrity`, or `claims.integrity.data` contains a `state` key or a non-empty list.
-   Calling `VerdictScorer::score`, `ConfidenceScorer::score`, and `ProbeOmission::measure` directly on a decoded `$claims` array with `"state" => "unavailable"` on `tier1` or `integrity.data` still fires the underlying contradiction rules and confidence penalties.
-   Running the verification check below against the engine either rejects the tagged envelopes in `ClientClaimsEnvelope::parse` or preserves the `block` verdict and confidence penalties:

```php
$fixture = json_decode((string) file_get_contents('tests/Fixtures/fingerprint/claims-chromium.json'), true, 64, JSON_THROW_ON_ERROR);
$taggedTier1 = ['state' => 'unavailable'] + $fixture['tier1'];
$taggedIntegrity1 = ['findings' => [], 'data' => ['state' => 'unavailable'] + $fixture['integrity']['data']];
$parsed = ClientClaimsEnvelope::parse(json_encode([
    'v' => 3, 'nonce' => str_repeat('A', 43), 'slot' => 'tier1',
    'probes' => ProbeRegistry::PROBE_SET, 'digest' => '',
    'claims' => ['tier1' => $taggedTier1, 'integrity' => $taggedIntegrity1],
], JSON_THROW_ON_ERROR));
assert($parsed->envelope === null);
```

### Evidence Sources

- **[envelope_parse_claims_validation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L102-L131 validates the top-level claims map without checking container state tags.
- **[environment_consistency_path_unwrap]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3008-L3032 unwraps ProbeEnvelope at every segment including container names.
- **[probe_envelope_unwrap_semantics]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/ProbeEnvelope.php#L36-L52 returns null for non-ok state tags without requiring a value key.
- **[device_key_deriver_tier1_unwrap]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L259-L273 unwraps claims.tier1 through ProbeEnvelope::unwrap.
- **[collector_container_wire_format]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L196-L256 emits tier1, tier2, and integrity.data as plain objects and wraps only failed individual probes.

---

## 2. Add length-prefixed framing to PHP and collector canonicalisers

**Priority:** P2 | **Problem:** Unframed strings cause device key collisions

### 1. Goal and root cause

-   Root cause: `Canonicaliser::canonicalise` in `src/Canonicaliser.php:L62-L65` and `canonicalise` in `resources/js/collector/canonical.ts:L124-L140` write raw strings as `s:` without byte lengths and join container items in `src/Canonicaliser.php:L85-L109` with unescaped commas. An untrusted string leaf can inject comma-separated map or list tokens, colliding `DeviceKeyDeriver::derive` and `DeviceKeyDeriver::hardwareIdentity` in `src/Keys/DeviceKeyDeriver.php:L177-L251` while omitting keys checked by `EnvironmentConsistency`.
-   Goal: Make canonical serialisation injective in PHP and TypeScript so distinct claim trees never produce identical canonical strings or HMAC keys.

### 2. Proposed changes

1.  Length-prefix strings and map keys in `src/Canonicaliser.php`
    -   Prefix strings in `src/Canonicaliser.php:L62-L65` with UTF-8 byte length as `'s:'.strlen($value).':'.$value`.
    -   Include entry counts and the byte length of each key in `src/Canonicaliser.php:L98-L109` as `'m:'.count($parts).'{...}'` with `strlen($key).':'.$key`.
2.  Update collector framing in `resources/js/collector/canonical.ts`
    -   Prefix strings and symbols in `resources/js/collector/canonical.ts:L124-L126` with UTF-8 byte length from `TextEncoder`.
    -   Include element counts on arrays and objects and prefix object keys with byte length in `resources/js/collector/canonical.ts:L129-L140`.
3.  Refresh golden digests and add regression tests
    -   Re-record `GOLDEN` in `tools/golden-check.php:L354-L707` with `--record` and update literal expectations in `resources/js/collector/__tests__/collector.spec.ts:L181-L190`.
    -   Add PHPUnit and Vitest assertions in `tests/Unit/ProbeSetTest.php:L236-L245` and `resources/js/collector/__tests__/collector.spec.ts:L151-L191` using the proof inputs:

```php
$structured = ['tier1' => ['environment' => ['identity' => ['platform' => 'Linux x86_64', 'userAgent' => 'Mozilla/N', 'webdriver' => false]]]];
$forged = ['tier1' => ['environment' => ['identity' => ['platform' => 'Linux x86_64,"userAgent":s:Mozilla/N,"webdriver":b0']]]];
$this->assertNotSame((new DeviceKeyDeriver)->derive($structured)?->key, (new DeviceKeyDeriver)->derive($forged)?->key);
$this->assertNotSame(Canonicaliser::canonicalise(['marker_alpha', [1, 'marker_beta']]), Canonicaliser::canonicalise(['marker_alpha,l:2[d:i1', 'marker_beta]']));
```

### 3. Blast radius and edge cases

-   Blast radius: The new canonical format re-keys `DeviceKeyDeriver::derive`, `DeviceKeyDeriver::hardwareKey`, `DeviceKeyDeriver::hardwareIdentity`, `Canonicaliser::digest`, and `claimDigest` across stored observations and `tools/golden-check.php:L354-L707`. Rule weights, `EnvironmentConsistency`, `ProbeOmission`, and `ClientClaimsEnvelope` stay unchanged.
-   Edge cases: Use UTF-8 byte length in both PHP (`strlen`) and TypeScript (`new TextEncoder().encode(value).byteLength`) so non-ASCII currency and calendar strings stay consistent. Handle empty strings (`s:0:`) and strings containing colons, commas, braces, brackets, quotes, and null bytes without escaping ambiguities.

### Evidence Sources

- **[php_canonicaliser_unframed_strings]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Canonicaliser.php#L62-L109
- **[device_key_deriver_hmac_callers]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L177-L251
- **[collector_canonical_ts_mirror]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/canonical.ts#L124-L140
- **[golden_check_pinned_digests]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/golden-check.php#L354-L707
- **[probe_set_canonical_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ProbeSetTest.php#L236-L245
- **[collector_spec_canonical_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/collector.spec.ts#L151-L191

---

## 3. Validate numeric widths in fontFallback.base before string conversion

**Priority:** P2 | **Problem:** Nested arrays in font claims trigger PHP warning

### 1. Goal and root cause

-   Root cause: In `src/Rules/EnvironmentConsistency.php:L2293-L2323`, the `render_surfaces_stubbed` rule checks `is_array($base)` and passes untrusted `tier2.fontFallback.base` values straight to `array_map('strval', $base)`. Nested arrays accepted by `src/Envelope/ClientClaimsEnvelope.php:L58-L131` trigger PHP `E_WARNING` (`Array to string conversion`) at `src/Rules/EnvironmentConsistency.php:L2305` and coerce distinct arrays to `'Array'`.
-   Goal: Reject non-numeric entries in `tier2.fontFallback.base` before string conversion so `VerdictScorer::score` and `EnvironmentConsistency::contradictionsWith` never emit warnings or misclassify nested arrays.

### 2. Proposed changes

1.  Validate `fontFallback.base` element types in `src/Rules/EnvironmentConsistency.php`
    -   In `src/Rules/EnvironmentConsistency.php:L2299-L2307`, verify every element of `$base` satisfies `(is_int($width) || is_float($width)) && is_finite((float) $width)`.
    -   Return `null` immediately before `array_map('strval', $base)` when any element in `$base` is not a finite `int` or `float`.
2.  Keep caller paths aligned across `src/Rules/EnvironmentConsistency.php`
    -   Confirm that `contradictions` (`src/Rules/EnvironmentConsistency.php:L563-L568`) and `contradictionsWith` (`src/Rules/EnvironmentConsistency.php:L579-L620`) both run the guarded `render_surfaces_stubbed` rule.
3.  Add regression tests in `tests/Unit/LightpandaDetectionTest.php`
    -   Add a test with `failOnWarning="true"` (`phpunit.xml:L7`) verifying nested arrays in `tier2.fontFallback.base` emit zero warnings and return no `render_surfaces_stubbed` hit:

```php
$attackBody = json_encode([
    'v' => 3,
    'nonce' => str_repeat('A', 43),
    'slot' => 'tier2',
    'digest' => '',
    'claims' => [
        'tier2' => [
            'fontMetrics' => ['count' => 0],
            'gpu' => ['webgl' => null, 'webgpu' => null],
            'fontFallback' => [
                'base' => [[1], [2], [3], [4]],
                'resolve' => array_fill(0, 8, ['collides' => [0, 1, 2, 3]]),
            ],
        ],
    ],
], JSON_THROW_ON_ERROR);
$parsed = ClientClaimsEnvelope::parse($attackBody);
$claims = ProbeRegistry::stripDisabled($parsed->envelope->signalClaims(), ProbeRegistry::disabled());
$verdict = (new VerdictScorer(new EnvironmentConsistency()))->score($claims, new TransportIntegrityResult());
```

### 3. Blast radius and edge cases

-   Blast radius: This change touches only the `render_surfaces_stubbed` rule in `src/Rules/EnvironmentConsistency.php:L2293-L2323`. Honest captures and Lightpanda red-team fixtures send numeric widths from `resources/js/collector/value-probes.ts:L1634-L1637` and keep identical verdicts.
-   Edge cases: Reject `array`, `null`, `bool`, and `string` elements in `fontFallback.base` cleanly by returning `null` so malformed probes cannot trigger warnings or false positives.

### Evidence Sources

- **[render_surfaces_stubbed_strval]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2293-L2323 calls array_map('strval', $base) on untrusted tier2.fontFallback.base without checking element types.
- **[sibling_scalar_narrowing]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L870-L874 narrows untrusted array elements before converting them to strings.
- **[envelope_leaf_and_depth_budget]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L58-L131 parses untrusted JSON claims up to depth 24 and 1,000 leaves.
- **[collector_font_fallback_probe]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1621-L1655 populates fontFallback.base with numeric canvas text widths.
- **[lightpanda_detection_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/LightpandaDetectionTest.php#L162-L218 tests render_surfaces_stubbed behavior across layout cases.

---

## 4. Enforce strict end-of-string PCRE anchors in input validators

**Priority:** P3 | **Problem:** Unanchored PCRE validators allow trailing newlines in inputs

### 1. Context and objectives

-   Problem statement: Untrusted inputs ending in a trailing line feed pass strict regex validators in `src/Envelope/ClientClaimsEnvelope.php:L87`, `src/Rules/IntegrityFindings.php:L114`, `src/Keys/DeviceComponents.php:L380-L998`, and `src/Signals/AccountNovelty.php:L184` because PHP PCRE `$` matches before a trailing `\n`. This lets raw newlines enter nonces, finding codes, stored device components, and novelty baselines.
-   Business goal: Enforce single-line input validation across all untrusted boundaries in `DeviceId` so downstream logs, caches, storage, and matchers receive only strict allowlisted characters.
-   Hypothesis: Replacing unanchored `$` with `\z` or adding the PCRE `D` modifier across every allowlist validator will reject all trailing-newline inputs with zero regression on valid traffic.
-   Success metrics:
    -   Every targeted validator rejects inputs with a trailing `\n`.
    -   Existing PHPUnit, golden fixture, and standalone verification suites pass without changes to honest client payloads.
    -   `DeviceComponents::bitsDistance` and `AccountNovelty::assess` no longer receive newline-tainted strings from validated inputs.

### 2. User scenarios

-   Scenario: Client submits a claims envelope with a trailing newline in its nonce or claims
    -   User intent: A tampered or buggy client sends a JSON body containing `"nonce": "<43-chars>\n"`, `"code": "inert_marker\n"`, or `"bits": "1010\n"`.
    -   Desired experience: `ClientClaimsEnvelope::parse` rejects the envelope with `missing_or_malformed_nonce`, `IntegrityFindings::reported` drops the malformed code, and `DeviceComponents::fromClaims` returns `null` for malformed components.
-   Scenario: Honest browser submits a valid claims envelope
    -   User intent: A normal browser submits a valid 43-character base64url nonce, snake_case finding codes, and bitstrings without control characters.
    -   Desired experience: Every validator accepts the input identically to current behavior.

### 3. Functional requirements

-   Requirement 1: Update `ClientClaimsEnvelope::parse` at `src/Envelope/ClientClaimsEnvelope.php:L87` to use `\z` or the `D` modifier on the nonce regex so only exact 43-byte base64url strings pass.
-   Requirement 2: Update `IntegrityFindings::CODE_PATTERN` at `src/Rules/IntegrityFindings.php:L114` to use `\z` or `D` so finding codes with trailing newlines are rejected.
-   Requirement 3: Update all nine allowlist regexes in `src/Keys/DeviceComponents.php` (`gpuMath` at `L380-L381`, `keyboard` at `L403`, `gpuCaps` at `L438`, `codecsHw` at `L469` and `L478`, `display` at `L768`, `fonts` at `L859`, `bits` at `L919`, `voices` at `L983`, and `decoders` at `L998`) to use `\z` or `D`.
-   Requirement 4: Update `AccountNovelty::clean` at `src/Signals/AccountNovelty.php:L184-L185` to use `\z` or `D` on the country and language regexes.
-   Requirement 5: Audit and update remaining untrusted or boundary allowlist regexes in `src/` that use `$` without `D` or `\z`, including `src/Rules/EnvironmentConsistency.php:L1480`, `src/Transport/RawHeaderCapture.php:L133`, `src/Transport/Ja4.php:L61-L63`, and `src/Scoring/ConfidenceScorer.php:L118`.
-   Requirement 6: Add PHPUnit regression tests covering trailing `\n` rejection for `ClientClaimsEnvelope::parse`, `IntegrityFindings::reported`, `DeviceComponents::fromClaims`, and `AccountNovelty::assess`.

### 4. Constraints and guardrails

-   Preserve zero runtime dependencies and standalone PHP 8.2+ compatibility (`php tools/prove-standalone.php` must pass).
-   Do not silently `trim()` untrusted inputs in `ClientClaimsEnvelope::parse` or `DeviceComponents`, because the package contract requires rejecting malformed inputs rather than repairing them.
-   Prefer `\z` or the `D` modifier consistently across `src/` so future regex additions follow one clear convention.

### 5. Acceptance criteria

-   Running `vendor/bin/phpunit`, `php tools/golden-check.php`, and `php tools/prove-standalone.php` passes with zero failures.
-   All trailing-newline verification checks fail closed (reject the input). Key verification checks from the proof script:

```php
$parsed = ClientClaimsEnvelope::parse(json_encode([
    'v' => 3, 'slot' => 'tier1', 'nonce' => str_repeat('a', 43) . "\n",
    'claims' => [
        'integrity' => ['findings' => [['code' => "inert_marker\n"]]],
        'tier2' => ['scripts' => ['bits' => "1010\n"], 'decoders' => ['h264' => "111\n", 'vp9' => "111\n", 'av1' => "111\n"]],
    ],
], JSON_THROW_ON_ERROR));
// Expected after fix: $parsed->ok() === false (reason: missing_or_malformed_nonce)
// Expected after fix: IntegrityFindings::reported($claims) === []
// Expected after fix: $components['scripts'] === null && $components['decoders'] === null
// Expected after fix: AccountNovelty::assess([['country' => 'US', 'at' => 1700000000]], ['country' => "US\n"], 1700000100)->new === []
```

### Evidence Sources

- **[client_claims_envelope_nonce_regex]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L86-L89
- **[integrity_findings_code_pattern]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/IntegrityFindings.php#L114-L177
- **[device_components_regex_validators]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L380-L998
- **[account_novelty_clean_regex]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/AccountNovelty.php#L180-L189
- **[secondary_boundary_regexes]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1480, https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/RawHeaderCapture.php#L133, https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/Ja4.php#L61-L63, https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L118

---

## 5. Require verified protectedGecko check in SmartSignals::privateMode

**Priority:** P3 | **Problem:** Private mode check trusts unverified Gecko flag

### 1. Goal and root cause

-   Root cause: `src/Signals/SmartSignals.php:L215` suppresses Gecko private-mode detection when `EnvironmentConsistency::protectedGecko($claims, $transport) || EnvironmentConsistency::claimsGeckoProtection($claims)` is true. Because `protectedGecko()` (`src/Rules/EnvironmentConsistency.php:L2867-L2870`) requires `claimsGeckoProtection()` and `engineEvidence()['gecko']`, the logical OR lets an unverified `resistance.rfp` or `resistance.tor` flag bypass full SpiderMonkey mark and transport checks.
-   Goal: Require `EnvironmentConsistency::protectedGecko($claims, $transport)` alone in `SmartSignals::privateMode()`, so only verified protected Gecko browsers are exempted from private-mode detection.

### 2. Proposed changes

1.  Remove `claimsGeckoProtection()` fallback in `src/Signals/SmartSignals.php`
    -   Update the Gecko exemption guard at `src/Signals/SmartSignals.php:L215` to check `EnvironmentConsistency::protectedGecko($claims, $transport)` only.
    -   This enforces complete SpiderMonkey marks, Gecko header UA, absence of `Sec-CH-UA` headers, and non-contradicting JA4 profiles before returning `null`.
2.  Add unit tests in `tests/Unit/SmartSignalsTest.php`
    -   Verify `SmartSignals::privateMode()`, `SmartSignals::features()`, and `private_mode_with_other_signals` still detect private mode when `resistance.rfp` or `resistance.tor` is unverified.
    -   Add a test confirming `SmartSignals::privateMode()` still returns `null` when `EnvironmentConsistency::protectedGecko($claims, $transport)` is true.

#### Verification check

Run a PHP check against `src/autoload.php` with partial Gecko marks (`internalError: true`, `stackShape: 'none'`, `errorOwnProps: ''`), `storageProfile.opfs = 'security'`, and `integrity.data.resistance.rfp = true`:

```php
$protectedGecko = EnvironmentConsistency::protectedGecko($testClaims, $transport); // false
$testPrivate = SmartSignals::privateMode($testClaims, $transport);
$testFeatures = SmartSignals::features($testClaims, $network, $transport);
$testVerdict = $scorer->score($testClaims, $transport, network: $network);
// After fix: $testPrivate['likely'] === true, $testFeatures['sig_private_mode'] === 1.0,
// and 'private_mode_with_other_signals' is in $testVerdict->reasons.
```

### 3. Blast radius and edge cases

-   Blast radius: The change touches `SmartSignals::privateMode()` and its two callers, `SmartSignals::features()` (`src/Signals/SmartSignals.php:L249`) and `private_mode_with_other_signals` (`src/Rules/EnvironmentConsistency.php:L2591`). Genuine Firefox `resistFingerprinting` and Tor Browser visits with complete SpiderMonkey marks and matching transport headers still satisfy `protectedGecko()` and remain silent.
-   Edge cases: Callers omitting `$transport` receive an empty `TransportIntegrityResult`, which treats absent headers as neutral so genuine Gecko claims still pass `engineEvidence()['gecko']`. Clients with complete SpiderMonkey marks but a contradicting `Sec-CH-UA` header or non-Gecko JA4 now fail `protectedGecko()` and no longer suppress private-mode detection.

### Evidence Sources

- **[smart_signals_private_mode]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L201-L218
- **[protected_gecko_helper]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2867-L2920
- **[private_mode_rule_caller]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2588-L2606
- **[smart_signals_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SmartSignalsTest.php#L309-L349

---

## 6. Compare claimed UA engine family directly in ja4_vs_ua

**Priority:** P3 | **Problem:** Dual-token User-Agent bypasses JA4 contradiction rule

### 1. Goal and root cause

-   Root cause: In `src/Rules/EnvironmentConsistency.php:L1666-L1688`, the `ja4_vs_ua` rule computes `$claimed = self::uaEngineFamily($ua)` and then discards it. Instead of comparing `$claimed` to `$family`, it returns `null` when any substring token or the WebKit `Version/` plus `Safari/` branch matches `$family`. A dual-token User-Agent like `Firefox/155.0 Chrome/153.0` silences the rule against a Chromium JA4 while `uaEngineFamily()` classifies it as `gecko`.
-   Goal: Make `ja4_vs_ua` compare `$claimed === $family` directly so any User-Agent whose resolved engine family contradicts the measured JA4 profile fires the rule.

### 2. Proposed changes

1.  Replace the token loop in `src/Rules/EnvironmentConsistency.php`
    -   In `src/Rules/EnvironmentConsistency.php:L1666-L1688`, remove the `foreach` substring loop, the redundant `gecko` check, and the `webkit` `Version/` plus `Safari/` branch.
    -   Return `null` when `$claimed === $family`, and return the contradiction message otherwise, matching `ua_vs_engine` in `src/Rules/EnvironmentConsistency.php:L1754-L1763`.
2.  Add unit tests for dual-token bypasses and honest browsers
    -   Add PHPUnit tests confirming single-token Firefox and dual-token `Firefox/155.0 Chrome/153.0` or `Firefox/155.0 Edg/1` fire against a Chromium JA4.
    -   Confirm `Version/17.0 Safari/605.1.15 Firefox/155.0` fires against a WebKit JA4, while honest Chrome, Edge, Opera, Firefox, Safari, Android WebView, and iOS Chrome (`CriOS/`) stay silent.
3.  Verify with the local proof check
    -   Run a PHP verification check against `ClientClaimsEnvelope::parse()`, `TransportIntegrity::analyse()`, and `VerdictScorer::score()` to confirm both dual-token cases now fire `ja4_vs_ua`:

```php
Config::use(['transport_integrity' => ['ja4_profiles' => [
    't13d1516h2_8daaf6152771_cb7bf5808d99' => 'chromium',
    't13d2014h2_a09f3c656075_14788d8d241b' => 'webkit',
]]]);
// Both UAs resolve to 'gecko' via uaEngineFamily() and must fire 'ja4_vs_ua':
$chromiumBypass = 'Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0 Chrome/153.0';
$webkitBypass   = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15 Firefox/155.0';
```

### 3. Blast radius and edge cases

-   Blast radius: Only the `ja4_vs_ua` closure in `src/Rules/EnvironmentConsistency.php:L1644-L1690` changes. Deployments without `transport_integrity.ja4_profiles`, requests without a JA4 witness, and requests whose UA names no known engine (`$claimed === null`) remain silent.
-   Edge cases: Honest Chrome, Edge, Opera, and Android WebView User-Agents include `Safari/` or `Version/` with `Chrome/`, and `uaEngineFamily()` (`src/Rules/EnvironmentConsistency.php:L3338-L3356`) resolves them to `chromium`. Honest iOS Chrome (`CriOS/`) resolves to `webkit`, which also removes an existing false positive against WebKit JA4 profiles.

### Evidence Sources

- **[ja4_vs_ua_rule]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1644-L1690
- **[ua_engine_family_helper]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3338-L3356
- **[ua_vs_engine_reference_pattern]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1745-L1765
- **[check_registry_ja4_weight]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L110

---

## 7. Gate tz_utc_vs_language_region on protectedGecko evidence

**Priority:** P3 | **Problem:** Unverified Gecko flag silences UTC timezone rule

### 1. Goal and root cause

-   Root cause: The `tz_utc_vs_language_region` rule in `src/Rules/EnvironmentConsistency.php:L2196-L2217` calls `self::claimsGeckoProtection($c)` at `src/Rules/EnvironmentConsistency.php:L2203` instead of `self::protectedGecko($c, $t)`. That helper checks only raw client-asserted `integrity.data.resistance.rfp` and `resistance.tor` booleans (`src/Rules/EnvironmentConsistency.php:L2916-L2920`), so a non-Gecko client on a tier-2 envelope can silence the rule without triggering `resistance_vs_engine` (`src/Rules/EnvironmentConsistency.php:L1956-L1982`).
-   Goal: Enforce the shared `protectedGecko()` engine-evidence gate in `tz_utc_vs_language_region` so only clients with verified Gecko evidence can silence the rule.

### 2. Proposed changes

1.  Replace `claimsGeckoProtection` with `protectedGecko` in `src/Rules/EnvironmentConsistency.php`
    -   Update `src/Rules/EnvironmentConsistency.php:L2203` inside the `tz_utc_vs_language_region` closure from `self::claimsGeckoProtection($c)` to `self::protectedGecko($c, $t)`. This matches every other Gecko-exempted rule in `src/Rules/EnvironmentConsistency.php` (`L711`, `L1917`, `L1939`, `L2176`, `L2295`, `L2421`, `L2512`, `L2531`, `L2539`).
2.  Update and expand unit tests in `tests/Unit/AgentShapeRulesTest.php`
    -   Update `the_accept_language_header_wins_and_resist_fingerprinting_is_silent` at `tests/Unit/AgentShapeRulesTest.php:L273-L280` so the honest RFP fixture provides Gecko User-Agent and complete SpiderMonkey `engineIdentity` marks. Add a negative test asserting that a Chrome or standalone tier-2 envelope with `resistance.rfp = true` still emits `tz_utc_vs_language_region`.
3.  Verify against the proof check
    -   Run `vendor/bin/phpunit` and verify that parsing a v3 tier-2 envelope with `timeZone: "UTC"`, `Accept-Language: en-US`, and `integrity.data.resistance.rfp: true` still emits `tz_utc_vs_language_region`:

```php
$parsed = ClientClaimsEnvelope::parse(json_encode([
    'v' => 3, 'nonce' => str_repeat('a', 43), 'slot' => 'tier2', 'digest' => '',
    'claims' => [
        'tier2' => ['intl' => ['state' => 'ok', 'value' => ['resolved' => ['timeZone' => 'UTC']]]],
        'integrity' => ['data' => ['resistance' => ['rfp' => true]]],
    ],
], JSON_THROW_ON_ERROR));
$verdict = (new VerdictScorer(new EnvironmentConsistency()))
    ->score($parsed->envelope->signalClaims(), new TransportIntegrityResult([], ['accept_language' => 'en-US']));
// Expected after fix: in_array('tz_utc_vs_language_region', $verdict->reasons, true) === true
```

### 3. Blast radius and edge cases

-   Blast radius: Affects only `tz_utc_vs_language_region` (weight 6 in the `locale` evidence group). Honest Firefox RFP and Tor Browser merged claim sets carry complete SpiderMonkey marks, a Gecko User-Agent, and no Client Hints headers, so `self::protectedGecko($c, $t)` continues to silence the rule for them.
-   Edge cases: Standalone tier-2 envelopes have `tier1` stripped by `ClientClaimsEnvelope::signalClaims()` (`src/Envelope/ClientClaimsEnvelope.php:L187-L198`), so `protectedGecko()` returns `false` on unmerged tier-2 payloads. This matches the documented behavior in `src/Keys/DeviceComponents.php:L329-L332`, where tier-2 protection status comes from the merged observation or device row rather than self-asserted tier-2 flags.

### Evidence Sources

- **[tz_utc_rule_unverified_flag]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2196-L2217
- **[protected_gecko_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2867-L2920
- **[tier2_signal_claims_strip]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L187-L198
- **[agent_shape_rules_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/AgentShapeRulesTest.php#L255-L280

---

## 8. Preserve omission challenge floor and ignore weight-zero rules in ModelScorer

**Priority:** P3 | **Problem:** Bounded model scorer bypasses omission challenge band

### 1. Goal and root cause

-   Root cause: `ModelScorer::opinion` and `ModelScorer::boundedAdjustment` keep weight-zero `confidence_omission` entries in `$rules`, so zero-contradiction visits receive negative adjustments (`src/Scoring/ModelScorer.php:L159-L165`, `src/Scoring/ModelScorer.php:L214-L253`). `ModelScorer::apply` then delegates to `VerdictScorer::merged`, which recomputes the band from `bandFor($score)` alone and overwrites `challenge` from `ProbeOmission::apply` (`src/Scoring/ModelScorer.php:L180-L190`, `src/Scoring/VerdictScorer.php:L141-L168`, `src/Scoring/ProbeOmission.php:L318-L363`).
-   Goal: Keep zero-contradiction visits untouched in `ModelScorer` and preserve at least the `challenge` band whenever `confidence_omission` is present on a verdict.

### 2. Proposed changes

1.  Ignore weight-zero entries when checking contradictions in `src/Scoring/ModelScorer.php`
    -   Update `ModelScorer::boundedAdjustment` at `src/Scoring/ModelScorer.php:L214-L218` to return `[0, false]` when `$rulesWeight <= 0` or no rule has positive weight.
    -   Keep Bound 3 intact across `shadow`, `advise`, and `bounded` modes when weight-zero codes like `confidence_omission` or `transport_agent_self_identified` appear (`src/CheckRegistry.php:L119`).
2.  Preserve the omission `challenge` floor in `src/Scoring/ModelScorer.php`
    -   Update `ModelScorer::apply` at `src/Scoring/ModelScorer.php:L180-L190` after calling `$this->scorer->merged(...)`.
    -   When `$merged->hasReason(ProbeOmission::CODE)` holds and `$merged->band` is `pass` or `elevated`, construct a `Verdict` with `Verdict::BAND_CHALLENGE` and keep `$merged->score` and `$merged->disagreements` unchanged.
3.  Add regression tests in `tests/Unit/Model/ModelScorerTest.php`
    -   Assert in `tests/Unit/Model/ModelScorerTest.php:L106-L237` that zero-contradiction omission verdicts keep `adjustmentWeight === 0` and `band === 'challenge'`.
    -   Assert that positive or negative adjustments on multi-rule omission verdicts never lower `band` below `challenge`.
    -   Run this check from the local proof script to verify the scoring pipeline:

```php
$gatedVerdict = ProbeOmission::apply($rulesVerdict, $omissionRecord, 'register');
$scored = new ScoredClaims($gatedVerdict, $confidence, [], 0, $gatedVerdict->reasons, $omissionRecord, [], count($effectiveIntegrity), $effectiveIntegrity);
[$finalVerdict, $opinion] = ModelScorer::fromConfig($verdictScorer, 1793491200)->score($scored);
assert($finalVerdict->band === Verdict::BAND_CHALLENGE);
```

### 3. Blast radius and edge cases

-   Blast radius: Changes touch `ModelScorer::boundedAdjustment`, `ModelScorer::apply`, and `ModelScorer::score` (`src/Scoring/ModelScorer.php:L180-L253`). Score reconstructibility (`score === scoreFor(totalWeight())`), Bound 4 (`block` prevention), transport floors, and `shadow` or `advise` logging stay unchanged.
-   Edge cases: Allowed traffic (`$verdict->isAllowed()`) must continue to stay at `pass` without adjustment (`src/Scoring/ModelScorer.php:L183`). Rules-only `block` verdicts that also carry `confidence_omission` must keep `block` rather than dropping to `challenge`.

### Evidence Sources

- **[model_scorer_apply]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L180-L190: ModelScorer::apply calls VerdictScorer::merged and overwrites the challenge band set by ProbeOmission::apply.
- **[model_scorer_bounded_adjustment]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L159-L165 and https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L214-L253: ModelScorer::opinion keeps weight-zero entries in $rules and boundedAdjustment checks $rules === [] rather than positive rule weight.
- **[probe_omission_apply]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L318-L363: ProbeOmission::apply records weight-zero confidence_omission and elevates pass or elevated bands to challenge without changing score.
- **[verdict_scorer_merged]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L141-L168: VerdictScorer::merged recomputes band strictly from bandFor($score).
- **[check_registry_weight_zero]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L119: CheckRegistry defines weight-zero logged codes such as transport_agent_self_identified.
- **[model_scorer_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Model/ModelScorerTest.php#L106-L237: Existing unit tests pinning ModelScorer bounds in bounded mode.

---

## 9. Enforce same-origin URLs in collector requests

**Priority:** P3 | **Problem:** Browser collector leaks XSRF tokens across origins

### 1. Goal and root cause

-   Root cause: In `resources/js/collector/transport.ts:L153-L199` and `resources/js/collector/index.ts:L492-L540`, the collector attaches `X-XSRF-TOKEN` from `document.cookie` without checking the endpoint origin. In `resources/js/collector/boot.ts:L71-L120`, `initFingerprint` also reads endpoint URLs from `document.body.dataset` without origin validation.
-   Goal: Block cross-origin collector requests so `X-XSRF-TOKEN` and device claims never leave the page origin.

### 2. Proposed changes

1.  Add a shared origin helper in `resources/js/shared/xsrf.ts`
    -   Add `isSameOriginUrl(url: string): boolean` in `resources/js/shared/xsrf.ts:L32-L57` to parse `new URL(url, window.location.href)` and match `window.location.origin`.
    -   Reject opaque `null` origins, invalid URLs, and protocols other than `http:` or `https:`.
2.  Block cross-origin sends in `resources/js/collector/transport.ts`
    -   Check `isSameOriginUrl(url)` at the top of `post` in `resources/js/collector/transport.ts:L153-L185` before reading `xsrfToken()` or calling `fetch`.
    -   Return `{ sent: false, reason: 'threw' }` when the check fails so public `SendFailure` types stay compatible.
    -   Accept an optional `url` in `claimHeaders` at `resources/js/collector/transport.ts:L191-L199` and omit `X-XSRF-TOKEN` when `url` is cross-origin.
3.  Block cross-origin challenges and boot URLs
    -   Check `isSameOriginUrl(challengeUrl)` in `requestChallenge` at `resources/js/collector/index.ts:L509-L540` before calling `CHALLENGE_HEADERS()` or `fetch`.
    -   Validate `challengeUrl` and `claimsUrl` in `initFingerprint` at `resources/js/collector/boot.ts:L71-L120` before starting collection.
4.  Add unit tests and verify cross-origin blocking
    -   Add unit tests in `resources/js/collector/__tests__/boot.spec.ts` and `resources/js/collector/__tests__/collector.spec.ts` for cross-origin, protocol-relative, and opaque-origin URLs.
    -   Verify in Vitest and Playwright that cross-origin HTML attributes and direct calls never send `X-XSRF-TOKEN`:

```js
document.cookie = 'XSRF-TOKEN=inert-canary-xsrf-token-value; Path=/';
document.body.dataset.fingerprintPurpose = 'signin';
document.body.dataset.fingerprintChallengeUrl = `${originB}/challenge`;
document.body.dataset.fingerprintClaimsUrl = `${originB}/claims`;
await initFingerprint();
await requestChallenge(`${originB}/direct-challenge`, 'signin');
// Assert zero requests to originB carry x-xsrf-token
```

### 3. Blast radius and edge cases

-   Blast radius: All collector network paths (`initFingerprint`, `collectAndSendDetailed`, `collectAndSend`, `collectAndConfirm`, `reportDeclined`, `requestChallenge`, `sendClaims`, and `sendDecline`) share this guard. Default relative URLs such as `/security/fingerprint/challenge` and `/security/fingerprint/claims` continue to work without changes.
-   Edge cases: Documents with an opaque `null` origin (such as sandboxed `iframe` or `data:` pages) must fail closed and send nothing. Existing callers that call `claimHeaders()` with no arguments keep receiving headers for same-origin use.

### Evidence Sources

- **[transport_claim_headers]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L153-L199: post() and claimHeaders() attach X-XSRF-TOKEN without verifying a same-origin URL.
- **[collector_request_challenge]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L492-L540: CHALLENGE_HEADERS() and requestChallenge() send X-XSRF-TOKEN without verifying a same-origin challengeUrl.
- **[collector_boot_dataset]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/boot.ts#L71-L120: initFingerprint() reads challenge and claims URLs from document.body.dataset.
- **[shared_xsrf_reader]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/shared/xsrf.ts#L32-L57: xsrfToken() reads and URL-decodes XSRF-TOKEN from document.cookie.

---

## 10. Validate run identifiers before writing dataset files

**Priority:** P3 | **Problem:** Capture scripts allow path traversal in run IDs

### 1. Goal and root cause

-   Root cause: `CaptureAnalysis::toDataset` in `tools/capture/CaptureAnalysis.php:L72-L100` copies `$run['id']` without checking characters or path segments. `tools/capture/engine-report.php:L105-L116`, `tools/redteam/report.php:L79-L86`, and `tools/ml/make-dataset.php:L33-L35` append `$record['id']` directly to `file_put_contents` paths, which allows `../` traversal.
-   Goal: Validate every capture `id` at parse time and confine all dataset and fixture writes inside their target directories.

### 2. Proposed changes

1.  Validate run identifiers in `CaptureAnalysis`
    -   Add `CaptureAnalysis::assertSafeId` in `tools/capture/CaptureAnalysis.php:L72-L100` and call it inside `CaptureAnalysis::toDataset`.
    -   Require a non-empty string that matches `/\A[A-Za-z0-9][A-Za-z0-9._-]{0,199}\z/` with no `..` sequence, or throw `RuntimeException`.
2.  Guard CLI dataset and fixture writers
    -   Call `CaptureAnalysis::assertSafeId` on `$run['id']` at loop entry in `tools/capture/engine-report.php:L63-L76`, `tools/redteam/report.php:L47-L53`, and `tools/ml/make-dataset.php:L26-L35`.
    -   Resolve each target directory with `realpath` and verify that the output path stays inside that directory before `file_put_contents`.
3.  Add unit and CLI regression checks
    -   Add PHPUnit tests in `tests/Unit/CaptureFixturesTest.php:L76-L90` that assert `CaptureAnalysis::toDataset` rejects `../`, slashes, backslashes, and non-string identifiers.
    -   Verify that the CLI scripts reject traversal inputs with this local check from the proof:

    ```bash
    php tools/capture/engine-report.php "$WORK/nested/cap" "--save-fixtures=$WORK/nested/fixtures"
    php tools/redteam/report.php "$WORK/nested/rt" "--save-fixtures=$WORK/nested/fixtures"
    php tools/ml/make-dataset.php "$WORK/in" "$WORK/nested/out"
    test ! -f "$WORK/nested/canary-capture.json" && test ! -f "$WORK/canary-capture.json"
    test ! -f "$WORK/nested/canary-redteam.json" && test ! -f "$WORK/canary-redteam.json"
    test ! -f "$WORK/canary-ml.json"
    ```

### 3. Blast radius and edge cases

-   Blast radius: This change affects `tools/capture/CaptureAnalysis.php`, `tools/capture/engine-report.php`, `tools/redteam/report.php`, and `tools/ml/make-dataset.php`. All shipped fixtures under `tests/Fixtures/fingerprint/captures`, `tests/Fixtures/fingerprint/redteam`, and `tests/Fixtures/ml/dataset` use alphanumeric identifiers with dots and hyphens, so valid runs continue to pass.
-   Edge cases: Reject the reserved stem `expectations` for `--save-fixtures` writes so a crafted run cannot overwrite `tests/Fixtures/fingerprint/redteam/expectations.json`. Also validate incomplete runs in `tools/capture/engine-report.php:L65-L73` before `engine-report.php` writes `$run['id']` into `report.md` and `report.json`.

### Evidence Sources

- **[capture_analysis_to_dataset]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L72-L100 copies $run['id'] into the dataset record without validating path characters.
- **[engine_report_file_writes]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/engine-report.php#L105-L116 concatenates $record['id'] directly into dataset and --save-fixtures file_put_contents paths.
- **[redteam_report_file_writes]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/redteam/report.php#L79-L86 concatenates $record['id'] directly into dataset and --save-fixtures file_put_contents paths.
- **[ml_make_dataset_file_writes]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/ml/make-dataset.php#L33-L35 concatenates $record['id'] directly into the output directory file_put_contents path.
- **[capture_fixtures_unit_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/CaptureFixturesTest.php#L76-L90 loads and validates committed capture dataset fixtures.
- **[redteam_expectations_fixture]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/fingerprint/redteam/expectations.json stores red-team expectations in the same folder as saved red-team fixtures.

---

## 11. Validate WebGPU identifiers in DeviceComponents

**Priority:** P3 | **Problem:** Unvalidated WebGPU claims corrupt GPU matching

### 1. Goal and root cause

-   Root cause: `DeviceComponents::gpu` in `src/Keys/DeviceComponents.php:L928-L936` joins `tier2.gpu.webgpu.vendor` and `architecture` with `/` without length or character checks. A slash in `vendor` corrupts prefix splitting in `src/Matching/DeviceMatcher.php:L425-L434`, overwrites stored GPUs in `src/Keys/DeviceComponents.php:L487-L507`, and collides `hardwareIdentity` in `src/Keys/DeviceKeyDeriver.php:L233-L251`.
-   Goal: Enforce bounded WebGPU identifier syntax in `DeviceComponents::gpu` and reject malformed `webgpu:` tokens in `DeviceMatcher::agreement`.

### 2. Proposed changes

1.  Validate WebGPU strings in `src/Keys/DeviceComponents.php`
    -   Keep the WebGL fallback in `src/Keys/DeviceComponents.php:L928-L941` only when `tier2.gpu.webgpu` is `null` or `vendor` trims to `""`.
    -   Return `null` if `vendor` or `architecture` is not a string matching `/^[a-z0-9][a-z0-9._-]{0,63}$/` after `trim` and `strtolower` (allowing empty `architecture`).
2.  Guard WebGPU parsing in `src/Matching/DeviceMatcher.php`
    -   Validate `substr($mine, 7)` and `substr($other, 7)` in `src/Matching/DeviceMatcher.php:L425-L434` against `/^[a-z0-9][a-z0-9._-]{0,63}\/(?:[a-z0-9][a-z0-9._-]{0,63})?$/` before comparing or splitting on `/`, returning `null` otherwise.
3.  Add regression tests in `tests/Unit/DeviceComponentsTest.php` and `tests/Unit/DeviceMatcherCrossEngineTest.php`
    -   Verify slash-injected, non-ASCII, and 512-byte WebGPU strings with the check below:

    ```php
    $inert = $parseAndDerive(['vendor' => '/inert-marker', 'architecture' => 'test']);
    $collA = $parseAndDerive(['vendor' => 'nvidia/inert', 'architecture' => 'v1']);
    $long = $parseAndDerive(['vendor' => str_repeat('a', 512), 'architecture' => 'test']);
    assert($inert['keys']->components['gpu'] === null);
    assert($collA['keys']->components['gpu'] === null);
    assert($long['keys']->components['gpu'] === null);
    assert(DeviceComponents::merge(['gpu' => 'webgpu:nvidia/ada'], $inert['keys']->components)['gpu'] === 'webgpu:nvidia/ada');
    ```

### 3. Blast radius and edge cases

-   Blast radius: `DeviceComponents::fromClaims`, `DeviceKeyDeriver::keys`, `DeviceKeyDeriver::hardwareIdentity`, and `DeviceMatcher::match` continue to produce identical `webgpu:<vendor>/<architecture>` strings for valid adapter identifiers in W3C WebGPU such as `apple/metal-3`, `nvidia/ada`, `amd/rdna-3`, and `intel/gen-12`.
-   Edge cases: Keep the WebGL fallback when Firefox sends empty WebGPU strings (`vendor: ""`), and allow empty or `null` `architecture` when `vendor` is valid (`webgpu:apple/`). Return `null` in `DeviceMatcher::agreement` for legacy stored `webgpu:/` rows (`tests/Unit/DeviceMatcherCrossEngineTest.php:L164-L172`).

### Evidence Sources

- **[device_components_gpu_unvalidated]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L928-L936: DeviceComponents::gpu concatenates unvalidated WebGPU vendor and architecture strings with '/'.
- **[device_components_merge_overwrite]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L487-L507: DeviceComponents::merge replaces a stored component whenever the fresh component is non-null.
- **[device_matcher_webgpu_agreement]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L425-L434: DeviceMatcher::agreement splits webgpu strings on '/' and returns null when the vendor prefix is empty.
- **[hardware_identity_derivation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L233-L251: DeviceKeyDeriver::hardwareIdentity hashes HARDWARE_IDENTITY components including gpu.
- **[cross_engine_empty_vendor_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/DeviceMatcherCrossEngineTest.php#L164-L172: an_empty_vendor_is_no_evidence documents WebGL fallback for empty WebGPU strings.

---

## 12. Default missing country column in ASN TSV parser

**Priority:** P3 | **Problem:** Three-column row in IPtoASN feed crashes refresh

### 1. Goal and root cause

-   Root cause: `NetworkDatabase::parseAsnTsv` in `src/Network/NetworkDatabase.php:L271-L296` allows three-column TSV rows at `src/Network/NetworkDatabase.php:L279`, but passes undefined `$parts[3]` to `trim` at `src/Network/NetworkDatabase.php:L289` under `strict_types=1`. Any three-column row in `ip2asn-combined.tsv.gz` throws an uncaught `TypeError` and aborts `src/Network/NetworkDatabase.php:L129-L143` and `tools/network/refresh.php:L123`.
-   Goal: Parse three-column IPtoASN rows with the `'--'` fallback country code and keep `NetworkDatabase::refreshStale` fail-safe across all feeds.

### 2. Proposed changes

1.  Default the fourth column in `src/Network/NetworkDatabase.php`
    -   Replace `trim($parts[3])` with `trim($parts[3] ?? '')` at `src/Network/NetworkDatabase.php:L289` to match `$parts[4] ?? ''` at `src/Network/NetworkDatabase.php:L287`.
    -   Keep the check at `src/Network/NetworkDatabase.php:L290-L292` so missing country values map to `'--'` as documented at `src/Network/NetworkDatabase.php:L46`.
2.  Guard feed refresh calls in `src/Network/NetworkDatabase.php`
    -   Wrap each fetch and store attempt in `src/Network/NetworkDatabase.php:L105-L119` in a `Throwable` catch block that continues to the next URL.
    -   Ensure a single broken feed marks only that key as `'failed'` in `src/Network/NetworkDatabase.php:L129-L143`.
3.  Add regression tests in `tests/Unit/Network/NetworkDatabaseTest.php`
    -   Test three-column and four-column rows in `tests/Unit/Network/NetworkDatabaseTest.php:L261-L270` and verify `refreshStale` in `tests/Unit/Network/NetworkDatabaseTest.php:L172-L188` updates `bad_asn_list`.
    -   Run this verification check derived from the local proof script against `NetworkDatabase::refreshStale`:

        ```php
        $threeColTsv = rtrim($asnTsv, "\r\n") . "\n1.0.4.0\t1.0.7.255\t13335\n";
        $bodies['https://iptoasn.com/data/ip2asn-combined.tsv.gz'] = gzencode($threeColTsv);
        $result = $database->refreshStale();
        assert($result['iptoasn'] === 'refreshed' && $result['bad_asn_list'] === 'refreshed');
        assert($database->lookup('1.0.4.1')->asn === 13335 && $database->lookup('1.0.4.1')->registrationCountry === null);
        ```

### 3. Blast radius and edge cases

-   Blast radius: The change touches only `src/Network/NetworkDatabase.php` and `tests/Unit/Network/NetworkDatabaseTest.php`. Existing binary shard formats in `src/Network/NetworkDatabase.php:L176-L188` and cached lookup paths in `NetworkDatabase::lookup` stay unchanged.
-   Edge cases: A three-column row stores `'--'` for registration country, which `src/Network/NetworkDatabase.php:L181-L182` already converts back to `null` on lookup. A truncated download with fewer than `$minimumRecords` valid ranges still returns `false` at `src/Network/NetworkDatabase.php:L426-L428` and preserves cached shards.

### Evidence Sources

- **[parse_asn_tsv_missing_column_default]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L271-L296 permits 3-column TSV rows at line 279 and calls trim($parts[3]) without null coalescing at line 289
- **[asn_country_sentinel_format]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L46-L47 and https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L181-L182 document and decode '--' when an ASN row has no country
- **[refresh_stale_pipeline]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L91-L143 and https://github.com/JW-1980/device-id/blob/HEAD/tools/network/refresh.php#L122-L129 execute sequential feed refreshes without catching TypeError
- **[network_database_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Network/NetworkDatabaseTest.php#L172-L188 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Network/NetworkDatabaseTest.php#L261-L270 test truncated downloads and malformed ASN rows
