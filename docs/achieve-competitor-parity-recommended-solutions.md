# Achieve Competitor Parity — Recommended Solutions

This document compiles all 12 recommended (rank 1) technical solution specifications from the **Achieve Competitor Parity** loop for `jw-1980/device-id`. Solutions are ordered by priority (**P1** first, followed by **P2**), and each specification preserves its full context, scenarios, requirements, constraints, acceptance criteria, and evidence sources.

## Table of Contents

### P1

1. [Declarative composite rules engine with review dispositions](#1-declarative-composite-rules-engine-with-review-dispositions) — *Problem: Missing composite rules vs Fingerprint and minFraud*
2. [Stateful cache challenge store and ingest coordinator](#2-stateful-cache-challenge-store-and-ingest-coordinator) — *Problem: Missing server ingest coordinator vs Fingerprint*

### P2

3. [Score trusted behavior in v3 envelopes](#3-score-trusted-behavior-in-v3-envelopes) — *Problem: Unscored behavior and headed bots vs Castle*
4. [Curated ASN registries and multi-box country bounds](#4-curated-asn-registries-and-multi-box-country-bounds) — *Problem: VPN and impossible-travel blindspots vs Fingerprint*
5. [Add sharded relay feed to NetworkDatabase](#5-add-sharded-relay-feed-to-networkdatabase) — *Problem: Missing iCloud Private Relay detection vs Fingerprint*
6. [Normalize provider email aliases and forwarding subdomains](#6-normalize-provider-email-aliases-and-forwarding-subdomains) — *Problem: Incomplete email alias normalization vs MaxMind minFraud*
7. [Enforce probe failure contracts and server floors](#7-enforce-probe-failure-contracts-and-server-floors) — *Problem: API deletion and omission bypasses vs Fingerprint*
8. [Add transport timeouts, retries, and refcounted probes](#8-add-transport-timeouts-retries-and-refcounted-probes) — *Problem: Missing collector timeouts and retries vs Fingerprint*
9. [Verify crawlers via vendor feeds and reverse DNS](#9-verify-crawlers-via-vendor-feeds-and-reverse-dns) — *Problem: Unverified DuckDuckBot and social crawlers vs Fingerprint*
10. [Pass transport options and worker URL overrides](#10-pass-transport-options-and-worker-url-overrides) — *Problem: Laravel-coupled collector headers and worker vs Fingerprint*
11. [Align engine detection for iOS WebKit User-Agents](#11-align-engine-detection-for-ios-webkit-user-agents) — *Problem: CriOS and iOS WebView mismatches vs Fingerprint*
12. [Verify Web Bot Auth with Ed25519 directories](#12-verify-web-bot-auth-with-ed25519-directories) — *Problem: Unverified Web Bot Auth vs Fingerprint*

---

## 1. Declarative composite rules engine with review dispositions

**Priority:** P1 | **Problem:** Missing composite rules vs Fingerprint and minFraud

### 1. Context and objectives

-   Problem statement: `VerdictScorer` weights single checks only (`src/Scoring/VerdictScorer.php:L78-L130`) and leaves 38 soft signals in `ReasonCatalogue` unweighted (`src/Reasons/ReasonCatalogue.php:L45-L89`). Operators lack multi-signal rules from [Fingerprint Rules Engine](https://docs.fingerprint.com/docs/rules-engine.md) and review outcomes from [MaxMind minFraud Dispositions](https://dev.maxmind.com/minfraud/working-with-transaction-dispositions/).
-   Business goal: Enable fraud operators to configure, shadow-test, and promote multi-signal custom rules and dispositions without PHP code deployments.
-   Hypothesis: Declarative `AND` and `OR` rules with `weight`, `manual_review`, and `allow` outcomes will stop real-browser abuse and prevent false challenges on known devices.
-   Success metrics:
    -   Operators catch multi-account abuse visits that combine `email_disposable`, `net_hosting`, and `vel_burst` instead of passing them at score 12.
    -   Operators de-escalate or allow returning visitors with `acct_known_device` while preserving hard transport floors (`src/Scoring/ModelScorer.php:L245-L250`).
    -   Operators evaluate candidate composite rules in `shadow` mode via `Config` (`src/Support/Config.php:L107-L120`) with zero application redeployments.

### 2. User scenarios

-   Scenario: Stopping multi-account signup abuse from real browsers
    -   User intent: A fraud operator wants to challenge or hold signups that combine a disposable email, a hosting network, and a signup burst.
    -   Desired experience: The operator adds an active entry in `fingerprint.custom_rules` (`README.md:L729-L731`) with an `all` group and a `manual_review` or `+35` weight action. `CustomRulesEngine` escalates the visit out of `pass` and surfaces the rule code in `ReasonCatalogue::explain()` (`src/Reasons/ReasonCatalogue.php:L175-L203`).
-   Scenario: Protecting returning customers on known devices from false challenges
    -   User intent: A trust operator wants to lower friction when a returning device triggers benign extension noise without hard transport mismatches.
    -   Desired experience: The operator defines a rule matching `acct_known_device` and `acct_known_country` with a `-20` weight or `allow` action. The engine reduces the score or marks an allowance on `Verdict` (`src/Support/Verdict.php:L106-L118`) without overriding hard transport evidence.
-   Scenario: Shadow-testing a candidate composite rule on live traffic
    -   User intent: An operator wants to measure how often a new velocity and novelty rule fires before enforcing it on live visitors.
    -   Desired experience: The operator sets `mode` to `shadow` on the rule in `Config`, reviews live-versus-shadow diffs, and promotes `mode` to `active` when validated.

### 3. Functional requirements

-   Requirement 1: `CustomRulesEngine` reads ordered composite rules from `fingerprint.custom_rules` via `Config` (`src/Support/Config.php:L127-L185`), fulfilling the design in `README.md:L729-L731`.
-   Requirement 2: Support nested `all` (`AND`) and `any` (`OR`) groups over `CheckRegistry` codes (`src/CheckRegistry.php:L296-L299`) and all 38 `ReasonCatalogue` soft codes (`src/Reasons/ReasonCatalogue.php:L45-L89`), matching [Fingerprint Rules Engine](https://docs.fingerprint.com/docs/rules-engine.md).
-   Requirement 3: Support numeric comparators (`>=`, `<=`, `==`) against `FeatureCatalogue` optional features (`src/Model/FeatureCatalogue.php:L108-L111`), base `Verdict` score, and `Confidence` coverage score.
-   Requirement 4: Support signed integer `weight` outcomes that append `custom:<id>` entries to `Verdict::$disagreements` (`src/Support/Verdict.php:L148-L151`) and populate weights in `ReasonCatalogue::explain()`.
-   Requirement 5: Support `manual_review` and `allow` dispositions on `Verdict` (`src/Support/Verdict.php:L30-L76`) and emit optional `ReviewItem` records (`src/Detectors/ReviewItem.php:L12-L33`), matching [MaxMind minFraud Dispositions](https://dev.maxmind.com/minfraud/working-with-transaction-dispositions/).
-   Requirement 6: Evaluate rules with `mode` set to `shadow` alongside active rules and return live-versus-shadow score, band, and disposition diffs (`src/Scoring/ShadowComparison.php:L16-L48`).

### 4. Constraints and guardrails

-   Keep the engine framework-free in plain PHP 8.2 with zero new Composer packages (`composer.json:L6-L10`) and zero request-path network or database I/O.
-   Clamp every rule weight to `[-45, 45]` (`EnvironmentConsistency::MAX_WEIGHT` in `src/Rules/EnvironmentConsistency.php:L106`) so no single rule blocks a clean visit (`src/Scoring/VerdictScorer.php:L189-L192`).
-   Withhold `block` transitions from custom weights when fewer than two distinct evidence groups fire, setting `manual_review` instead (`src/Scoring/ModelScorer.php:L238-L243`).
-   Prevent negative custom weights from dropping a verdict below `elevated` when hard `transport` contradictions fire (`src/Scoring/ModelScorer.php:L245-L250`), unless an explicit `allow` rule matches.
-   Refuse conditions that target excluded raw identifiers in `FeatureCatalogue::EXCLUDED` (`src/Model/FeatureCatalogue.php:L43`), and cap rulesets at 64 rules and depth 3.
-   Fall back safely to the base `VerdictScorer` decision (`src/Scoring/VerdictScorer.php:L78-L130`) without throwing exceptions when a configured rule has invalid types (`src/Settings.php:L18-L20`).

### 5. Acceptance criteria

-   A headed Chromium visit with `email_disposable`, `net_hosting`, and `vel_burst` escalates from `pass` (score 12) to `challenge` or `manual_review` under an active rule.
-   An honest cloud-workstation visit with `net_hosting` alone stays in `pass` at score 12 when the rule requires `email_disposable` and `vel_burst`.
-   A returning customer visit with `acct_known_device` de-escalates by the configured negative weight while respecting the `elevated` floor on hard `transport` findings.
-   Every `Verdict` without an `allow` override satisfies `score === VerdictScorer::scoreFor(Verdict::totalWeight())` (`src/Support/Verdict.php:L12-L20`), including `manual_review` outcomes.
-   Rules with `mode` set to `shadow` never change the live `Verdict` and report accurate `fired`, `shadowScore`, `shadowBand`, and shadow disposition fields.

### Evidence Sources

- **[fingerprint_rules_engine_docs]**: https://docs.fingerprint.com/docs/rules-engine.md
- **[maxmind_minfraud_dispositions_docs]**: https://dev.maxmind.com/minfraud/working-with-transaction-dispositions/
- **[readme_custom_rules_roadmap]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L729-L731
- **[verdict_scorer_single_check_scoring]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L78-L130
- **[verdict_scorer_no_single_cause_block]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L189-L192
- **[environment_consistency_max_weight]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L106
- **[reason_catalogue_soft_signals]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L45-L89
- **[reason_catalogue_explain_weights]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L175-L203
- **[verdict_bands_and_reconstructibility]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Verdict.php#L30-L151
- **[model_scorer_bounds_and_transport_floor]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L214-L253
- **[shadow_comparison_structure]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ShadowComparison.php#L16-L48
- **[feature_catalogue_excluded_and_optional]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/FeatureCatalogue.php#L43-L111
- **[config_live_resolver]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Config.php#L107-L185
- **[review_item_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Detectors/ReviewItem.php#L12-L33
- **[composer_framework_free_constraints]**: https://github.com/JW-1980/device-id/blob/HEAD/composer.json#L6-L10
- **[repro_honest_browser_abuse_pass]**: /tmp/artifacts/missing-composite-custom-rules-output.txt:L1-L25

---

## 2. Stateful cache challenge store and ingest coordinator

**Priority:** P1 | **Problem:** Missing server ingest coordinator vs Fingerprint

### 1. Context and objectives

-   Problem statement: Plain PHP integrators face silent onboarding failures because `README.md:L438-L443` omits challenge issuance, claim merging, and decline parsing from `src/`. By contrast, [Fingerprint PHP quickstart](https://docs.fingerprint.com/docs/php-server-quickstart.md) verifies visitor and bot events via `$fp->getEvent($eventId)` in under ten minutes.
-   Business goal: Deliver ten-minute backend onboarding parity with Fingerprint for standalone PHP 8.2+ hosts while keeping single-use replay protection.
-   Hypothesis: Shipping a cache-backed coordinator in `src/` will eliminate custom nonce, slot-merging, and decline-handling bugs during PHP integration.
-   Success metrics:
    -   A plain PHP host issues a challenge, ingests both collector slots, and reads a verified event in three calls.
    -   `ClientClaimsEnvelope` and `ClientDecline` process collector claim and decline payloads with zero silent format mismatches.
    -   Merged two-slot observations retain 100% of `tier1` and `tier2` tamper findings, confidence coverage, and derived hardware identities.

### 2. User scenarios

-   Scenario: Standalone PHP developer protects a sign-up or guest-vote endpoint.
    -   User intent: Wire `@device-id/collector` to two PHP endpoints and read a verified `Verdict` and `DeviceKeys` on form submission.
    -   Desired experience: The host calls `FingerprintChallenge::issue()`, passes POST bodies to `FingerprintIngest::ingest()`, and verifies the observation with `FingerprintIngest::getEvent()`.
-   Scenario: Browser collector encounters a `SecurityError` or declines probe execution.
    -   User intent: Record transport risk signals and spend the challenge token when `resources/js/collector/transport.ts:L111-L141` posts a `DeclineEnvelope`.
    -   Desired experience: `FingerprintIngest` routes the payload to `ClientDecline::parse()`, consumes the challenge token, and scores transport witnesses without failing silently.
-   Scenario: Browser sends `tier1` synchronously and `tier2` during idle time.
    -   User intent: Combine both slots under one challenge nonce without losing `tier1` integrity findings or overwriting claim arrays.
    -   Desired experience: `FingerprintIngest` stores `tier1` claims, merges `tier2` via `ClaimsMerger`, and updates `Verdict`, `Confidence`, and `DeviceKeys` atomically.

### 3. Functional requirements

-   Requirement 1: Define a framework-free `ChallengeStore` interface and `CacheChallengeStore` adapter reusing the key-value contract in `src/Crawlers/CrawlerCache.php:L14-L34` and `src/Crawlers/ArrayCache.php:L11-L58`.
-   Requirement 2: Add `FingerprintChallenge` in `src/Envelope/FingerprintChallenge.php` to generate 43-character base64url tokens matching `src/Envelope/ClientClaimsEnvelope.php:L86-L90` and attach `ProbeRegistry` policy from `src/ProbeRegistry.php:L35-L45`.
-   Requirement 3: Enforce single-use redemption per slot (`Slot::TIER1` and `Slot::TIER2` in `src/Envelope/Slot.php:L15-L22`) and refuse unknown purposes or expired tokens.
-   Requirement 4: Add `ClientDecline` in `src/Envelope/ClientDecline.php` to parse `{ v, nonce, declined: true, reason }` payloads matching `resources/js/collector/protocol.ts:L219-L232`.
-   Requirement 5: Ensure `ClientDecline::parse()` rejects ambiguous payloads that contain both `declined` and `claims` keys, preserving `src/Envelope/EnvelopeParse.php:L13-L24` error opacity.
-   Requirement 6: Promote `CaptureAnalysis::mergedClaims()` from `tools/capture/CaptureAnalysis.php:L110-L126` into `src/Envelope/ClaimsMerger.php` so Composer PSR-4 autoloading in `composer.json:L18-L22` exposes it.
-   Requirement 7: Ensure `ClaimsMerger` concatenates `integrity.findings`, merges `integrity.data` with deferred keys winning, and strips `tier1` from `tier2` via `src/Envelope/ClientClaimsEnvelope.php:L187-L198`.
-   Requirement 8: Add `FingerprintIngest` in `src/Ingest/FingerprintIngest.php` to coordinate parsing, slot redemption, `ProbeRegistry::stripDisabled()` (`src/ProbeRegistry.php:L229-L277`), `ProbeOmission` (`src/Scoring/ProbeOmission.php:L140-L250`), `ConfidenceScorer` (`src/Scoring/ConfidenceScorer.php:L30-L89`), `VerdictScorer` (`src/Scoring/VerdictScorer.php:L78-L168`), and `DeviceKeyDeriver` (`src/Keys/DeviceKeyDeriver.php:L148-L208`).
-   Requirement 9: Return a TTL-bound `eventId` in `IngestOutcome` so form handlers call `FingerprintIngest::getEvent($eventId, $expectedPurpose)` like [Fingerprint PHP quickstart](https://docs.fingerprint.com/docs/php-server-quickstart.md).
-   Requirement 10: Update `demo/standalone-demo.php:L126-L150` and `tools/capture/CaptureAnalysis.php:L110-L126` to execute the shipped `FingerprintChallenge`, `ClaimsMerger`, and `FingerprintIngest` classes.

### 4. Constraints and guardrails

-   Keep zero framework, PSR, or Composer runtime dependencies in `src/` as enforced by `composer.json:L6-L10` and `tools/prove-standalone.php:L86-L162`.
-   Never return parser or token rejection reasons in client HTTP payloads, preserving the prober-resistance rule in `src/Envelope/EnvelopeParse.php:L13-L24`.
-   Enforce the 24 KiB payload limit from `src/Envelope/ClientClaimsEnvelope.php:L40` (`DEFAULT_MAX_BODY_BYTES`) on both claim and decline requests before JSON decoding.
-   Document clearly that `ArrayCache` (`src/Crawlers/ArrayCache.php:L11-L15`) is for CLI tests only because PHP-FPM workers require shared Redis, APCu, Memcached, or PDO storage.
-   Database schema migrations, Eloquent models, HTTP controllers, and admin dashboards remain out of scope for this package.

### 5. Acceptance criteria

-   `FingerprintChallenge::issue('signup')` emits a 43-character base64url token accepted by `ClientClaimsEnvelope::parse()` (`src/Envelope/ClientClaimsEnvelope.php:L86-L90`) and `requestChallenge()` (`resources/js/collector/index.ts:L524-L535`).
-   Replaying a spent `tier1`, `tier2`, or `decline` nonce slot fails redemption and records a server-side rejection reason without exposing client details.
-   Submitting a v3 `DeclineEnvelope` from `resources/js/collector/transport.ts:L111-L141` succeeds via `ClientDecline::parse()`, consumes the challenge nonce, and returns a transport-only `Verdict`.
-   Ingesting `tier1` followed by `tier2` preserves `tier1` `wrong_receiver_did_not_throw` and `tier2` `lie_battery_failed` findings at score 87 (`block`) with non-null `hardwareIdentity`.
-   `php tools/prove-standalone.php`, `php tools/golden-check.php`, `php demo/standalone-demo.php`, and `vendor/bin/phpunit` all exit with code 0.

### Evidence Sources

- **[fingerprint_php_server_quickstart]**: https://docs.fingerprint.com/docs/php-server-quickstart.md documents backend setup in under 10 minutes with single-call $fp->getEvent($eventId) verification.
- **[readme_omitted_challenge_ingest_decline]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L438-L443 states that FingerprintChallenge, ClientDecline, and FingerprintIngest are absent from src/.
- **[envelope_nonce_regex_and_decline_rejection]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L86-L105 enforces a 43-character base64url nonce regex and rejects DeclineEnvelope bodies.
- **[envelope_parse_opaque_reason]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/EnvelopeParse.php#L13-L24 documents that parser rejection reasons are logged server-side and never returned to clients.
- **[collector_decline_protocol_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/protocol.ts#L219-L232 defines DeclineEnvelope and references missing ClientDecline::parse().
- **[collector_send_decline_transport]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L111-L141 posts DeclineEnvelope payloads with v, nonce, declined, and reason to claimsUrl.
- **[capture_analysis_merged_claims]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L110-L126 concatenates integrity.findings and merges tier2 claims outside PSR-4 autoloaded src/.
- **[crawler_cache_adapter_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/CrawlerCache.php#L14-L34 defines the framework-free get, put, add, and forget cache interface.
- **[standalone_demo_fixture_bypass]**: https://github.com/JW-1980/device-id/blob/HEAD/demo/standalone-demo.php#L126-L150 scores static fixture arrays directly and bypasses challenge issuance and envelope parsing.
- **[prove_standalone_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/prove-standalone.php#L86-L162 forbids Laravel, Symfony, PSR, and Monolog symbols anywhere in src/.

---

## 3. Score trusted behavior in v3 envelopes

**Priority:** P2 | **Problem:** Unscored behavior and headed bots vs Castle

### 1. Context and objectives

-   Problem statement: Four headed stealth drivers pass authentication and voting gates at score 14 (`tests/Fixtures/fingerprint/redteam/expectations.json:L21-L29`, `tests/Fixtures/fingerprint/redteam/expectations.json:L41-L49`, `tests/Fixtures/fingerprint/redteam/expectations.json:L150-L158`, `tests/Fixtures/fingerprint/redteam/expectations.json:L171-L179`). Competitors detect scripted sessions via interaction telemetry in [Castle Bot Detection](https://castle.io/docs/bot-detection.md) and [Cloudflare Bot Detection Engines](https://developers.cloudflare.com/bots/concepts/bot-detection-engines/). Meanwhile, enabling `behavior` (`src/ProbeRegistry.php:L182-L190`) feeds zero server checks (`tools/probe-bypass-shapes.php:L280-L296`) and penalizes idle confidence (`src/Scoring/ConfidenceScorer.php:L85`, `src/Scoring/ConfidenceScorer.php:L215-L219`). The collector also stops listeners before form input (`resources/js/collector/index.ts:L458-L460`) and accepts untrusted events (`resources/js/collector/behavior.ts:L214-L376`).
-   Business goal: Close the behavioral detection gap against [Castle Signals Reference](https://castle.io/docs/signals-reference.md) for opt-in hosts without changing v3 endpoints.
-   Hypothesis: Gating input on `event.isTrusted`, holding `tier2` until action or timeout, and scoring robotic cadence will flag scripted form bots. Removing the `unavailable` penalty on `tier2:behavior` will also keep idle visitor confidence unchanged.
-   Success metrics:
    -   Idle captures with `behavior` enabled suffer zero point loss in `ConfidenceScorer` compared to default policy (`src/Scoring/ConfidenceScorer.php:L201-L236`).
    -   Untrusted DOM dispatches and robotic cadence raise bounded checks and `SmartSignals` features (`src/Signals/SmartSignals.php:L245-L261`) without violating `tests/Unit/SingleRootCauseInvariantTest.php:L234-L258`.
    -   All standalone, bypass-audit, PHPUnit, and Vitest gates in `README.md:L400-L407` pass with zero protocol changes in hosts.

### 2. User scenarios

-   Scenario: Security operator enables `behavior` for sign-up, sign-in, and voting gates for guests.
    -   User intent: Detect headed stealth drivers such as `patchright` and `nodriver` during form submission while preserving opt-in controls for GDPR.
    -   Desired experience: The collector monitors trusted interaction from page load through form action, similar to [Castle Browser SDK](https://castle.io/docs/sdk-browser.md). The PHP engine emits `behavior_untrusted_events` or `behavior_robotic_timing` reasons in `ReasonCatalogue::explain()` (`src/Reasons/ReasonCatalogue.php:L175-L202`) when scripted input appears.
-   Scenario: Honest visitor loads a decision page or runs `collectForIdentity` without touching the page.
    -   User intent: Complete passive page load or identity check without false risk scores or degraded confidence coverage.
    -   Desired experience: `tier2.behavior` reports `{ state: "unavailable" }` (`resources/js/collector/behavior.ts:L480-L490`), `ConfidenceScorer` grants full weight, and all behavioral checks remain silent.
-   Scenario: Fraud script dispatches synthetic `MouseEvent` or `KeyboardEvent` calls inside the page realm.
    -   User intent: Spoof mouse paths and keystroke timings by calling `dispatchEvent` before submitting a form.
    -   Desired experience: `behavior.ts` excludes `event.isTrusted === false` events from hardware statistics, increments untrusted counters, and triggers `behavior_untrusted_events`.

### 3. Functional requirements

-   Requirement 1: Gate `onPointer`, `onPointerRaw`, `onTouch`, `onKey`, `onWheel`, and `onMotion` on `event.isTrusted === true` in `resources/js/collector/behavior.ts:L214-L376`.
-   Requirement 2: Count `event.isTrusted === false` dispatches in a dedicated `untrusted` aggregate block inside `resources/js/collector/behavior.ts:L108-L181` and `resources/js/collector/behavior.ts:L492-L549`.
-   Requirement 3: Update `hasBehaviorData()` in `resources/js/collector/behavior.ts:L463-L490` so `behavior()` returns an `ok` snapshot whenever trusted or untrusted counts exceed zero.
-   Requirement 4: Defer `tier2` delivery when `behavior` is enabled in `resources/js/collector/index.ts:L447-L490` until form submit, `pagehide`, or a bounded wait window.
-   Requirement 5: Start passive listeners in `collectForIdentity()` (`resources/js/collector/index.ts:L359-L407`) when `behavior` is enabled and expose `flushTier2Now()` for form handlers.
-   Requirement 6: Support an optional `interactionWaitMs` setting in `BootOptions` and `data-fingerprint-interaction-wait-ms` in `resources/js/collector/boot.ts:L46-L120` to flush `tier2` on form submit.
-   Requirement 7: Grant full probe weight in `src/Scoring/ConfidenceScorer.php:L215-L219` when `tier2:behavior` reports `STATE_UNAVAILABLE`, while charging `STATE_ABSENT` normally (`src/Scoring/ConfidenceScorer.php:L221-L225`).
-   Requirement 8: Add `SmartSignals::botBehavior()` in `src/Signals/SmartSignals.php:L235-L262` to extract untrusted-dispatch and robotic-cadence facts without flagging missing data.
-   Requirement 9: Register `behavior_untrusted_events` (weight 25) and `behavior_robotic_timing` (weight 20) in `src/CheckRegistry.php:L171-L180` and `src/Rules/EnvironmentConsistency.php:L147-L245`.
-   Requirement 10: Group both behavioral checks under `automated_behavior` in `CheckRegistry::EVIDENCE_GROUPS` (`src/CheckRegistry.php:L189-L224`) so one scripted bot adds at most weight 25.
-   Requirement 11: Add `sig_behavior_untrusted` and `sig_behavior_robotic` to `FeatureCatalogue::SIGNALS` (`src/Model/FeatureCatalogue.php:L57`) and `ReasonCatalogue::SOFT` (`src/Reasons/ReasonCatalogue.php:L81-L89`).
-   Requirement 12: Classify `behavior` in `tools/probe-bypass-shapes.php:L215-L278` so `tests/Unit/ProbeBypassAuditTest.php:L30-L37` passes, and re-record `tools/golden-check.php:L56-L59` if fixture confidence changes.

### 4. Constraints and guardrails

-   Keep `behavior` in `ProbeRegistry::DEFAULT_DISABLED` (`src/ProbeRegistry.php:L190`) so operators enable collection only after recording a GDPR legal basis.
-   Store only bounded counts, running summary statistics, and `fnv1a32` hashes of physical key codes (`resources/js/collector/behavior.ts:L525-L533`). Never record raw pointer coordinates, key characters, timestamps, or identifiers of DOM elements.
-   Keep `tier2.behavior` excluded from `DeviceKeyDeriver` (`tests/Unit/ProbeSetTest.php:L219-L234`), `DeviceMatcher`, and personal identifiers in `TrainingRow` (`src/Model/FeatureCatalogue.php:L43`).
-   Keep `FINGERPRINT_VERSION` at `3` and `EnvelopeSlot` limited to `tier1` and `tier2` (`resources/js/collector/protocol.ts:L29-L46`, `src/Envelope/Slot.php:L15-L22`).
-   Preserve the single-root-cause ceiling of `EnvironmentConsistency::MAX_WEIGHT` at 45 (`src/Rules/EnvironmentConsistency.php:L106`) so behavioral checks alone never reach `block`.
-   Keep total wire size for `behavior` JSON under 3,000 bytes (`resources/js/collector/__tests__/behavior.spec.ts:L164-L177`) within the 24 KiB limit (`resources/js/collector/transport.ts:L71`).
-   Introduce zero external Composer packages, framework dependencies, public-credit feeds, `console.*` calls, `eval` statements, or request-path I/O (`README.md:L386-L396`, `README.md:L630`, `resources/js/collector/index.ts:L58-L68`).
-   Active runtime probes for Chrome DevTools Protocol and third challenge slots remain out of scope for this option.

### 5. Acceptance criteria

-   Synthetic DOM events with `isTrusted: false` leave `pointer`, `keyboard`, `touch`, and `wheel` hardware counts at zero in `resources/js/collector/__tests__/behavior.spec.ts:L53-L98`.
-   Synthetic DOM events increment `behavior.untrusted` counters and trigger `behavior_untrusted_events` (weight 25) in `EnvironmentConsistency::contradictions()` (`src/Rules/EnvironmentConsistency.php:L563-L620`).
-   Typing at least 6 keys with sub-millisecond dwell and flight `stddev` or 12 uniform pointer moves triggers `behavior_robotic_timing` (weight 20).
-   When both `behavior_untrusted_events` and `behavior_robotic_timing` fire together, `CheckRegistry::effectiveWeight()` (`src/CheckRegistry.php:L259-L271`) caps weight for the `automated_behavior` group at 25.
-   Enabling `behavior` on an idle capture fixture keeps `ConfidenceScorer::score()` (`src/Scoring/ConfidenceScorer.php:L155-L160`) equal to the default-disabled confidence score of 99.
-   Omitted `tier2.behavior` keys (`STATE_ABSENT`) still count as missing in `ConfidenceScorer` and `ProbeOmission::measure()` (`src/Scoring/ProbeOmission.php:L140-L158`).
-   When `behavior` is enabled, `collectAndSendDetailed` captures form typing that occurs after initial idle load and flushes `tier2` on submit or `pagehide`.
-   `composer gates`, `npm test`, and `npm run typecheck` pass (`README.md:L243`, `README.md:L400-L407`), including `tests/Unit/SingleRootCauseInvariantTest.php` and `tests/Unit/ProbeSetTest.php`.

### Evidence Sources

- **[headed_redteam_bots_unflagged]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/fingerprint/redteam/expectations.json#L21-L29 (and lines 41-49, 150-158, 171-179) records headed nodriver, patchright, rebrowser-puppeteer, and undetected-chromedriver passing at score 14 with codes [].
- **[readme_headed_stealth_note]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L365-L368 documents that engine-level stealth driving headed Chrome leaves no JavaScript-visible prototype lie on a fresh profile.
- **[probe_registry_default_disabled]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L182-L190 (and lines 127 and 170) registers tier2 behavior as switchable and keeps it in DEFAULT_DISABLED for GDPR compliance.
- **[probe_bypass_zero_behavior_checks]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/probe-bypass-shapes.php#L215-L296 audits multi-rule probes and confirms behavior currently feeds zero EnvironmentConsistency checks.
- **[golden_check_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/golden-check.php#L56-L59 pins engine verdict and confidence outputs across committed claim fixtures.
- **[confidence_scorer_unavailable_penalty]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L201-L236 (and lines 85 and 140) assigns tier2:behavior weight 100 and awards only DECLINED_CREDIT (0.5) on STATE_UNAVAILABLE.
- **[collector_lifecycle_early_stop]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L447-L490 (and lines 359-407, 575-627) calls stopBehaviorCollection right after idle collectTier2 and never starts listeners in collectForIdentity.
- **[collector_boot_entrypoint]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/boot.ts#L46-L120 configures non-SPA page initialization via BootOptions and body data-fingerprint-* attributes.
- **[behavior_untrusted_events_accepted]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/behavior.ts#L214-L376 (and lines 463-549) aggregates pointer, touch, keyboard, wheel, and motion events without checking event.isTrusted.
- **[behavior_payload_budget_spec]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/behavior.spec.ts#L53-L98 (and lines 164-177) verifies privacy-safe aggregate fields and keeps populated behavior snapshots under 3,000 bytes.
- **[transport_payload_ceiling]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L58-L71 enforces the 24 KiB MAX_PAYLOAD_BYTES body ceiling over fetch with keepalive.
- **[single_root_cause_invariant]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L189-L271 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L234-L258 cap any single evidence group at MAX_WEIGHT 45 below block.
- **[smart_signals_features_reasons]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L235-L262 and https://github.com/JW-1980/device-id/blob/HEAD/src/Model/FeatureCatalogue.php#L57 and https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L45-L93 define soft signals, model features, and directional reasons.
- **[castle_bot_detection_docs]**: https://castle.io/docs/bot-detection.md documents anonymous monitoring of mouse movements, keystrokes, and interaction patterns to detect automation.
- **[castle_browser_sdk_docs]**: https://castle.io/docs/sdk-browser.md documents page-load initialization paired with action-time token creation during form submission.
- **[castle_signals_reference_docs]**: https://castle.io/docs/signals-reference.md documents the bot_behavior risk signal derived from keystroke, mouse, and repetitive event patterns.
- **[cloudflare_bot_engines_docs]**: https://developers.cloudflare.com/bots/concepts/bot-detection-engines/ documents combining JavaScript detections with behavioral analysis to catch sophisticated bots.

---

## 4. Curated ASN registries and multi-box country bounds

**Priority:** P2 | **Problem:** VPN and impossible-travel blindspots vs Fingerprint

### 1. Context and objectives

-   Problem statement: Commercial VPNs, cloud VMs, and cross-border attackers evade `src/Network/AsnClassifier.php:L23-L40`, `src/Signals/SmartSignals.php:L72-L106`, and `src/Signals/Velocity.php:L155-L227`. Competitors detect them in [Fingerprint Smart Signals](https://docs.fingerprint.com/docs/smart-signals-reference.md), [MaxMind minFraud Responses](https://dev.maxmind.com/minfraud/api-documentation/responses/), and [Castle Signals Reference](https://castle.io/docs/signals-reference.md). Unflagged VPN sessions also set `anonymised: false` in `src/Signals/AccountNovelty.php:L164-L178` and trigger false `suggestsStepUp` prompts.
-   Business goal: Close VPN, cloud, locale, and impossible-travel blindspots with stateless first-party tables that require zero public credit or host schema changes.
-   Hypothesis: Curated ASN tables, fallback-aware locale checks, and multi-box bounds in `src/Signals/CountryBounds.php:L18-L258` detect commercial VPNs and transoceanic jumps without false challenges.
-   Success metrics:
    -   `AsnClassifier::classify()` identifies Proton, Surfshark, NordVPN, Private Internet Access, Mullvad, Windscribe, Google Cloud, and Oracle Cloud from `IPtoASN` records.
    -   `SmartSignals::localeAgainstCountry()` flags non-US browsers with fallback `en-US` entries on US exits while keeping domestic expats silent.
    -   `Velocity::minimumDistanceKm()` measures over 500 km between `US` and transoceanic countries such as `NL`, `DE`, `GB`, and `JP`.
    -   `NetworkDatabase::attribution()` in `src/Network/NetworkDatabase.php:L230-L233` returns an empty list across all default feeds.

### 2. User scenarios

-   Scenario: Honest user signs in through a brand-named commercial VPN in the US on a second device.
    -   User intent: Protect personal network privacy during login from a laptop or tablet with a Dutch browser profile.
    -   Desired experience: `NetworkFacts` marks the exit as a VPN, and `AccountNovelty::observationFrom()` sets `anonymised: true` to prevent false `suggestsStepUp` prompts.
-   Scenario: Cross-border attacker reuses a stolen session cookie from another continent within seconds.
    -   User intent: Take over an active account in `US` from a residential network in `NL`, `DE`, or `JP`.
    -   Desired experience: `Velocity::impossibleTravel()` computes the minimum transoceanic distance across sub-boxes and emits an `impossible_travel` review finding.
-   Scenario: Expat or bilingual visitor browses from a domestic ISP without a VPN.
    -   User intent: Use an `en-US` browser interface while living in `NL` with a local system clock set to `Europe/Amsterdam`.
    -   Desired experience: `EnvironmentConsistency` sees time-zone agreement with the IP country and keeps `ip_country_vs_locale` silent.

### 3. Functional requirements

-   Requirement 1: Classify commercial VPN and cloud operators in `src/Network/AsnClassifier.php:L23-L40` by curated BGP ASNs and registered operator names during `NetworkDatabase::parseAsnTsv()` refresh.
-   Requirement 2: Provide `IpReputation::withDefaults()` in `src/Reputation/IpReputation.php:L41-L58` so hosts can opt into `aws`, `gcp`, `oracle`, and `digitalocean` feeds via configuration.
-   Requirement 3: Expand IANA zone mappings in `src/Rules/EnvironmentConsistency.php:L53-L81` from public-domain `tzdata` and emit `sig_timezone_mismatch` in `src/Signals/SmartSignals.php:L245-L261`.
-   Requirement 4: Ignore trailing fallback tags for `en-US` in `src/Signals/SmartSignals.php:L86-L105` when primary browser and `Intl` locales name non-English languages.
-   Requirement 5: Split antimeridian crossings and disjoint overseas territories in `tools/network/generate-country-bounds.php:L22-L68` into per-country lists of non-wrapping bounding boxes.
-   Requirement 6: Compute `Velocity::minimumDistanceKm()` in `src/Signals/Velocity.php:L203-L227` as the minimum great-circle distance across all sub-box pairs of two countries.

### 4. Constraints and guardrails

-   Preserve the zero-public-credit rule in `README.md:L628-L644` and keep `NetworkDatabase::attribution()` empty in `src/Network/NetworkDatabase.php:L230-L233`.
-   Never copy VPN lists under CC BY-SA such as X4BNet or IPLocate, and compile curated ASNs only from public BGP registrations.
-   Keep `aws`, `gcp`, `oracle`, and `digitalocean` marked `LICENCE_UNVERIFIED` in `src/Reputation/FeedCatalogue.php:L54-L72` so `tests/Unit/ReputationTest.php:L47-L67` and `tests/Unit/ReputationTest.php:L132-L152` stay intact.
-   Perform zero network fetches or SQL queries on the request path in `NetworkDatabase::lookup()`, `IpReputation::lookup()`, `SmartSignals`, and `Velocity`.
-   Respect `EnvironmentConsistency::MAX_WEIGHT` of 45 in `src/Rules/EnvironmentConsistency.php:L106` and evidence groups in `src/CheckRegistry.php:L207-L217` so one root cause never blocks.
-   Cross-visitor behavioral aggregation of residential proxies is out of scope for this stateless option.

### 5. Acceptance criteria

-   `AsnClassifier::classify()` returns `vpn` for `AS62371`, `AS208172`, `AS209103`, `AS209854`, `AS136787`, `AS206264`, `AS39351`, and `AS397540`, and `hosting` for `AS396982` and `AS31898`.
-   A Dutch browser (`Europe/Amsterdam` and `['nl-NL', 'nl', 'en-US', 'en']`) on US `AS136787` triggers `network_vpn` and `ip_country_vs_locale` without polluting `AccountNovelty`.
-   Explicit user-added secondary locales such as `['nl-NL', 'es-ES']` in Spain and `en-US` expats in the Netherlands keep `ip_country_vs_locale` silent.
-   `Velocity::minimumDistanceKm()` returns `0.0` for `US` to `CA` and `FR` to `DE`, and exceeds 500 km for `NL`, `DE`, `GB`, and `JP` against `US`.
-   `FeatureCatalogue`, `ReasonCatalogue`, and `SingleRootCauseInvariantTest` pass all unit assertions in `tests/Unit/ReasonCatalogueTest.php:L48-L57` and `tests/Unit/SingleRootCauseInvariantTest.php:L234-L258`.

### 6. Implementation steps

1.  Extend `AsnClassifier::classify()` in `src/Network/AsnClassifier.php:L23-L40` with `?int $asn = null`, curated ASNs, and broader cloud regexes.
2.  Pass `$asn` into `AsnClassifier::classify()` inside `NetworkDatabase::parseAsnTsv()` at `src/Network/NetworkDatabase.php:L286-L288`.
3.  Add `IpReputation::withDefaults()` in `src/Reputation/IpReputation.php:L41-L58` reading `fingerprint.reputation.accept_unverified` from `Config`.
4.  Expand `TIMEZONE_REGIONS` in `src/Rules/EnvironmentConsistency.php:L53-L81` from public-domain IANA `tzdata` and filter fallback `en-US` tails in `src/Signals/SmartSignals.php:L86-L105`.
5.  Register `sig_timezone_mismatch` in `src/Signals/SmartSignals.php:L245-L261`, `src/Model/FeatureCatalogue.php:L57`, and `src/Reasons/ReasonCatalogue.php:L81-L85`.
6.  Update `tools/network/generate-country-bounds.php:L22-L68` to split antimeridian and disjoint polygons, regenerate `src/Signals/CountryBounds.php:L18-L258`, and iterate sub-boxes in `src/Signals/Velocity.php:L203-L227`.
7.  Update unit tests in `tests/Unit/Network/NetworkDatabaseTest.php`, `tests/Unit/SmartSignalsTest.php`, `tests/Unit/AccountNoveltyTest.php`, and `tests/Unit/VelocityTest.php:L141-L154`.

### Evidence Sources

- **[fingerprint_smart_signals_vpn_methods]**: https://docs.fingerprint.com/docs/smart-signals-reference.md documents public_vpn provider matching for NordVPN, Surfshark, ExpressVPN, and ProtonVPN alongside timezone_mismatch detection.
- **[maxmind_minfraud_anonymizer_flags]**: https://dev.maxmind.com/minfraud/api-documentation/responses/ documents ip_address.anonymizer flags including is_anonymous_vpn, is_hosting_provider, and provider_name.
- **[castle_vpn_and_impossible_travel_signals]**: https://castle.io/docs/signals-reference.md documents dedicated vpn_access, datacenter_ip, proxy_ip, and impossible_travel signals.
- **[asn_classifier_narrow_regex]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/AsnClassifier.php (L23-L40) matches only /vpn|\bvirtual private network\b/i and narrow hosting keywords, returning null for Proton AG, Surfshark, PacketHub, Amarutu, and GOOGLE-CLOUD-PLATFORM.
- **[network_database_asn_refresh_and_attribution]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php (L230-L233, L271-L310) keeps attribution() permanently empty and classifies IPtoASN entries once per ASN in parseAsnTsv().
- **[feed_catalogue_unverified_cloud_feeds]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/FeedCatalogue.php (L54-L72) and https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/IpReputation.php (L41-L58) mark aws, gcp, oracle, and digitalocean LICENCE_UNVERIFIED unless accepted by key.
- **[smart_signals_fallback_locale_check]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php (L72-L106, L245-L261) unions region subtags across eight navigator.languages entries, allowing trailing fallback en-US to silence US VPN mismatches.
- **[environment_consistency_timezone_and_max_weight]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php (L53-L81, L106, L2510-L2543) defines partial TIMEZONE_REGIONS, enforces MAX_WEIGHT of 45, and requires both timezone and language disagreement for ip_country_vs_locale.
- **[account_novelty_anonymised_baseline]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/AccountNovelty.php (L76-L121, L164-L178) derives anonymised from isVpn(), isHosting(), or torExit to exclude VPN sessions from country baselines and suggestsStepUp.
- **[country_bounds_antimeridian_wrapping]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/network/generate-country-bounds.php (L22-L68) and https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/CountryBounds.php (L18-L258) wrap antimeridian and overseas polygons into single boxes spanning Eurasia.
- **[velocity_impossible_travel_distance]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/Velocity.php (L155-L227) computes 0 km between US and 115 countries due to wrapped single boxes and skips impossibleTravel() under 500 km.
- **[catalogue_and_reputation_test_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ReputationTest.php (L47-L67, L132-L152) and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ReasonCatalogueTest.php (L48-L57) pin unverified feed gating and model feature reason coverage.

---

## 5. Add sharded relay feed to NetworkDatabase

**Priority:** P2 | **Problem:** Missing iCloud Private Relay detection vs Fingerprint

### 1. Context and objectives

-   Problem statement: Honest Safari users on iCloud Private Relay trigger false locale, step-up, and impossible-travel flags in `src/Rules/EnvironmentConsistency.php:L2510-L2605`, `src/Signals/AccountNovelty.php:L164-L178`, and `src/Signals/Velocity.php:L155-L197`. Meanwhile, [Fingerprint Smart Signals](https://docs.fingerprint.com/docs/smart-signals-reference.md) detects relay traffic natively, whereas `src/Reputation/FeedParser.php:L64-L66` drops the 285,205-row [Apple egress CSV](https://mask-api.icloud.com/egress-ip-ranges.csv).
-   Business goal: Eliminate false step-up challenges and fraud review alerts for legitimate Safari users on iCloud+ while matching competitor relay visibility.
-   Hypothesis: Sharding the egress CSV in `src/Network/NetworkDatabase.php:L147-L219` with relay country metadata will stop false geo alerts without adding request memory overhead.
-   Success metrics:
    -   `NetworkDatabase` parses and shards all 285,205+ prefixes from the [Apple egress CSV](https://mask-api.icloud.com/egress-ip-ranges.csv) during background refresh.
    -   Honest Safari relay sessions produce zero false `ip_country_vs_locale`, `suggestsStepUp`, and `impossible_travel` alerts in regression tests.
    -   Per-request lookup reads at most one cached relay shard from `src/Network/RangeTable.php:L95-L124` with zero network I/O.

### 2. User scenarios

-   Scenario: Safari visitor signs in or checks out over iCloud Private Relay
    -   User intent: Complete sign-in or checkout from an iPhone or Mac with iCloud Private Relay active.
    -   Desired experience: The engine recognizes the relay IP and egress country per the [Apple Private Relay guide](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/) without step-up friction.
-   Scenario: Fraud operator reviews session signals and configures network feeds
    -   User intent: Enable relay detection in scheduled refresh jobs while inspecting clear, non-penalizing context features in review queues.
    -   Desired experience: The operator opts into the relay feed by key, sees `net_relay` context on visits, and avoids false travel alerts.

### 3. Functional requirements

-   Requirement 1: Add a sharded CSV feed kind for relays in `src/Network/NetworkFeed.php:L21-L29` and register `icloud_private_relay` in `src/Network/NetworkFeedCatalogue.php:L65-L109` for the [Apple egress CSV](https://mask-api.icloud.com/egress-ip-ranges.csv).
-   Requirement 2: Parse relay CIDR and ISO country columns in `src/Network/NetworkDatabase.php:L237-L261`, sort and merge adjacent or overlapping ranges, and write `src/Network/RangeTable.php:L65-L90` shards.
-   Requirement 3: Extend `src/Network/NetworkFacts.php:L46-L128` with `privacyRelay` and `relayCountry` properties, an `isRelay()` helper, a `relay` training bucket, and the `net_relay` feature.
-   Requirement 4: Register `net_relay` in `src/Model/FeatureCatalogue.php:L48-L50` and declare `net_relay` inside `CONTEXT_ONLY` in `src/Reasons/ReasonCatalogue.php:L91-L92` so relay usage raises no risk score.
-   Requirement 5: Include `relayCountry` in `src/Signals/SmartSignals.php:L72-L106` country agreement checks and silence `ip_country_vs_locale` in `src/Rules/EnvironmentConsistency.php:L2510-L2521` when `relayCountry` agrees or lacks country data.
-   Requirement 6: Keep `network_vpn`, `network_hosting`, and `private_mode_with_other_signals` silent for `isRelay()` alone in `src/Rules/EnvironmentConsistency.php:L2529-L2605`.
-   Requirement 7: Set `anonymised` to `true` when `isRelay()` holds in `src/Signals/AccountNovelty.php:L164-L178` so `src/Signals/AccountNovelty.php:L91-L121` and `src/Signals/Velocity.php:L155-L197` skip relay geo hops.

### 4. Constraints and guardrails

-   Preserve the zero-public-attribution rule in `src/Network/NetworkFeedCatalogue.php:L15-L19` and `LICENSE-THIRD-PARTY.md:L5-L8` by keeping `attribution` empty and requiring host `acceptUnverified` opt-in.
-   Perform all CSV downloads, sorting, and shard compilation inside background `refreshStale()` jobs in `src/Network/NetworkDatabase.php:L88-L143`, never on the HTTP request path.
-   Cap per-instance cached shards at eight entries in `src/Network/NetworkDatabase.php:L487-L490` so PHP workers never unserialize the full 285,205-prefix table into memory.
-   Write new shard keys before updating the manifest key in `src/Network/NetworkDatabase.php:L430-L441` so concurrent readers never observe partial relay state.
-   Detecting commercial residential proxies without published provider IP feeds remains out of scope for this proposal.

### 5. Acceptance criteria

-   `NetworkDatabase` compiles a 285,205-row relay CSV fixture into `RangeTable` shards and resolves IPv4, IPv6, and IPv4-mapped relay addresses with `relayCountry`.
-   `NetworkDatabase` skips fetching `icloud_private_relay` until the host lists the key in `acceptUnverified`, and `attribution()` returns an empty array.
-   An Irish Safari session routed through a German relay block with `IE` as `relayCountry` fires neither `ip_country_vs_locale` nor `private_mode_with_other_signals`.
-   `AccountNovelty::observationFrom()` marks relay sessions `anonymised: true`, preventing `acct_new_country`, `acct_new_asn`, `suggestsStepUp`, and `Velocity::impossibleTravel()` alerts.
-   `FeatureCatalogue` and `ReasonCatalogue` unit tests pass with `net_relay` treated as context-only rather than an abuse-raising reason.

### Evidence Sources

- **[fingerprint_smart_signals_relay]**: https://docs.fingerprint.com/docs/smart-signals-reference.md documents the dedicated vpn_methods.relay flag for anonymizing relay services such as iCloud Private Relay.
- **[apple_private_relay_network_guide]**: https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/ explains how fraud checks recognize legitimate iCloud Private Relay traffic using Apple egress ranges.
- **[apple_egress_ip_ranges_csv]**: https://mask-api.icloud.com/egress-ip-ranges.csv provides 285,205 CIDR rows with ISO country, region, and city columns without requiring public credit.
- **[feed_parser_max_prefixes_cap]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/FeedParser.php#L18-L66 enforces MAX_PREFIXES = 200000 and returns null on the 285,205-row Apple CSV.
- **[network_database_sharded_lookup]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L147-L219 and https://github.com/JW-1980/device-id/blob/HEAD/src/Network/RangeTable.php#L32-L124 perform single-shard binary lookups with an 8-shard worker memo cap.
- **[network_catalogue_zero_credit_rule]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkFeedCatalogue.php#L15-L109 and https://github.com/JW-1980/device-id/blob/HEAD/LICENSE-THIRD-PARTY.md#L5-L8 forbid public attribution and gate unverified feeds on host opt-in.
- **[network_facts_categories]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkFacts.php#L33-L128 exposes hosting, vpn, and torExit flags without a relay field or relay country.
- **[smart_signals_locale_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L72-L106 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2510-L2605 fire ip_country_vs_locale and private_mode_with_other_signals on relay sessions.
- **[account_novelty_and_velocity_anonymised]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/AccountNovelty.php#L91-L178 and https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/Velocity.php#L155-L197 set anonymised false on relay sessions and raise false step-up and travel alerts.
- **[feature_and_reason_catalogues]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/FeatureCatalogue.php#L45-L58 and https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L91-L92 require every optional feature to have a reason or CONTEXT_ONLY entry.

---

## 6. Normalize provider email aliases and forwarding subdomains

**Priority:** P2 | **Problem:** Incomplete email alias normalization vs MaxMind minFraud

### 1. Goal and root cause

-   Root cause: `src/Email/EmailNormalizer.php:L32-L71` folds only `+` tags and `GMAIL_DOMAINS` without Unicode NFC, unlike the [MaxMind normalization guide](https://dev.maxmind.com/minfraud/normalizing-email-addresses-for-minfraud/). `src/Email/GeneratedAddress.php:L40-L45` keeps Yahoo `-` tags and `src/Email/DomainLists.php:L154-L156` skips parent domains for `DomainFeed::FORWARDING`, causing false `email_generated` flags in `src/Email/EmailAssessor.php:L30-L47`.
-   Goal: Fold equivalent domains, Fastmail subdomains, Yahoo `-` tags, and NFC local parts so `EmailNormalizer::hash()` and `EmailNormalizer::aliasSpread()` group one mailbox. Classify forwarding subdomains as `CLASS_FORWARDING` and stop false `email_generated` flags on Yahoo and privacy aliases.

### 2. Proposed changes

1.  Expand alias folding in `src/Email/EmailNormalizer.php` and `src/Email/ParsedEmail.php`
    -   Normalize `$mailbox` to `\Normalizer::FORM_C` in `src/Email/EmailNormalizer.php:L56-L70` when `class_exists(\Normalizer::class)` holds, with raw fallback per `composer.json:L14-L17`.
    -   Map Proton, Yandex, and iCloud domains ([Apple Support 118230](https://support.apple.com/en-us/118230)), matching [MaxMind Util.php](https://github.com/maxmind/minfraud-api-php/blob/main/src/MinFraud/Util.php) plus `protonmail.ch`.
    -   Fold subdomains on all 118 Fastmail domains so `alias@user.fastmail.com` yields `$mailbox` `user`, `$tag` `alias`, and `$canonicalDomain` `fastmail.com`.
    -   Strip `-` tags on all 54 Yahoo domains, add `isYahooDomain()`, and update docblocks in `src/Email/ParsedEmail.php:L14-L20`.
2.  Strip Yahoo hyphen tags in `src/Email/GeneratedAddress.php`
    -   Add optional `?string $domain = null` to `GeneratedAddress::assess()` in `src/Email/GeneratedAddress.php:L38-L49`.
    -   Strip the `-` tag before `str_replace()` when `EmailNormalizer::isYahooDomain()` matches `$domain`, and keep `-` deletion elsewhere.
3.  Match forwarding parent domains in `src/Email/DomainLists.php`
    -   Call `listedWithParents()` for `DomainFeed::DISPOSABLE` and `DomainFeed::FORWARDING` in `src/Email/DomainLists.php:L154-L156`, while keeping exact `listed()` for `DomainFeed::FREE`.
    -   Update the matching comment in `src/Email/DomainLists.php:L28-L31` so forwarding services include parent domains.
4.  Use canonical domains and mailbox stems in `src/Email/EmailAssessor.php`
    -   Pass `$parsed->canonicalDomain` to `DomainLists::lookup()` in `src/Email/EmailAssessor.php:L30` and `src/Email/EmailAssessor.php:L60` so `DomainMailCheck::shouldCheck()` in `src/Email/DomainMailCheck.php:L57-L60` skips forwarding subdomains.
    -   Pass `$parsed->mailbox` and `$parsed->domain` to `GeneratedAddress::assess()` in `src/Email/EmailAssessor.php:L45` to avoid false `email_generated` features in `src/Email/EmailAssessment.php:L58-L71`.
5.  Add unit tests in `tests/Unit/Email/EmailModuleTest.php`
    -   Test Proton, iCloud, Yandex, Fastmail, Yahoo, NFC and NFD aliases, `ext-intl` fallback, and forwarding subdomains in `tests/Unit/Email/EmailModuleTest.php:L88-L429`.

### 3. Blast radius and edge cases

-   Blast radius: Changes stay inside `src/Email/`, so `TrainingRowBuilder::build()` in `src/Model/TrainingRowBuilder.php:L76-L108` and existing Gmail or ASCII `EmailNormalizer::hash()` digests do not change. Stored hashes for newly folded Proton, iCloud, Yandex, Fastmail, Yahoo `-` tag, and NFD addresses now converge on one canonical mailbox.
-   Edge cases: Reference `\Normalizer::class` with a leading backslash so `tools/prove-standalone.php:L286-L293` passes, and keep raw `$mailbox` when `ext-intl` is absent or `\Normalizer::normalize()` returns `false`. Keep `$parsed->local` unnormalized so `EmailNormalizer::aliasSpread()` counts NFC and NFD variants, preserve leading `+` or `-` names, and omit MaxMind typo domains.

### Evidence Sources

- **[email_normalizer_parse_and_spread]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/EmailNormalizer.php#L30-L114 lowercases without NFC, strips only '+' tags, and folds only GMAIL_DOMAINS, while hash() and aliasSpread() group by ParsedEmail::canonical().
- **[parsed_email_value_object]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/ParsedEmail.php#L14-L33 holds raw lowercased local and domain alongside normalized mailbox, optional tag, and canonicalDomain.
- **[generated_address_hyphen_handling]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/GeneratedAddress.php#L38-L77 strips '+' tags and removes '-' characters without stripping Yahoo '-tag' suffixes before evaluating digits and stem_digits.
- **[domain_lists_forwarding_lookup]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainLists.php#L28-L31 and https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainLists.php#L153-L158 call listedWithParents() only for DomainFeed::DISPOSABLE and exact listed() for DomainFeed::FORWARDING.
- **[email_assessor_domain_and_stem]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/EmailAssessor.php#L23-L65 passes raw local part to GeneratedAddress::assess() and substitutes canonicalDomain only for gmail.com.
- **[domain_mail_check_forwarding_skip]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainMailCheck.php#L57-L60 skips DNS MX checks when forwarding, free, or disposable is true.
- **[email_assessment_feature_buckets]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/EmailAssessment.php#L58-L90 maps GeneratedAddress::LIKELY to email_generated=1.0 and treats email_tagged and email_free as context only.
- **[composer_ext_intl_suggest]**: https://github.com/JW-1980/device-id/blob/HEAD/composer.json#L14-L17 lists ext-intl under suggest rather than require so rules must degrade cleanly when ext-intl is absent.
- **[standalone_gate_namespace_scan]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/prove-standalone.php#L286-L293 scans unprefixed PascalCase static calls against DeviceId classes, requiring a leading backslash on \Normalizer::class.
- **[mailservices_fixture_forwarding_and_proton]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/email/mailservices-sample.json#L44-L87 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/email/mailservices-sample.json#L306-L325 list 33mail.com and anonaddy.me as forwarding services and group Proton hosts.
- **[maxmind_minfraud_email_normalization_docs]**: https://dev.maxmind.com/minfraud/normalizing-email-addresses-for-minfraud/ specifies NFC normalization on local parts, Fastmail subdomain folding, equivalent domain mapping, and Yahoo '-' alias removal.
- **[maxmind_minfraud_php_sdk_util]**: https://github.com/maxmind/minfraud-api-php/blob/main/src/MinFraud/Util.php applies Normalizer::FORM_C when Normalizer exists, maps equivalent Proton and Yandex domains, folds 118 Fastmail domains, and strips '-' tags on 54 Yahoo domains.
- **[apple_icloud_domain_equivalence]**: https://support.apple.com/en-us/118230 confirms that @icloud.com, @me.com, and @mac.com aliases deliver mail to the same iCloud mailbox.

---

## 7. Enforce probe failure contracts and server floors

**Priority:** P2 | **Problem:** API deletion and omission bypasses vs Fingerprint

### 1. Context and objectives

-   Problem statement: Stealth scripts and edited requests delete `Worker` or `matchMedia`, corrupt iframe `toString`, forge `unavailable` states, or send `probes: 1` to bypass gates. Unlike [Fingerprint Smart Signals](https://docs.fingerprint.com/docs/smart-signals-reference.md) and [Fingerprint tampering docs](https://docs.fingerprint.com/docs/protecting-from-client-side-tampering.md), `src/Rules/EnvironmentConsistency.php:L1881-L1950`, `src/Rules/IntegrityFindings.php:L480-L513`, and `src/Scoring/ProbeOmission.php:L165-L180` treat these edits as benign.
-   Business goal: Keep stealth automation and stripped replay requests in `challenge` or `block` bands on sign-up and password-reset flows without flagging honest browsers.
-   Hypothesis: Typed failure reasons, `realm-tampered` derivation, per-probe state allowlists, and a server `min_probe_set` floor will close all four bypasses with zero false positives.
-   Success metrics:
    -   Headed `puppeteer-extra-stealth` remains in `block` (score 80 or higher) when scripts delete `Worker` on both UTC and non-UTC hosts.
    -   `ProbeOmission::fires()` challenges `register` and `password_reset` envelopes that forge `unavailable` on synchronous probes or downgrade `probes` to `1`.
    -   Every honest capture in `tests/Unit/CaptureFixturesTest.php:L104-L125` and every perturbation in `tests/Unit/SingleRootCauseInvariantTest.php:L109-L165` stays free of false-positive blocks.

### 2. User scenarios

-   Scenario: Fraud operator protecting sign-up and password-reset endpoints
    -   User intent: The operator wants automated stealth browsers and stripped HTTP replays stopped at `register` and `password_reset` gates.
    -   Desired experience: The engine scores deleted APIs and tampered realms as explicit contradictions and raises stripped envelopes to `challenge` via `confidence_omission`.
-   Scenario: Legitimate visitor under strict Content Security Policy or privacy mode
    -   User intent: An honest user signs up from Brave, Firefox `resistFingerprinting`, or an embedded page whose CSP blocks worker execution.
    -   Desired experience: The collector reports `blocked` or `no-realm` instead of `no-worker` or `realm-tampered`, and the engine adds zero risk weight.
-   Scenario: Application integrator deploying a collector upgrade
    -   User intent: An integrator rolls out a new collector bundle while open tabs briefly submit claims from the previous bundle.
    -   Desired experience: The operator sets `min_probe_set` to `PROBE_SET - 1` during rollout and restores `PROBE_SET` once old tabs expire.

### 3. Functional requirements

-   Requirement 1: Preserve structured `unavailable` reasons in `resources/js/collector/index.ts:L117-L119` so `workerScope` in `resources/js/collector/value-probes.ts:L1043-L1072` distinguishes `no-worker` from `blocked`, `timeout`, and `released`.
-   Requirement 2: Add `Worker` and `matchMedia` to `LIE_TARGETS` in `resources/js/collector/phantom.ts:L131-L148` so `lieBattery` and `nativeToString` detect wrapper closures and proxies.
-   Requirement 3: Add contradiction rules in `src/Rules/EnvironmentConsistency.php:L1329-L1361` and `src/Rules/EnvironmentConsistency.php:L1881-L1950` for `no-worker` (weight 25) and `cssMedia` `'x'` errors (weight 15) on verified browser engines.
-   Requirement 4: Register the new check codes in `src/CheckRegistry.php:L74-L224` and `src/Reasons/ReasonCatalogue.php` and update `tools/probe-bypass-shapes.php:L234-L261`.
-   Requirement 5: Emit and derive `realm_tostring_mismatch` (weight 35) when `nativeToString` reports `realm-tampered` in `resources/js/collector/integrity.ts:L1378-L1385` and `src/Rules/IntegrityFindings.php:L480-L513`.
-   Requirement 6: Declare which probes can emit `unavailable` in `src/ProbeRegistry.php:L61-L128` so `src/Scoring/ProbeOmission.php:L165-L180` rejects forged `unavailable` states on the 17 always-synchronous tier-1 probes.
-   Requirement 7: Add `min_probe_set` (default `ProbeRegistry::PROBE_SET`) to `src/Scoring/OmissionGateSettings.php:L24-L74` and clamp client `probes` values in `src/Envelope/ClientClaimsEnvelope.php:L123-L126` and `src/ProbeRegistry.php:L298-L323`.

### 4. Constraints and guardrails

-   Cap every new rule at or below `EnvironmentConsistency::MAX_WEIGHT` (45) in `src/Rules/EnvironmentConsistency.php:L106` so no single root cause can reach `block`.
-   Keep `blocked`, `timeout`, `released`, `no-realm`, and `no-document` failure reasons silent so CSP worker restrictions and frame blockers never penalize honest visitors.
-   Require V8, SpiderMonkey, or JavaScriptCore marks from `tier1.engineIdentity` before firing `no-worker` or `cssMedia` deletion checks.
-   Keep `tier1` and hardware key inputs unchanged so `DeviceKeyDeriver` never re-keys existing returning devices.
-   Modify no framework dependencies in `src/` so `tools/prove-standalone.php` continues to pass.

### 5. Acceptance criteria

-   Deleting `window.Worker` (`reason: 'no-worker'`) on headed `puppeteer-extra-stealth` keeps the merged verdict in `block` on both UTC and non-UTC hosts.
-   Reporting `workerScope` as `{state: 'unavailable', reason: 'blocked'}` or `'timeout'` on honest Chromium, Firefox, and WebKit captures produces zero new findings.
-   Submitting `phantomRealm.nativeToString` as `{state: 'unavailable', reason: 'realm-tampered'}` with an empty `findings` list derives `realm_tostring_mismatch` (weight 35).
-   Forging `{state: 'unavailable'}` on the 17 synchronous tier-1 probes in `resources/js/collector/canonical.ts:L77-L100` fires `ProbeOmission::fires()` on `register` and `password_reset`.
-   Sending `probes: 1` or omitting `probes` under default settings evaluates expected probes against `ProbeRegistry::PROBE_SET` (5) instead of `LEGACY_PROBE_SET` (1).
-   `tests/Unit/SingleRootCauseInvariantTest.php:L109-L165`, `tests/Unit/CaptureFixturesTest.php:L104-L125`, and `tests/Unit/HonestTrafficRulesTest.php:L23-L378` pass without regressions.

### Evidence Sources

- **[worker_scope_no_worker_silence]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1043-L1046 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1881-L1950 return unavailable('no-worker') when Worker is absent and silence five worker comparison rules.
- **[css_media_error_marker_silence]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L153-L176 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1329-L1361 emit 'x' on matchMedia throws and silence touch_vs_pointer_media and media_hover_unanswered.
- **[wire_unwrap_drops_reason]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L117-L119 serializes non-ok tier1 and tier2 ProbeResult values as {state} without preserving the unavailable reason.
- **[phantom_realm_tampered_discarded]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/phantom.ts#L298-L306, https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/phantom.ts#L610-L615, and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/IntegrityFindings.php#L480-L513 tag tampered iframe toString as unavailable('realm-tampered') and discard it.
- **[probe_omission_blanket_unavailable]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L165-L180 accepts {state: 'unavailable'} on every probe even though 17 of 20 tier-1 probes in https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/canonical.ts#L77-L100 only emit ok or error.
- **[client_probe_set_downgrade]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L123-L126 and https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L137-L174 trust client-supplied probes: 1 and excuse 17 modern probes.
- **[single_root_cause_invariant]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L189-L224 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L109-L165 cap each evidence group at MAX_WEIGHT (45) so one root cause never blocks.
- **[fingerprint_smart_signals_reference]**: https://docs.fingerprint.com/docs/smart-signals-reference.md
- **[fingerprint_client_tampering_guide]**: https://docs.fingerprint.com/docs/protecting-from-client-side-tampering.md

---

## 8. Add transport timeouts, retries, and refcounted probes

**Priority:** P2 | **Problem:** Missing collector timeouts and retries vs Fingerprint

### 1. Context and objectives

-   Problem statement: Stalled sockets and transient HTTP 503 or 429 responses freeze `collectAndConfirm` in `resources/js/collector/index.ts:L644-L659` and lock tab markers in `resources/js/collector/boot.ts:L56-L119`. Concurrent runs also clear active listeners in `resources/js/collector/behavior.ts:L382-L449`, while competitors enforce timeouts and retries per [Fingerprint get() docs](https://docs.fingerprint.com/reference/js-agent-get-function.md) and [Fingerprint error docs](https://docs.fingerprint.com/reference/js-agent-error-handling.md).
-   Business goal: Keep sign-in, registration, and guest voting reliable during slow networks, temporary rate limits, and overlapping single-page actions without breaking existing collector call sites.
-   Hypothesis: Adding a 10-second deadline, fresh-nonce retries, confirmed `sessionStorage` markers, and reference-counted probes will eliminate unbounded form stalls and false tab lockouts.
-   Success metrics:
    -   `collectAndConfirm` settles within the configured `timeoutMs` budget (default 10000 ms) when `/challenge` or `/claims` stalls.
    -   `initFingerprint` retries on later page loads after failed `/claims` deliveries or expired HTTP 429 cooldowns.
    -   Overlapping `collectAndSendDetailed` runs preserve `tier2.behavior` data and isolated `workerScope` instances across concurrent callers.

### 2. User scenarios

-   Scenario: Visitor submits a gated guest vote or sign-in form over an unstable mobile connection.
    -   User intent: Complete the form action quickly even when one network packet drops or the edge returns HTTP 503.
    -   Desired experience: The collector aborts stalled sockets, retries transient failures within 10 seconds, and resolves `false` cleanly if the deadline expires.
-   Scenario: Multi-page visitor hits a temporary HTTP 429 rate limit or HTTP 503 error on `/claims`.
    -   User intent: Navigate to another decision page and receive a valid device check once the temporary fault clears.
    -   Desired experience: `initFingerprint` keeps `sessionStorage` unlocked when `/claims` fails and retries automatically after the HTTP 429 cooldown expires.
-   Scenario: Single-page application triggers two overlapping `collectAndSendDetailed` calls during route and modal transitions.
    -   User intent: Interact with the page without losing passive input aggregates or causing worker contention.
    -   Desired experience: Both runs retain passive input listeners until the last run finishes, and each run adopts its own pre-started worker.

### 3. Functional requirements

-   Requirement 1: Accept an optional `CollectionOptions` object with `timeoutMs` (default 10000), `maxRetries` (default 2), `endpoints`, and `signal` across `resources/js/collector/index.ts:L509-L659` and `resources/js/collector/boot.ts:L46-L53`, matching [Fingerprint get() docs](https://docs.fingerprint.com/reference/js-agent-get-function.md).
-   Requirement 2: Pass a deadline-bounded `AbortSignal` to `fetch` in `resources/js/collector/index.ts:L509-L540` and `resources/js/collector/transport.ts:L153-L185`, and tag aborted requests with reason `'timeout'` instead of throwing.
-   Requirement 3: Retry `requestChallenge` with jittered backoff on network errors, timeouts, HTTP 408, HTTP 429, and HTTP 5xx across fallback `endpoints` per [Fingerprint error docs](https://docs.fingerprint.com/reference/js-agent-error-handling.md).
-   Requirement 4: Retry failed `tier1` `/claims` deliveries within the remaining deadline by requesting a fresh challenge token before resending the collected `CollectionResult` when needed.
-   Requirement 5: Update `initFingerprint` in `resources/js/collector/boot.ts:L82-L120` to await `outcome.send.delivered`, remove the `sessionStorage` marker on failed delivery, and store an expiring cooldown timestamp on HTTP 429.
-   Requirement 6: Add an `acquireBehavior` reference-counted hold in `resources/js/collector/behavior.ts:L382-L449` modeled on `acquireShared` in `resources/js/collector/shared.ts:L90-L113` so concurrent runs do not remove active listeners early.
-   Requirement 7: Replace the single `prestartedScope` variable in `resources/js/collector/value-probes.ts:L1179-L1217` with a bounded FIFO queue so concurrent collections adopt separate pre-started workers.

### 4. Constraints and guardrails

-   Preserve positional string parameters on `collectAndSend`, `collectAndSendDetailed`, and `collectAndConfirm` in `resources/js/collector/index.ts:L575-L659` so existing host callers need no migration.
-   Never replay a spent challenge `nonce` on `/claims` after an HTTP response, respecting single-use slot validation in `src/Envelope/ClientClaimsEnvelope.php:L22-L25` and `src/Envelope/Slot.php:L8-L22`.
-   Keep `keepalive: true` on `/claims` and decline requests in `resources/js/collector/transport.ts:L167-L173`, and keep every payload within `MAX_PAYLOAD_BYTES` (24 KiB).
-   Follow the collector rules in `resources/js/collector/index.ts:L58-L69` by emitting no `console.*` calls, performing no persistent DOM mutations, and never throwing from public functions.
-   Cross-tab result caching and server-side challenge storage changes are out of scope for this option.

### 5. Acceptance criteria

-   `requestChallenge` and `sendClaims` attach an `AbortSignal` to `fetch`, and `collectAndConfirm` resolves `false` within `timeoutMs` when `/challenge` or `/claims` hangs.
-   Transient network errors and HTTP 503 responses on `/challenge` or `/claims` trigger bounded retries and succeed when a retry attempt answers HTTP 200.
-   `initFingerprint` clears `device-id:fp:<purpose>` when `outcome.send.delivered` resolves `false` and allows a fresh attempt after an HTTP 429 cooldown expires, updating `resources/js/collector/__tests__/boot.spec.ts:L172-L183`.
-   When two `collectAndSendDetailed` calls overlap and one fails or finishes early, `isBehaviorCollecting()` stays `true` until the second run snapshots `tier2.behavior`.
-   Two overlapping `collect` and `collectTier2` runs construct and adopt two independent pre-started `ScopeRun` workers without leaking timers.

### Evidence Sources

- **[collector_unbounded_challenge_and_confirm]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L509-L659
- **[collector_non_throwing_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L58-L69
- **[transport_post_without_abort_signal]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L153-L185
- **[boot_premature_marker_and_retry_check]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/boot.ts#L56-L119
- **[boot_spec_http_429_marker_pin]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/boot.spec.ts#L172-L183
- **[behavior_uncounted_global_listeners]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/behavior.ts#L382-L449
- **[shared_acquire_reference_counting]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/shared.ts#L90-L113
- **[worker_scope_single_prestarted_slot]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1179-L1217
- **[server_single_use_nonce_per_slot]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L22-L25
- **[server_envelope_slot_constants]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/Slot.php#L8-L22
- **[fingerprint_default_10s_client_timeout]**: https://docs.fingerprint.com/reference/js-agent-get-function.md
- **[fingerprint_automatic_retries_and_endpoints]**: https://docs.fingerprint.com/reference/js-agent-error-handling.md

---

## 9. Verify crawlers via vendor feeds and reverse DNS

**Priority:** P2 | **Problem:** Unverified DuckDuckBot and social crawlers vs Fingerprint

### 1. Goal and root cause

-   Root cause: `src/Crawlers/CrawlerCatalogue.php:L195-L200` leaves `duckduckbot` without [DuckDuckBot IP feed](https://duckduckgo.com/duckduckbot.json) and omits bots in [Fingerprint Bot Directory](https://fingerprint.com/bot-directory/) and [Cloudflare Verified Bots](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/). `src/Crawlers/TrafficClassification.php:L40-L67` skips fingerprinting and impersonation checks for unverifiable claims, and `src/Crawlers/IpRangeDirectory.php:L239-L243` drops bare IPs from JSON feeds.
-   Goal: Verify real search crawlers, social bots, and [Stripebot](https://docs.stripe.com/stripebot-crawler) while challenging spoofed `DuckDuckBot` headers and parsing bare IP feeds in JSON.

### 2. Proposed changes

1.  Update built-in crawler definitions in `src/Crawlers/CrawlerCatalogue.php`
    -   Add [DuckDuckBot IP feed](https://duckduckgo.com/duckduckbot.json) to `duckduckbot` in `src/Crawlers/CrawlerCatalogue.php:L195-L200` and add `duckassistbot` with [DuckAssistBot IP feed](https://duckduckgo.com/duckassistbot.json).
    -   Add `stripebot` (`crawl.stripe.com`), `meta` (`fbsv.net`, `tfbnw.net`), `linkedinbot` (`fwd.linkedin.com`), `pinterestbot` (`pinterest.com`), `amazonbot` (`crawl.amazonbot.amazon`), and `ahrefsbot` ([Ahrefs IP ranges](https://api.ahrefs.com/v3/public/crawler-ip-ranges)).
2.  Require fingerprints for unverified config-only claims in `src/Crawlers/TrafficClassification.php` and `src/Crawlers/TrafficGate.php`
    -   Pass a `$verifiableClaim` flag from `src/Crawlers/TrafficGate.php:L53-L84` into `src/Crawlers/TrafficClassification.php:L20-L43` when the matched definition has `rdnsSuffixes` or `rangeUrls`.
    -   Keep `fingerprintExpected()` `true` for unlisted config-only claims, while decidable claims keep `false` during `pending` or resolver outages.
3.  Parse bare IP addresses in JSON feeds in `src/Crawlers/IpRangeDirectory.php`
    -   Remove `str_contains($value, '/')` in `src/Crawlers/IpRangeDirectory.php:L239-L243` so `src/Crawlers/IpAddress.php:L100-L110` normalizes bare IP strings such as [Ahrefs IPs](https://api.ahrefs.com/v3/public/crawler-ips).
4.  Update crawler tests in `tests/Unit/Crawlers/` and docs in `README.md`
    -   Update `tests/Unit/Crawlers/CrawlerVerifierTest.php:L201-L235` and `README.md:L166-L171`, and test new crawlers, spoofed `DuckDuckBot`, bare IPs in JSON, and excluded user fetchers.

### 3. Blast radius and edge cases

-   Blast radius: `TrafficGate::classify()`, `CrawlerVerifier::verify()`, and `IpRangeDirectory::parse()` gain new verified crawlers while preserving `OperatorAllowlist` priority and `ALLOW_VERIFIED_MONITOR` rules. User-triggered fetchers (`meta-externalfetcher`, `amzn-user`, `ChatGPT-User`, `Claude-User`, `Perplexity-User`) remain excluded under `src/Crawlers/CrawlerCatalogue.php:L31-L40` and `tests/Unit/Crawlers/UserTriggeredFetchersTest.php:L99-L125`.
-   Edge cases: Egress IPs for [Meta web crawlers](https://developers.facebook.com/documentation/sharing/webmasters/web-crawlers) without PTR records resolve to `unverifiable` in `src/Crawlers/CrawlerVerifier.php:L175-L179` instead of false `forged` penalties. Non-IP strings and `/0` entries in JSON feeds still fail `IpAddress::normalise()` in `src/Crawlers/IpAddress.php:L51-L110` and never match traffic.

### Evidence Sources

- **[catalogue_unverified_duckduckbot_and_omissions]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/CrawlerCatalogue.php#L25-L221
- **[traffic_classification_unverifiable_bypass]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/TrafficClassification.php#L40-L67
- **[traffic_gate_classification_flow]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/TrafficGate.php#L53-L84
- **[ip_range_directory_bare_ip_filter]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpRangeDirectory.php#L239-L243
- **[ip_address_bare_host_normalise]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpAddress.php#L51-L110
- **[crawler_verifier_tests_default_claims]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Crawlers/CrawlerVerifierTest.php#L201-L235
- **[duckduckbot_official_json_feed]**: https://duckduckgo.com/duckduckbot.json
- **[duckassistbot_official_json_feed]**: https://duckduckgo.com/duckassistbot.json
- **[stripebot_fcrdns_documentation]**: https://docs.stripe.com/stripebot-crawler
- **[fingerprint_bot_directory_benchmark]**: https://fingerprint.com/bot-directory/
- **[cloudflare_verified_bots_benchmark]**: https://developers.cloudflare.com/bots/concepts/bot/verified-bots/
- **[ahrefs_public_ip_ranges_feed]**: https://api.ahrefs.com/v3/public/crawler-ip-ranges
- **[ahrefs_bare_ip_json_feed]**: https://api.ahrefs.com/v3/public/crawler-ips
- **[meta_web_crawlers_documentation]**: https://developers.facebook.com/documentation/sharing/webmasters/web-crawlers

---

## 10. Pass transport options and worker URL overrides

**Priority:** P2 | **Problem:** Laravel-coupled collector headers and worker vs Fingerprint

### 1. Goal and root cause

-   Root cause: `resources/js/shared/xsrf.ts:L30-L57`, `resources/js/collector/index.ts:L492-L579`, and `resources/js/collector/transport.ts:L167-L199` hardcode `XSRF-TOKEN`, `same-origin` credentials, and `/security/fingerprint/*` paths that ad blockers block per [Fingerprint proxy docs](https://docs.fingerprint.com/docs/cloudfront-proxy-integration-v2.md). Meanwhile, `resources/js/collector/value-probes.ts:L992-L996` reads `import.meta.env.DEV` without a guard and hides worker blocks unlike [Fingerprint CSP docs](https://docs.fingerprint.com/docs/js-agent-csp.md).
-   Goal: Decouple `@device-id/collector` from Laravel and Vite with per-call transport options, neutral default paths, and explicit `csp_block` diagnostics for [Fingerprint subdomain proxies](https://docs.fingerprint.com/docs/protecting-the-javascript-agent-from-adblockers.md).

### 2. Proposed changes

1.  Generalize CSRF resolution in `resources/js/shared/xsrf.ts` and `resources/js/collector/transport.ts`
    -   Add `csrfHeaders` in `resources/js/shared/xsrf.ts:L30-L57` to read `XSRF-TOKEN`, fall back to `<meta name="csrf-token">`, or omit empty headers.
    -   Add `TransportOptions` with `headers` and `credentials` to `claimHeaders`, `sendClaims`, and `sendDecline` in `resources/js/collector/transport.ts:L130-L199`.
2.  Thread `CollectorOptions` and neutral URLs through `resources/js/collector/index.ts` and `resources/js/collector/boot.ts`
    -   Replace `/security/fingerprint/*` defaults with `/security/device/challenge` and `/security/device/claims` in `resources/js/collector/index.ts:L575-L683`, and keep string URL overloads.
    -   Check `<meta name="device-id-disabled">` before `nc-fingerprint-disabled` in `resources/js/collector/index.ts:L160-L176`.
    -   Extend `BootOptions` in `resources/js/collector/boot.ts:L46-L119` with `headers`, `credentials`, `workerUrl`, and `data-device-*` attributes before `data-fingerprint-*` fallbacks.
3.  Guard `import.meta.env` and classify `csp_block` in `resources/js/collector/value-probes.ts`
    -   Guard `import.meta.env` in `createScopeWorker` at `resources/js/collector/value-probes.ts:L992-L996` and accept an optional same-origin `workerUrl` override.
    -   Return `unavailable('csp_block')` when `Worker` throws `SecurityError` or errors on load in `resources/js/collector/value-probes.ts:L1070-L1092` and `resources/js/collector/value-probes.ts:L2976-L2995`.
4.  Update Vitest suites in `resources/js/collector/__tests__/`
    -   Add CSRF, `credentials`, neutral route, `import.meta.env`, and `csp_block` tests in `resources/js/collector/__tests__/collector.spec.ts`, `resources/js/collector/__tests__/boot.spec.ts`, and `resources/js/collector/__tests__/workerScope.spec.ts`.

### 3. Blast radius and edge cases

-   Blast radius: `README.md:L5-L6` promises framework-free PHP, and `unwrapForWire` in `resources/js/collector/index.ts:L117-L118` keeps wire shapes unchanged for `src/CheckRegistry.php:L149-L151` and `src/Scoring/ConfidenceScorer.php:L67-L73`. Existing hosts that pass explicit `/security/fingerprint/*` URLs or `data-fingerprint-*` attributes keep current behavior.
-   Edge cases: When cookies and meta tags are absent, `csrfHeaders` omits CSRF headers instead of sending an empty `X-XSRF-TOKEN` value. Cross-origin `workerUrl` values throw `SecurityError`, which `workerScope` catches and reports as `unavailable('csp_block')` without throwing to the page.

### Evidence Sources

- **[readme_framework_free_claim]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L5-L6 and https://github.com/JW-1980/device-id/blob/HEAD/README.md#L195-L196 position jw-1980/device-id as plain PHP 8.2+ without Laravel or Symfony while xsrf.ts reads Laravel X-XSRF-TOKEN.
- **[xsrf_cookie_hardcode]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/shared/xsrf.ts#L30-L57 scans document.cookie only for XSRF-TOKEN and returns an empty string otherwise.
- **[collector_index_transport_and_routes]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L160-L683 hardcodes nc-fingerprint-disabled, X-XSRF-TOKEN, same-origin credentials, and /security/fingerprint/* default URLs.
- **[collector_transport_post_headers]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L167-L199 hardcodes credentials: 'same-origin' in post() and sends X-XSRF-TOKEN in claimHeaders().
- **[collector_boot_options]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/boot.ts#L15-L119 exposes only purpose, challengeUrl, and claimsUrl with data-fingerprint-* attributes.
- **[value_probes_import_meta_worker]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L992-L1092 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L2976-L2995 read import.meta.env.DEV without a guard and collapse worker failures to unavailable('blocked').
- **[server_worker_scoring_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L149-L151 and https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L67-L73: worker_vs_window_* checks and tier2:workerScope weight 300 depend on workerScope.
- **[fingerprint_adblocker_subdomain_docs]**: https://docs.fingerprint.com/docs/protecting-the-javascript-agent-from-adblockers.md
- **[fingerprint_cloudfront_random_path_docs]**: https://docs.fingerprint.com/docs/cloudfront-proxy-integration-v2.md
- **[fingerprint_csp_block_docs]**: https://docs.fingerprint.com/docs/js-agent-csp.md

---

## 11. Align engine detection for iOS WebKit User-Agents

**Priority:** P2 | **Problem:** CriOS and iOS WebView mismatches vs Fingerprint

### 1. Goal and root cause

-   Root cause: `src/Rules/EnvironmentConsistency.php:L1684` requires `Version/` for `webkit` JA4 profiles and flags `CriOS/` at weight 20, while `src/Rules/EnvironmentConsistency.php:L3338-L3356` returns `null` on `FxiOS/` and iOS `WKWebView`. That `null` result silences `privateMode()` in `src/Signals/SmartSignals.php:L210-L214` and prevents `webgl:webkit` linking across `src/Keys/DeviceComponents.php:L966` and `src/Matching/DeviceMatcher.php:L394-L401`, while `src/Support/UserAgentSummary.php:L61-L68` returns `Unknown browser`.
-   Goal: Match [Fingerprint support for iOS in-app browsers](https://docs.fingerprint.com/docs/identifying-in-app-browsers-for-ios.md) and [incognito detection in Fingerprint Smart Signals](https://docs.fingerprint.com/docs/smart-signals-reference.md) across Safari, `CriOS`, `FxiOS`, `EdgiOS`, `OPiOS`, and iOS `WKWebView`. Eliminate the 20-point `ja4_vs_ua` false positive on `CriOS` and restore `sig_private_mode`, `webgl:webkit` linking, and coarse browser summaries.

### 2. Proposed changes

1.  Expand WebKit detection in `src/Rules/EnvironmentConsistency.php:L3338-L3356` and `src/Rules/EnvironmentConsistency.php:L3478-L3490`
    -   Add `iPod` to `uaOsFamily()` in `src/Rules/EnvironmentConsistency.php:L3484` so every iOS device resolves to `ios`.
    -   Map `FxiOS/`, `EdgiOS/`, and `OPiOS/` to `webkit` in `uaEngineFamily()` at `src/Rules/EnvironmentConsistency.php:L3342-L3349`.
    -   Return `webkit` from `uaEngineFamily()` when `uaOsFamily()` returns `ios` and the string contains `AppleWebKit/`.
2.  Compare engine families in `ja4_vs_ua` at `src/Rules/EnvironmentConsistency.php:L1666-L1689`
    -   Return `null` when `$claimed` equals `$family` instead of requiring `Version/` and `Safari/` for `webkit`.
    -   Keep `ja4_vs_ua` active when a `chromium` or `gecko` profile contradicts an iOS `webkit` User-Agent.
3.  Update browser buckets in `src/Support/UserAgentSummary.php:L61-L68` and `src/Support/UserAgentSummary.php:L125-L137`
    -   Extend `Firefox` to match `FxiOS/` and `Opera` to match `OPiOS/` in `src/Support/UserAgentSummary.php:L63-L65`.
    -   Tighten `Edge` in `src/Support/UserAgentSummary.php:L62` to match `Edg/`, `Edge/`, `EdgA/`, and `EdgiOS/` major versions.
    -   Return `WebView` in `src/Support/UserAgentSummary.php:L125-L137` for iOS `AppleWebKit/` strings without `Safari/` to emit `WebView on iOS`.
4.  Add unit tests for rules, signals, matching, and summaries
    -   Add `ja4_vs_ua` and `ua_vs_engine` checks for `CriOS/`, `FxiOS/`, and `WKWebView` in `tests/Unit/HonestTrafficRulesTest.php:L72-L99`.
    -   Add private-mode tests for ephemeral `WKWebView` and `FxiOS/` claims in `tests/Unit/SmartSignalsTest.php:L308-L336`.
    -   Assert `webgl:webkit` keying and Safari linking in `tests/Unit/DeviceComponentsTest.php:L120-L135` and `tests/Unit/DeviceMatcherCrossEngineTest.php:L177-L195`.
    -   Add `FxiOS/`, `OPiOS/`, and low-entropy `WKWebView` cases in `tests/Unit/UserAgentSummaryTest.php:L30-L62`.

### 3. Blast radius and edge cases

-   Blast radius: `SmartSignals::privateMode()` in `src/Signals/SmartSignals.php:L211`, `DeviceComponents::fromClaims()` in `src/Keys/DeviceComponents.php:L164`, and `DeviceMatcher::agreement()` in `src/Matching/DeviceMatcher.php:L375-L454` consume `uaEngineFamily()` automatically without code changes. Existing `browser_key` and `hardware_key` values stay identical, while iOS `WKWebView` and `FxiOS/` GPU classes move from `webgl:unknown` to `webgl:webkit`.
-   Edge cases: Keep `Firefox/`, `Edg/`, `OPR/`, and `Chrome/` ahead of iOS tokens so Android WebViews with `Version/4.0` stay `chromium`. Native iOS apps that remove `AppleWebKit/` from custom User-Agents still return `null` from `uaEngineFamily()` and stay silent. Collapse all social `WKWebView` wrappers into `WebView on iOS` so `UserAgentSummary` never exposes app names or versions.

### Evidence Sources

- **[ja4_vs_ua_webkit_version_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1666-L1689 requires Version/ and Safari/ for webkit JA4 profiles and fires at weight 20 on CriOS.
- **[ua_engine_family_ios_gaps]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3338-L3356 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3478-L3490 omit FxiOS/, EdgiOS/, OPiOS/, iOS WKWebView, and iPod.
- **[smart_signals_private_mode_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L201-L261 returns null from privateMode() when uaEngineFamily() returns null despite JavaScriptCore webkit marks.
- **[device_components_webgl_keying]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L163-L192 and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L928-L967 prefix WebGL hashes with webgl:unknown when engine is null.
- **[device_matcher_webkit_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L374-L454 treats webgl:unknown and webgl:webkit as incomparable and skips WebKit exemptions when engine is null.
- **[user_agent_summary_ios_buckets]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/UserAgentSummary.php#L61-L68 and https://github.com/JW-1980/device-id/blob/HEAD/src/Support/UserAgentSummary.php#L125-L137 omit FxiOS/, OPiOS/, and iOS WKWebView patterns.
- **[fingerprint_ios_webview_docs]**: https://docs.fingerprint.com/docs/identifying-in-app-browsers-for-ios.md
- **[fingerprint_smart_signals_incognito_docs]**: https://docs.fingerprint.com/docs/smart-signals-reference.md
- **[php_reproduction_harness]**: /tmp/artifacts/ios-crios-and-webview-mismatches-repro.php (lines 1-304) and /tmp/artifacts/ios-crios-and-webview-mismatches-output.txt (lines 1-57) reproduce score 39 on CriOS, null privateMode, and no_high_entropy_agreement link veto.

---

## 12. Verify Web Bot Auth with Ed25519 directories

**Priority:** P2 | **Problem:** Unverified Web Bot Auth vs Fingerprint

### 1. Goal and root cause

-   Root cause: `src/Transport/TransportIntegrity.php:L334-L342` emits `agent_self_identified` at weight `0` (`src/CheckRegistry.php:L119-L121`) on header presence alone, while `src/Crawlers/TrafficGate.php:L44-L84` ignores signed agents. Competitors verify Ed25519 keys per [Fingerprint AI docs](https://docs.fingerprint.com/docs/ai-agents.md), [Fingerprint signature docs](https://docs.fingerprint.com/docs/bot-detection/web-bot-auth-implementation.md), and [Cloudflare signature docs](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/).
-   Goal: Verify RFC 9421 Ed25519 signatures against cached JWKS directories so `TrafficGate` allows verified agents and `TransportIntegrity` flags spoofed claims.

### 2. Proposed changes

1.  Parse RFC 9421 signature headers in `src/Transport/`
    -   Extend `src/Transport/StructuredFieldList.php:L182-L216` to parse RFC 8941 dictionaries and byte sequences.
    -   Add `src/Transport/WebBotAuthMessage.php` to parse `Signature-Agent`, `Signature-Input`, and `Signature` and build the RFC 9421 signature base.
    -   Require HTTPS `Signature-Agent` origins, `@authority` and `signature-agent` coverage, `alg="ed25519"`, `tag="web-bot-auth"`, `keyid`, and live `created` and `expires` timestamps.
2.  Add cached JWKS verification in `src/Crawlers/`
    -   Add `src/Crawlers/AgentDirectory.php` using `src/Crawlers/RangeFetcher.php:L15-L18` and `src/Crawlers/CrawlerCache.php:L14-L34` with stale-while-failing TTLs like `src/Crawlers/IpRangeDirectory.php:L44-L111`.
    -   Fetch `/.well-known/http-message-signatures-directory` for enabled origins during background refresh, and index Ed25519 keys by RFC 7638 thumbprint.
    -   Add `src/Crawlers/AgentVerifier.php` to verify cached keys via `sodium_crypto_sign_verify_detached` and return states matching `src/Crawlers/CrawlerVerification.php:L18-L30`.
    -   Suggest `ext-sodium` in `composer.json:L14-L17` and return `unverifiable` when the extension is absent.
3.  Wire allowances and impersonation rules into scoring
    -   Add `Verdict::ALLOW_VERIFIED_AGENT` in `src/Support/Verdict.php:L42-L48` and include it in `src/Reasons/ReasonCatalogue.php:L88-L89`.
    -   Pass optional agent verification through `src/Crawlers/TrafficGate.php:L44-L84`, `src/Crawlers/TrafficClassification.php:L18-L77`, and `src/Support/TransportRequestFacts.php:L23-L58`.
    -   Register `transport_agent_impersonation` at weight `45` in `src/CheckRegistry.php:L119-L122` and `src/Rules/EnvironmentConsistency.php:L470-L476`.
    -   Emit hard `agent_impersonation` in `src/Transport/TransportIntegrity.php:L334-L342` on invalid or forged headers, and record verified origin witnesses in `src/Transport/TransportIntegrity.php:L352-L390`.
4.  Update and add unit tests in `tests/Unit/`
    -   Update `tests/Unit/AgentShapeRulesTest.php:L446-L468` so dummy `:abc=:` and bare `"x"` headers trigger `agent_impersonation` at score `68`.
    -   Add `tests/Unit/Crawlers/WebBotAuthVerifierTest.php` for valid Ed25519 signatures, expired windows, cold-cache `pending` states, and `ALLOW_VERIFIED_AGENT` claims.

### 3. Blast radius and edge cases

-   Blast radius: `TrafficGate::classify`, `TransportIntegrity::analyse`, `Verdict`, and `CheckRegistry` gain optional inputs while keeping existing browser and crawler verdicts unchanged.
-   Edge cases: Cold directory caches or missing `ext-sodium` return `pending` or `unverifiable` without false penalties, and proxies require `$facts->authority` or trusted `Host` headers.

### Evidence Sources

- **[transport_integrity_agent_presence_check]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L334-L342 emits soft agent_self_identified on header presence without Ed25519 or expiry checks.
- **[transport_integrity_witness_fields]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L352-L390 omits signature headers and verified agent origins from transport witnesses.
- **[structured_field_list_parser]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/StructuredFieldList.php#L182-L216 parses RFC 8941 bare items but currently rejects base64 byte sequences.
- **[traffic_gate_allowance_cascade]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/TrafficGate.php#L44-L84 classifies only IP, User-Agent, and deviceKey with no allowance for signed agents.
- **[traffic_classification_decisions]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/TrafficClassification.php#L18-L77 applies allowance decisions and emits impersonation findings for forged claims.
- **[ip_range_directory_cache_pattern]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpRangeDirectory.php#L44-L111 implements cache-only request lookups and stale-while-failing background fetches via RangeFetcher and CrawlerCache.
- **[crawler_verifier_fail_closed_states]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/CrawlerVerification.php#L18-L30 defines verified, forged, pending, and unverifiable states so cold caches fail closed.
- **[check_registry_impersonation_weights]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L119-L122 sets transport_agent_self_identified to weight 0 and transport_crawler_impersonation to weight 45.
- **[environment_consistency_transport_weights]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L470-L476 defines tunable weights for hard transport findings and crawler impersonation at weight 45.
- **[verdict_allowance_constants]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Verdict.php#L42-L48 defines ALLOW_VERIFIED_CRAWLER, ALLOW_VERIFIED_MONITOR, ALLOW_LISTED, and DECISION_SCORE.
- **[reason_catalogue_allowances]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L88-L89 maps allowed traffic markers to the allow_listed lowering reason.
- **[composer_suggested_extensions]**: https://github.com/JW-1980/device-id/blob/HEAD/composer.json#L14-L17 lists optional PHP extensions that degrade gracefully when absent.
- **[agent_shape_rules_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/AgentShapeRulesTest.php#L446-L468 asserts dummy 3-byte signatures from 1970 and bare x headers score 0 and pass.
- **[fingerprint_ai_agents_docs]**: https://docs.fingerprint.com/docs/ai-agents.md documents signed, verified, and spoofed identity states for Web Bot Auth verification.
- **[fingerprint_web_bot_auth_docs]**: https://docs.fingerprint.com/docs/bot-detection/web-bot-auth-implementation.md specifies Ed25519 signatures over @authority and signature-agent backed by /.well-known/http-message-signatures-directory.
- **[cloudflare_web_bot_auth_docs]**: https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/ specifies Cloudflare Ed25519 directory checks, HTTPS quoted Signature-Agent origins, and expiry validation.
