# Advance Device Identity Resolution — Recommended Solutions

This document compiles all 12 recommended (rank 1) technical solution specifications from the **Advance device identity resolution** loop for `jw-1980/device-id`. Solutions are ordered by priority (**P1** first, followed by **P2**), and each specification preserves its full context, requirements or proposed changes, constraints, acceptance criteria, and evidence sources.

## Table of Contents

### P1

1. [Project compact slot context across tiers](#1-project-compact-slot-context-across-tiers) — *Task: Two-slot scoring silences rules and privacy gates* (Medium altitude)
2. [Harden probe gates, collector checks, and spoof rules](#2-harden-probe-gates-collector-checks-and-spoof-rules) — *Task: Envelope downgrades and probe errors silence tamper checks* (Medium altitude)
3. [Add hierarchical persona resolution with behavioral fusion](#3-add-hierarchical-persona-resolution-with-behavioral-fusion) — *Task: Engine merges distinct users on shared devices* (High altitude)
4. [Add dedicated behavior slot for form telemetry](#4-add-dedicated-behavior-slot-for-form-telemetry) — *Task: Behavior collector stops early and leaks key hashes* (Medium altitude)

### P2

5. [Separate claimed browser identity from measured engine](#5-separate-claimed-browser-identity-from-measured-engine) — *Task: Missing WebKit mapping splits iOS and WebView sessions* (Medium altitude)
6. [Drop client digests and pace WebKit collection](#6-drop-client-digests-and-pace-webkit-collection) — *Task: Unused client digest and WebKit timers stall collection* (Low altitude)
7. [Harden JA4 checks and preserve session baselines](#7-harden-ja4-checks-and-preserve-session-baselines) — *Task: JA4 and temporal checks miss resumed TLS spoofs* (Low altitude)
8. [Demote panel veto with zoom tolerance in DeviceMatcher](#8-demote-panel-veto-with-zoom-tolerance-in-devicematcher) — *Task: Display zoom and monitor changes split honest devices* (Medium altitude)
9. [Score soft signals across distinct rule families](#9-score-soft-signals-across-distinct-rule-families) — *Task: Risk scoring ignores soft and network signals* (High altitude)
10. [Derive hardware sketch tokens and block software GL](#10-derive-hardware-sketch-tokens-and-block-software-gl) — *Task: Hardware identity diverges across browsers on one device* (Medium altitude)
11. [Gate RFP canvas, audio, and permission probes](#11-gate-rfp-canvas-audio-and-permission-probes) — *Task: Collector triggers RFP canvas prompts and console warnings* (Low altitude)
12. [Unify matcher stages and normalize blocking keys](#12-unify-matcher-stages-and-normalize-blocking-keys) — *Task: Network gating and hard blocking mislink mobile sessions* (Medium altitude)

---

## 1. Project compact slot context across tiers

**Priority:** P1 | **Altitude:** Medium | **Task:** Two-slot scoring silences rules and privacy gates

### 1. Context and objectives

-   Problem statement: `ClientClaimsEnvelope` strips tier-1 claims on `slot: "tier2"` (`src/Envelope/ClientClaimsEnvelope.php:L187-L198`), and the [non-PII probe-state contract](https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ScoredClaims.php#L42-L68) (`src/Scoring/ScoredClaims.php:L42-L68`) stores states without raw values. Separate scoring silences 10 cross-tier rules, blocks `timezone-intl-only` at 85, breaks privacy gates, and cuts tier-1 spoof recall to 48.72% (`/tmp/artifacts/two-slot-claim-split-results.json:L2-L21`).
-   Business goal: Restore full cross-tier detection, privacy unlinkability, and single-cause safety while preserving fast tier-1 collection and zero PII storage.
-   Hypothesis: Passing a non-PII `Slot1Context` summary into tier-2 evaluation and gating tier-2 completion per purpose will restore single-body parity.
-   Success metrics:
    -   Two-slot evaluation fires all 10 cross-tier rules and preserves `SmartSignals` features across all 71 dataset captures (`/tmp/artifacts/two-slot-claim-split-results.json:L3-L10`).
    -   Two-slot evaluation keeps `timezone-intl-only` at score 75 (`challenge`) instead of 85 (`block`) (`tests/Unit/SingleRootCauseInvariantTest.php:L108-L120`).
    -   Honest Brave and Firefox RFP captures keep `null` `hardwareIdentity` and `null` untrusted components after `slot: "tier2"` (`src/Keys/DeviceKeyDeriver.php:L233-L251`).
    -   Gated redemptions challenge missing tier-2 envelopes via `ProbeOmission`, and `collectAndConfirm` supports full tier-2 confirmation (`src/Scoring/ProbeOmission.php:L283-L306`, `resources/js/collector/index.ts:L644-L659`).

### 2. User scenarios

-   Scenario: Honest visitor using Brave Shields, Firefox `resistFingerprinting`, or a time-zone extension
    -   User intent: Browse or sign in without false blocking, elevated privacy penalties, or cross-session hardware tracking.
    -   Desired experience: Tier-1 collection finishes quickly, and tier-2 scoring preserves the [privacy key contract](https://github.com/JW-1980/device-id/blob/HEAD/README.md#L109-L126) (`README.md:L109-L126`), `null` `hardwareIdentity`, and the [single-cause block contract](https://github.com/JW-1980/device-id/blob/HEAD/README.md#L551-L570) (`README.md:L551-L570`).
-   Scenario: Host application redeeming a sign-up or a guest vote with hardware deduplication
    -   User intent: Enforce tier-2 spoof checks on registration and compute `hardwareIdentity` and cross-browser links before recording a vote.
    -   Desired experience: `ProbeOmission` challenges gated redemptions that lack `slot: "tier2"`, and `collectAndConfirm` awaits tier-2 delivery when requested (`resources/js/collector/index.ts:L644-L659`).
-   Scenario: Adversarial bot spoofing OS or GPU signals or dropping `slot: "tier2"`
    -   User intent: Evade cross-tier rules by splitting envelopes or withholding `slot: "tier2"` after `slot: "tier1"` succeeds.
    -   Desired experience: Tier-2 evaluation runs all cross-tier checks against `Slot1Context`, while missing tier-2 slots trigger `confidence_omission` (`challenge`) (`src/Scoring/ProbeOmission.php:L318-L363`).

### 3. Functional requirements

-   Requirement 1: Add an immutable `Slot1Context` class in `DeviceId\Scoring` for categorical `slot: "tier1"` flags (`src/Scoring/ScoredClaims.php:L42-L68`). Record engine family, OS family, SpiderMonkey mark completeness, Brave brand presence, core bucket, desktop status, and VM screen match. Store 2-letter region codes, lie-battery class, conformance cleanliness, protection booleans, and names of untrusted tier-1 components.
-   Requirement 2: Pass an optional `Slot1Context` into `EnvironmentConsistency` (`src/Rules/EnvironmentConsistency.php:L2412-L2910`) and `SmartSignals` (`src/Signals/SmartSignals.php:L72-L261`) on `slot: "tier2"`. Use `Slot1Context` fallbacks to evaluate all 10 cross-tier rules, 6 `SmartSignals` features, `protectedGecko()`, and `protectedBrave()`.
-   Requirement 3: Update `VerdictScorer::merged()` (`src/Scoring/VerdictScorer.php:L141-L168`) to replace stored `lie_battery_failed` with `lie_battery_privacy_tool` (`src/CheckRegistry.php:L197-L204`) on confirmed page-only patches (`src/Rules/EnvironmentConsistency.php:L2684-L2697`).
-   Requirement 4: Pass `Slot1Context` into `DeviceComponents::untrusted()`, `DeviceComponents::merge()`, and `DeviceKeyDeriver::keys()` (`src/Keys/DeviceComponents.php:L248-L310`, `src/Keys/DeviceComponents.php:L495-L507`, `src/Keys/DeviceKeyDeriver.php:L148-L170`). Return `null` from `hardwareIdentity()` under protection flags and prevent `merge()` from overwriting untrusted components.
-   Requirement 5: Add `require_tier2_purposes` to `OmissionGateSettings` (`src/Scoring/OmissionGateSettings.php:L49-L73`) and check tier-2 presence in `ProbeOmission` (`src/Scoring/ProbeOmission.php:L283-L363`). Emit weight-0 `confidence_omission` and raise `pass` or `elevated` to `challenge` when a gated redemption lacks `slot: "tier2"`.
-   Requirement 6: Add an optional confirmation mode to `collectAndConfirm` (`resources/js/collector/index.ts:L651-L659`) so callers can await `outcome.tier2` for `hardwareIdentity` and `DeviceMatcher` links (`src/Matching/DeviceMatcher.php:L198-L227`).
-   Requirement 7: Add two-slot evaluation to `CaptureAnalysis` (`tools/capture/CaptureAnalysis.php:L146-L162`) and assert parity in `SingleRootCauseInvariantTest` (`tests/Unit/SingleRootCauseInvariantTest.php:L108-L120`).

### 4. Constraints and guardrails

-   Keep `src/` free of database queries, HTTP calls, and framework symbols (`tools/prove-standalone.php:L86-L162`).
-   Store zero raw User-Agent strings, full BCP-47 tags, or screen pixel dimensions in `Slot1Context` or `ScoredClaims::probeStates()` (`src/Scoring/ScoredClaims.php:L42-L68`).
-   Keep `ClientClaimsEnvelope::signalClaims()` stripping unverified client `tier1` blocks from `slot: "tier2"` (`src/Envelope/ClientClaimsEnvelope.php:L187-L198`).
-   Never change the numeric risk score or produce `block` in `ProbeOmission` (`src/Scoring/ProbeOmission.php:L318-L363`), and exclude `signin` from `require_tier2_purposes` by default.
-   Host database migrations and Laravel controller changes in consuming applications remain out of scope for this repository.

### 5. Acceptance criteria

-   `Slot1Context` serializes to a bounded map of booleans, fixed enums, 2-letter region codes, and component names without raw claim values.
-   Two-slot evaluation with `Slot1Context` matches `CaptureAnalysis::mergedClaims()` on scores, bands, reasons, features, `hardwareIdentity`, and components across all 71 unique captures.
-   `SingleRootCauseInvariantTest` passes on the two-slot view and keeps `dacc57c74d71.linux.chromium.headed.timezone-intl-only.json` at score 75 (`challenge`).
-   Brave Balanced and Firefox RFP captures retain `null` `hardwareIdentity` and `null` values for all untrusted components after `slot: "tier2"`.
-   Redeeming a `tier1`-only observation for a purpose in `require_tier2_purposes` emits `confidence_omission` at weight 0 and raises the band to `challenge`.
-   Calling `collectAndConfirm` in tier-2 confirmation mode resolves `true` only after both slots receive 2xx responses.
-   All verification gates pass, including `tools/prove-standalone.php:L320-L324`, PHPUnit, Vitest, and TypeScript type checks.

### Evidence Sources

- **[audit_two_slot_divergences]**: /tmp/artifacts/two-slot-claim-split-results.json#L2-L21 and /tmp/artifacts/two-slot-claim-split-audit.php#L186-L538 measuring 0% recall on 10 cross-tier rules, score 85 on timezone-intl-only, privacy leaks, and 48.72% tier-1 spoof recall.
- **[envelope_tier1_stripping]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L187-L198 where signalClaims() restricts slot tier2 to tier2 and integrity.
- **[scored_claims_non_pii_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ScoredClaims.php#L42-L68 specifying that probeStates() stores probe states and never stores raw claim values.
- **[cross_tier_rules_and_privacy_gates]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2412-L2910 where cross-tier rules, isPageOnlyPatch(), protectedGecko(), and protectedBrave() read tier1 and tier2 paths together.
- **[smart_signals_cross_tier_features]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L72-L261 where localeAgainstCountry(), virtualMachine(), androidEmulator(), and privateMode() require both tiers.
- **[verdict_scorer_merge_and_groups]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L141-L168 and https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L197-L204 where merged() unions disagreements monotonically and claimed_identity excludes lie_battery_failed.
- **[device_components_and_hardware_identity]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L248-L310, https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L495-L507, and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L233-L251 governing untrusted components, merge overwrites, and hardwareIdentity privacy guards.
- **[probe_omission_and_settings]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L276-L363 and https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/OmissionGateSettings.php#L49-L73 where fires() checks only envelopes present in the record.
- **[collector_confirm_and_matcher_veto]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L622-L659 and https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L198-L227 where collectAndConfirm() resolves after slot tier1 before high-entropy tier2 components arrive.
- **[capture_analysis_and_invariant_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L110-L162, https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L108-L120, and https://github.com/JW-1980/device-id/blob/HEAD/README.md#L551-L570 documenting pre-merged harness evaluation and the single-cause block invariant.
- **[privacy_key_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L109-L126 documenting null hardwareIdentity guarantees on protected Brave and Firefox profiles.
- **[standalone_framework_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/prove-standalone.php#L86-L162 enforcing zero framework symbols or helper calls in src/.

---

## 2. Harden probe gates, collector checks, and spoof rules

**Priority:** P1 | **Altitude:** Medium | **Task:** Envelope downgrades and probe errors silence tamper checks

### 1. Context and objectives

-   Problem statement: Attackers send legacy probe sets in `src/Envelope/ClientClaimsEnvelope.php:L123-L130` or error states in `src/Scoring/ProbeOmission.php:L165-L180` to silence tamper rules. Collector gaps, WebGL noise classification, and `claimed_identity` grouping also leave spoof recall at 61.54% across 39 fixtures (`tools/ml/evaluate.php:L38-L64`).
-   Business goal: Stop probe-silencing evasions and raise spoof detection recall for NutriCompare and WelZoLekker without false blocks on honest browsers.
-   Hypothesis: Enforcing `v: 3` probe floors, weighting integrity probes, checking `window.screen` descriptors, and refining rule groups will close evasion paths.
-   Success metrics:
    -   `ProbeOmission` challenges `v: 3` envelopes that downgrade `probes` below the configured floor or report infallible probe errors.
    -   `ConfidenceScorer` drops confidence below 80 when a client replaces all 11 integrity probes with error or unavailable states.
    -   Rule recall across `class:spoof` fixtures in `tools/ml/evaluate.php:L38-L64` increases while honest fixtures keep a 0% false-positive rate.
    -   All invariants in `tests/Unit/SingleRootCauseInvariantTest.php:L108-L302` pass without letting a single root cause reach `block`.

### 2. User scenarios

-   Scenario: An adversarial client downgrades `probes` or injects error states to hide browser tampering.
    -   User intent: An attacker strips sets 2 through 5 probes or sends `{"state": "error"}` on all integrity probes during sign-up.
    -   Desired experience: `ClientClaimsEnvelope` and `ProbeOmission` reject legacy downgrades and raise the verdict band to `challenge` with lowered confidence.
-   Scenario: A stealth script patches `window.screen`, WebGL vendor strings, or cross-engine User-Agent claims.
    -   User intent: A scripted browser overrides `screen.width`, `WebGLRenderingContext.prototype.getParameter`, or User-Agent headers to impersonate another device or engine.
    -   Desired experience: The collector and `EnvironmentConsistency` detect the overrides and score the visit in the `challenge` or `block` band.
-   Scenario: An honest visitor uses Firefox `resistFingerprinting`, Brave, or a User-Agent switcher extension.
    -   User intent: A privacy-conscious person browses with canvas protection, blocked workers, or a single User-Agent override.
    -   Desired experience: Environment-dependent `unavailable` states stay excused from omission gates, and a single User-Agent override never reaches `block`.

### 3. Functional requirements

-   Requirement 1: Add a configurable `min_probe_set` floor in `src/Scoring/OmissionGateSettings.php:L24-L74` and enforce it for `v: 3` envelopes in `src/Envelope/ClientClaimsEnvelope.php:L123-L130`. Default `min_probe_set` to `ProbeRegistry::PROBE_SET` and allow `PROBE_SET - 1` during rolling deploys.
-   Requirement 2: Keep every `core` method from `src/ProbeRegistry.php:L61-L128` mandatory in `src/Scoring/ProbeOmission.php:L188-L218`, including `engineIdentity` and `resistance`, for every probe set.
-   Requirement 3: Reject `{"state": "error"}` in `src/Scoring/ProbeOmission.php:L165-L180` so error tags never count as valid reports. Reject `unavailable` on infallible synchronous probes (`wrongReceiver`, `descriptorIntegrity`, `mathDual`, `domBlockers`, `automationMarks`, `lieBattery`, `resistance`).
-   Requirement 4: Add `integrity:*` weights to `src/Scoring/ConfidenceScorer.php:L35-L132` and update `tests/Unit/ProbeSetTest.php:L118-L131`. Give zero credit to `error` states and penalize `unavailable` on infallible integrity probes.
-   Requirement 5: Extend `descriptorIntegrity` in `resources/js/collector/integrity.ts:L247-L285` and `wrongReceiver` in `resources/js/collector/integrity.ts:L205-L219` to inspect `window.screen` descriptors (`width`, `height`, `availWidth`, `availHeight`, `colorDepth`, `pixelDepth`). Update `LIE_TARGETS` in `resources/js/collector/phantom.ts:L131-L148` to check own-property getters on `window.screen`.
-   Requirement 6: Restrict WebGL matches in `src/Rules/EnvironmentConsistency.php:L2704-L2713` to `WebGLRenderingContext.readPixels` and `WebGL2RenderingContext.readPixels`. Score `getParameter` and `getExtension` patches as `lie_battery_failed` or `realm_tostring_mismatch` and update `tests/Fixtures/fingerprint/redteam/expectations.json:L97-L124`.
-   Requirement 7: Split non-UA rules (`brands_vs_ch_header`, `ch_bitness_vs_js`, `ch_model_vs_js`, `fonts_single_family_desktop`) out of `claimed_identity` in `src/CheckRegistry.php:L197-L204`. Sum transport, engine, and OS sub-groups within `claimed_identity` up to `EnvironmentConsistency::MAX_WEIGHT` in `src/CheckRegistry.php:L259-L271`.
-   Requirement 8: Wrap each init script in `tools/ml/variants.mjs:L49-L68` inside an IIFE so `stealthBundle` avoids redeclaring `const __g` on `tools/ml/variants.mjs:L123-L125`.

### 4. Constraints and guardrails

-   Preserve the standalone PHP 8.2+ runtime without framework dependencies, external network calls, raw PII storage, or browser permission prompts.
-   Keep synchronous tier-1 collection in `resources/js/collector/integrity.ts:L1150-L1301` within the 30 ms budget, with no `eval` and no persistent DOM changes.
-   Preserve `ProbeOmission` semantics in `src/Scoring/ProbeOmission.php:L308-L363` so omission findings never alter raw risk scores and never produce `block`.
-   Allow legitimate `unavailable` states on `canvasDual`, `canvasFill`, `canvasPattern`, `phantomRealm`, and `workerScope` for Firefox `resistFingerprinting`, Tor, and strict CSP pages.
-   Ensure every single-cause perturbation in `tests/Support/SingleCausePerturbations.php:L40-L64` adds at most `EnvironmentConsistency::MAX_WEIGHT` (45) so `tests/Unit/SingleRootCauseInvariantTest.php:L147-L165` holds.
-   Server-side schema changes to host challenge tables and `ModelScorer` retraining remain out of scope for this option.

### 5. Acceptance criteria

-   Submitting a `v: 3` envelope with `"probes": 1` or an absent `probes` key fails the probe-set floor or counts all missing set-5 probes as omitted.
-   Replacing all 11 `integrity.data` entries with `{"state": "error"}` triggers `ProbeOmission::fires()` for gated purposes and lowers `ConfidenceScorer` output below 80.
-   Running the collector against `Object.defineProperty(screen, 'width', { get: () => 1920 })` emits `descriptor_shadowed` and `lie_battery_failed`, raising `screen-1080-patched` into `challenge` or `block`.
-   Scoring `webgl-vendor-patched`, `ua-firefox`, and `ua-safari-on-chromium` produces scores of at least 60 (`challenge`), and `stealthBundle` parses cleanly in `vm.Script` on Node.
-   `vendor/bin/phpunit` (including `SingleRootCauseInvariantTest`, `ProbeSetTest`, and `RedteamFixturesTest`), Vitest collector tests, and `php tools/prove-standalone.php` pass with zero errors.

### Evidence Sources

- **[evasion_benchmark_results]**: Local benchmark artifacts /tmp/artifacts/probe-omission-evasion-audit.php and /tmp/artifacts/probe-omission-evasion-results.json show 61.54% spoof recall (24 of 39) and 98% to 99% confidence under error-state silencing.
- **[envelope_probe_set_parse]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L123-L130 accepts any integer probes >= 1 or null on v3 envelopes.
- **[registry_legacy_probe_set]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L137-L174 and https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L297-L323 map probes 1 or null to LEGACY_PROBE_SET and excuse 17 methods including core engineIdentity and resistance.
- **[omission_error_report_handling]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L165-L180 counts error and unavailable states as valid reports in ProbeOmission::isReport().
- **[confidence_integrity_zero_weight]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L35-L98 omits all 11 integrity probes from WEIGHTS and assigns 300 of 11216 to tier2:workerScope.
- **[probe_set_catalogue_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ProbeSetTest.php#L118-L131 pins ConfidenceScorer::catalogue() to collector probes.
- **[collector_screen_shadow_gap]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/integrity.ts#L205-L285 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/phantom.ts#L131-L148 inspect Screen.prototype only and check instance shadowing on navigator only.
- **[webgl_noise_surface_downgrade]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2704-L2713 classifies all WebGLRenderingContext and WebGL2RenderingContext methods as noise surfaces, downgrading getParameter patches to weight 6.
- **[redteam_expectations_webgl]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/fingerprint/redteam/expectations.json#L97-L124 records lie_battery_noise_tool on playwright-stealth-script runs.
- **[claimed_identity_group_cap]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L197-L204 and https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L259-L271 collapse 21 contradiction rules into one max-weight bucket.
- **[single_root_cause_invariant]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L108-L302 enforces that single-cause perturbations never reach block or add more than MAX_WEIGHT (45).
- **[variants_stealth_bundle_syntax]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/ml/variants.mjs#L49-L68 concatenates multiple top-level const __g declarations in stealthBundle and throws SyntaxError.

---

## 3. Add hierarchical persona resolution with behavioral fusion

**Priority:** P1 | **Altitude:** High | **Task:** Engine merges distinct users on shared devices

### 1. Context and objectives

-   Problem statement: `DeviceMatcher` merges distinct users on shared hardware at posterior `1.0` (`src/Matching/DeviceMatcher.php:L95-L127`) because `DeviceKeyDeriver` strips preferences (`src/Keys/DeviceKeyDeriver.php:L47-L92`) and `ProbeRegistry` disables `behavior` (`src/ProbeRegistry.php:L176-L190`). That collapse triggers false velocity alerts for 3 to 19 accounts (`src/Signals/Velocity.php:L57-L136`) and suppresses novelty checks (`src/Signals/AccountNovelty.php:L108-L154`).
-   Business goal: Distinguish individual users on shared household and workplace computers while preserving hardware correlation and strict privacy guarantees.
-   Hypothesis: Adding a sub-device persona layer over preferences and quantised `tier2.behavior` cadences separates local users without re-keying existing devices.
-   Success metrics:
    -   Separate all 7 shared-machine profiles on `dacc57c74d71` into distinct persona identifiers inside one hardware cluster.
    -   Eliminate false `accounts_per_device` velocity and ring findings when distinct personas use 3 to 19 accounts on one device.
    -   Emit `acct_new_persona` instead of `acct_known_device` when a different local persona accesses an existing account on shared hardware.

### 2. User scenarios

-   Scenario: Household or workplace members sign in to separate accounts on one shared computer.
    -   User intent: Each person wants to create or access a personal account without triggering multi-account fraud flags.
    -   Desired experience: The engine links the physical computer once, assigns separate persona keys per user, and suppresses false multi-account alerts.
-   Scenario: A second person on a shared computer attempts to access another household member's account.
    -   User intent: The account owner relies on novelty detection to challenge unexpected local access on shared hardware.
    -   Desired experience: `AccountNovelty` detects a persona mismatch on the known device, withholds `acct_known_device`, and raises `acct_new_persona` for step-up review.
-   Scenario: A visitor loads a single-shot identity page or submits a form with minimal input.
    -   User intent: The visitor expects fast page execution below 30 ms synchronous overhead and no false identity splits.
    -   Desired experience: The collector records passive input during tier 2 and falls back to preference context when interaction data is unavailable.

### 3. Functional requirements

-   Requirement 1: Keep `browser_key`, `hardware_key`, and `hardwareIdentity` unchanged in `src/Keys/DeviceKeyDeriver.php:L148-L251` so physical device clusters never re-key on deploy.
-   Requirement 2: Enable passive `behavior` collection by default in `src/ProbeRegistry.php:L176-L190` while allowing operators to disable it through `disabled_probes` (`README.md:L214`).
-   Requirement 3: Start and stop passive listeners inside `collectForIdentity` (`resources/js/collector/index.ts:L359-L407`) using `startBehaviorCollection` and `stopBehaviorCollection` (`resources/js/collector/behavior.ts:L382-L449`).
-   Requirement 4: Quantise user context from `language`, `languages`, `cssMedia` preference bits (`resources/js/collector/value-probes.ts:L153-L176`), `intl` (`resources/js/collector/value-probes.ts:L1220-L1292`), and `keyboardLayout` (`src/Keys/DeviceComponents.php:L398-L408`).
-   Requirement 5: Quantise `tier2.behavior` (`resources/js/collector/behavior.ts:L492-L549`) into coarse keyed buckets for keystroke dwell, keystroke flight, pointer speed, pressure, and wheel cadence.
-   Requirement 6: Derive a keyed `persona_key` and score sub-device persona candidates inside a matched device cluster via a dedicated `PersonaMatcher` service.
-   Requirement 7: Treat missing or `no-interaction` behavioral snapshots (`resources/js/collector/behavior.ts:L480-L490`) as neutral so passive visits link by preference context without splitting.
-   Requirement 8: Partition `Velocity::distinct` and `Velocity::burst` (`src/Signals/Velocity.php:L57-L136`) by `persona_key` and suppress shared-device bursts when multiple personas exist.
-   Requirement 9: Update `RingDetectors::accountsPerDevice` (`src/Detectors/RingDetectors.php:L37-L62`) to group accounts by persona and downgrade multi-persona shared devices to informational status.
-   Requirement 10: Extend `AccountNovelty` (`src/Signals/AccountNovelty.php:L53-L154`), `ReasonCatalogue` (`src/Reasons/ReasonCatalogue.php:L54-L60`), and `FeatureCatalogue` (`src/Model/FeatureCatalogue.php:L59-L80`) with `persona_key` novelty and model features.

### 4. Constraints and guardrails

-   Preserve the standalone PHP 8.2+ load graph with zero framework symbols as enforced by `tools/prove-standalone.php:L85-L162`.
-   Collect zero raw PII, zero typed characters, zero key values, zero raw pointer coordinates, and zero third-party cookies (`resources/js/collector/behavior.ts:L11-L21`).
-   Trigger zero browser prompts or OS permissions and make zero external network or DNS calls on the request path.
-   Keep synchronous collection within `BUDGET_MS = 30` (`resources/js/collector/index.ts:L97`) and total payload size under `24576` bytes (`src/Settings.php:L140-L143`).
-   Keep `DeviceKeys::$hardwareIdentity` (`src/Keys/DeviceKeyDeriver.php:L233-L251`) independent of persona state so one-vote-per-hardware deduplication remains intact.
-   Cross-site user tracking and biometric identity verification remain strictly out of scope.

### 5. Acceptance criteria

-   Sequential ingestion of all 7 `dacc57c74d71` captures yields 1 hardware cluster and distinct persona keys across divergent locale and media profiles.
-   Two simulated users with identical `en-US` preferences but distinct cadences for keystroke flight and pointer speed resolve to 2 separate personas.
-   A shared device with 3 to 19 accounts across distinct personas produces zero `medium` or `high` findings in `Velocity` and `RingDetectors`.
-   `AccountNovelty::assess` omits `acct_known_device` and emits `acct_new_persona` when a second persona accesses an account on the same `device_key`.
-   Setting `disabled_probes` to `['behavior']` strips `tier2.behavior` via `ProbeRegistry::stripDisabled` (`src/ProbeRegistry.php:L229-L277`) and degrades cleanly to preference-only persona resolution.
-   `php tools/prove-standalone.php`, PHPUnit tests, and Vitest tests for the collector pass with zero regressions.

### Evidence Sources

- **[device_matcher_exact_network_link]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L95-L127 finalises exact browser_key matches on the same network at posterior 1.0.
- **[device_key_deriver_stabilise_exclusions]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L47-L92 excludes tier2, cssMedia, language, and languages from browser_key.
- **[device_key_deriver_hardware_keys]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L148-L251 derives browserKey, hardwareKey, and hardwareIdentity without persona state.
- **[probe_registry_behavior_default_disabled]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L176-L190 disables behavior in DEFAULT_DISABLED and strips disabled probes in stripDisabled at L229-L277.
- **[readme_behavior_policy]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L214 documents behavior as session data with no key and off by default.
- **[collector_behavior_aggregates]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/behavior.ts#L382-L549 collects passive pointer, keyboard, wheel, touch, and motion stats with zero raw PII.
- **[collector_identify_path_lifecycle]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L96-L100 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L359-L407 define the 30 ms budget and single-shot collectForIdentity path.
- **[collector_preference_value_probes]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L153-L176 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1220-L1292 collect cssMedia preference bits and resolved Intl options.
- **[velocity_shared_device_thresholds]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/Velocity.php#L57-L136 and https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/VelocityThresholds.php#L43-L63 flag 3 to 19 accounts per device and apply no k-floor on burst.
- **[ring_detectors_accounts_per_device]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Detectors/RingDetectors.php#L37-L62 queues 4 to 19 accounts per device_key before kFloor 20.
- **[account_novelty_known_device]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/AccountNovelty.php#L53-L154 and https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L54-L60 emit risk-lowering acct_known_device on shared devices.
- **[feature_catalogue_optional_features]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/FeatureCatalogue.php#L59-L80 defines velocity and novelty model features without persona signals.
- **[standalone_and_payload_guardrails]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/prove-standalone.php#L85-L162 enforces zero framework dependencies and https://github.com/JW-1980/device-id/blob/HEAD/src/Settings.php#L140-L143 caps payloads at 24576 bytes.
- **[shared_machine_capture_audit]**: /tmp/artifacts/shared-device-persona-collapse-results.json:L73-L1102 verifies 100% merge across 7 dacc57c74d71 profiles and collateral velocity, ring, and novelty distortions.

---

## 4. Add dedicated behavior slot for form telemetry

**Priority:** P1 | **Altitude:** Medium | **Task:** Behavior collector stops early and leaks key hashes

### 1. Context and objectives

-   Problem statement: The collector stops `behavior` during initial idle slices in `resources/js/collector/index.ts:L447-L490` and skips `collectForIdentity` in `resources/js/collector/index.ts:L359-L407`. Pre-policy listeners retain keystrokes in `resources/js/collector/behavior.ts:L439-L449`, and unkeyed `codesHash` digests in `resources/js/collector/behavior.ts:L528-L529` expose typed PIN digits.
-   Business goal: Capture privacy-safe form telemetry to detect synthetic bots and separate users on shared devices without raw PII.
-   Hypothesis: Sending a dedicated `behavior` slot on submit or hide captures real form input while eliminating pre-policy leaks.
-   Success metrics:
    -   Challenge runs with `behavior` disabled attach zero capture listeners in `resources/js/collector/index.ts:L586-L598` and retain zero keystrokes.
    -   Active runs capture form kinematics through submit or page hide without delaying `tier2` hardware delivery.
    -   Snapshots remove `codesHash` and preserve Welford precision in `resources/js/collector/behavior.ts:L90-L106` while staying under 3,000 bytes.

### 2. User scenarios

-   Scenario: Visitor completes a protected sign-in or registration form on a shared device
    -   User intent: Sign in smoothly without permission prompts, typing lag, or exposure of secret PIN and password characters.
    -   Desired experience: The collector sends `tier1` and `tier2` early, records timing kinematics after policy approval, and flushes `behavior` on submit.
-   Scenario: Visitor loads a page under default privacy settings in a single-page application
    -   User intent: Browse and type on routes where the operator keeps `behavior` off in `src/ProbeRegistry.php:L182-L190`.
    -   Desired experience: The collector reads policy before listener setup, attaches zero listeners when disabled, and wipes memory on teardown.

### 3. Functional requirements

-   Requirement 1: Add `Slot::BEHAVIOR` to `src/Envelope/Slot.php:L15-L22` and `EnvelopeSlot` in `resources/js/collector/protocol.ts:L45-L46` for single-use redemption in `src/Envelope/ClientClaimsEnvelope.php:L91-L100`.
-   Requirement 2: Start `startBehaviorCollection` in `resources/js/collector/index.ts:L586-L598` only after `requestChallenge` confirms `disabled_probes` excludes `behavior`.
-   Requirement 3: Start `startBehaviorCollection` in `resources/js/collector/index.ts:L359-L407` when `readDisabledMeta` enables `behavior`, and stop on timeout.
-   Requirement 4: Reset module state inside `stopBehaviorCollection` in `resources/js/collector/behavior.ts:L439-L460` after taking a final snapshot to prevent SPA leaks.
-   Requirement 5: Flush the `behavior` envelope on form `submit`, `pagehide`, hidden `visibilitychange`, caller flush, or a 60-second cap via `resources/js/collector/transport.ts:L130-L185`.
-   Requirement 6: Delete `codes` and `codesHash` in `resources/js/collector/behavior.ts:L524-L533`, ignore password inputs, and track rollover overlap on held keys.
-   Requirement 7: Replace `sumSquares` in `resources/js/collector/behavior.ts:L48-L106` with Welford accumulators, and add click dwell, straightness, and turning variance in `resources/js/collector/behavior.ts:L214-L268`.
-   Requirement 8: Add bot contradiction checks in `src/Rules/EnvironmentConsistency.php:L34-L107` and `src/CheckRegistry.php:L67-L160`, soft features in `src/Model/FeatureCatalogue.php:L36-L100`, and an `InteractionProfile` helper.

### 4. Constraints and guardrails

-   Keep `behavior` off by default in `src/ProbeRegistry.php:L182-L190` and strip disabled claims in `src/ProbeRegistry.php:L229-L277`.
-   Store zero raw coordinates, zero `KeyboardEvent.key` values, and zero unkeyed `fnv1a32` key-set digests from `resources/js/collector/canonical.ts:L190-L198`.
-   Exclude `behavior` from `browser_key`, `hardware_key`, and `DeviceComponents` in `src/Keys/DeviceComponents.php:L35-L50` to prevent false device splits.
-   Preserve the 30 ms budget in `resources/js/collector/index.ts:L97`, the 3,000-byte cap in `resources/js/collector/__tests__/behavior.spec.ts:L164-L177`, and standalone PHP in `tools/prove-standalone.php:L1`.
-   Excuse unanswered `behavior` slots from early coverage penalties in `src/Scoring/ConfidenceScorer.php:L80-L85` when visitors leave without interaction.

### 5. Acceptance criteria

-   Default-disabled runs attach zero listeners during `requestChallenge` and leave empty state after `stopBehaviorCollection`.
-   Enabled challenge runs keep listeners active past `collectTier2` and deliver one `slot: "behavior"` envelope on submit or hide.
-   `collectForIdentity` reports populated `behavior` claims instead of `not-started` when `<meta name="nc-fingerprint-disabled">` permits `behavior`.
-   Snapshots omit `codesHash`, compute exact Welford `stddev` at `100000000.1`, and separate zero-dwell bot clicks from human strokes.
-   `ClientClaimsEnvelope::parse` accepts `slot: "behavior"` once per nonce, and `EnvironmentConsistency` flags synthetic zero-dwell collinear input within `MAX_WEIGHT` of 45.

### Evidence Sources

- **[collector_lifecycle_and_pre_policy_listeners]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L359-L598 shows collectForIdentity skips behavior, scheduleTier2Send stops listeners early, and collectAndSendDetailed starts listeners before reading disabled_probes.
- **[behavior_state_leak_hash_and_variance]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/behavior.ts#L48-L549 retains state on stop, emits unkeyed fnv1a32 codesHash, uses naive sumSquares variance, and omits trajectory straightness and click dwell.
- **[canonical_unkeyed_fnv1a32]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/canonical.ts#L190-L198 restricts unkeyed 32-bit fnv1a32 to non-security single-page keys.
- **[envelope_two_slot_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/Slot.php#L15-L22 and https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L91-L100 permit only tier1 and tier2 slots.
- **[protocol_and_keepalive_transport]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/protocol.ts#L45-L46 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/transport.ts#L130-L185 define EnvelopeSlot and keepalive fetch delivery.
- **[probe_registry_default_disabled]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L182-L277 disables behavior by default for privacy and strips disabled probe claims on the server.
- **[confidence_scorer_and_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L80-L85 weights tier2:behavior at 100 while https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L67-L160 caps rule groups at 45.
- **[readme_page_hide_envelope_history]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L214-L217 documents omitting the third page-hide behavior envelope when the challenge store had only two slots.
- **[behavior_collector_audit_benchmark]**: /tmp/artifacts/behavior-collector-results.json:L4-L361 confirms early stop at 625 ms, 22 pre-policy listeners, retained keystrokes, and 5 ms PIN recovery.

---

## 5. Separate claimed browser identity from measured engine

**Priority:** P2 | **Altitude:** Medium | **Task:** Missing WebKit mapping splits iOS and WebView sessions

### 1. Context and objectives

-   Problem statement: Despite the [TransportIntegrity team note](https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L305-L312), `src/Rules/EnvironmentConsistency.php:L3338-L3356` omits `FxiOS/`, `EdgiOS/`, `OPiOS/`, and `WKWebView`, and `src/Rules/EnvironmentConsistency.php:L1666-L1689` requires `Version/`. In `/tmp/artifacts/ios-webview-webkit-mapping-results.json:L2-L18`, 7 V8 spoofs score 0, honest `CriOS` scores 39, and same-iPhone WebKit sessions split `hardwareIdentity`.
-   Business goal: Enforce consistent anti-spoofing checks for WebKit and stable cross-app device resolution across NutriCompare and WelZoLekker without flagging honest Apple visitors.
-   Hypothesis: Separating claimed User-Agent parsing from runtime-measured engine conditioning detects WebKit spoofs, clears honest `CriOS` TLS flags, and unifies WebKit keys.
-   Success metrics:
    -   All 7 previously bypassed V8 spoofs of `FxiOS`, `EdgiOS`, `OPiOS`, and `WKWebView` fire `ua_vs_engine` and score 53 (`elevated`).
    -   Honest iOS 17, 18, and 26 Safari, `CriOS`, `FxiOS`, `EdgiOS`, `OPiOS`, and Apple `WKWebView` requests score 0 (`pass`).
    -   All 8 tested WebKit browsers and `WKWebView` apps on iPhone derive one shared `webgl:webkit:*` class and one `DeviceKeys::$hardwareIdentity`.
    -   Mac `WKWebView` matches Mac Chrome with `hardware` method and enforces the 0.90 WebKit link threshold in `src/Matching/MatcherPolicy.php:L100-L106`.

### 2. User scenarios

-   Scenario: Honest visitor switches across iOS browsers and in-app WebViews
    -   User intent: An iPhone visitor opens links in Safari, `CriOS`, `FxiOS`, `EdgiOS`, `OPiOS`, and Instagram or Gmail `WKWebView`.
    -   Desired experience: The engine scores 0 contradictions over WebKit TLS profiles, unifies `hardwareIdentity`, and avoids `temporal_ja4_changed_without_ua_change` false positives across updates.
-   Scenario: Headed Chromium bot spoofs an iOS browser or `WKWebView`
    -   User intent: An automated scraper runs V8 Chromium while sending User-Agent strings for `FxiOS`, `EdgiOS`, `OPiOS`, or Instagram `WKWebView`.
    -   Desired experience: Claimed WebKit identity contradicts measured V8 marks, firing `ua_vs_engine` and `ja4_vs_ua` while keeping `DeviceComponents` in the `chromium` namespace.
-   Scenario: Native macOS or custom-UA `WKWebView` visits after desktop browser use
    -   User intent: A macOS user opens a native `WKWebView` app with restricted fonts, 8 capped cores, or a custom app User-Agent.
    -   Desired experience: Measured JavaScriptCore marks set `components['engine']` to `webkit`, preserving font and core exemptions in `src/Matching/DeviceMatcher.php:L374-L454` and the 0.90 link threshold.

### 3. Functional requirements

-   Requirement 1: Add `DeviceId\Support\UserAgentClassifier` to map `CriOS/`, `FxiOS/`, `EdgiOS/`, `OPiOS/`, `Version/` with `Safari/`, and Apple `WKWebView` strings to `webkit`.
-   Requirement 2: Exclude headless tokens and `Firefox/`, `Edg/`, `EdgA/`, `OPR/`, `SamsungBrowser/`, `Chrome/`, or `Chromium/` before Apple `WKWebView` fallback.
-   Requirement 3: Delegate `EnvironmentConsistency::uaEngineFamily()` in `src/Rules/EnvironmentConsistency.php:L3338-L3356` to `UserAgentClassifier`, enabling `ua_vs_engine`, `resistance_vs_engine`, `fonts_single_family_desktop`, `engineEvidence()`, and `SmartSignals::privateMode()` in `src/Signals/SmartSignals.php:L201-L233`.
-   Requirement 4: Update `ja4_vs_ua` in `src/Rules/EnvironmentConsistency.php:L1666-L1689` to compare `$claimed === $family` directly instead of requiring `Version/` and `Safari/` tokens.
-   Requirement 5: Keep `EnvironmentConsistency::engineVersionFromUserAgent()` in `src/Rules/EnvironmentConsistency.php:L3310-L3329` returning `null` for `CriOS/`, `FxiOS/`, `EdgiOS/`, `OPiOS/`, and `WKWebView` strings that omit `Version/`.
-   Requirement 6: Replace `$webKit` in `src/Transport/TransportIntegrity.php:L310-L332` with `UserAgentClassifier` so only non-embedded `chromium` and `gecko` requests trigger Referer findings.
-   Requirement 7: Update `DeviceComponents::fromClaims()` in `src/Keys/DeviceComponents.php:L163-L192` and `DeviceComponents::engineFor()` in `src/Keys/DeviceComponents.php:L636-L641` to prefer `EnvironmentConsistency::measuredEngine()` when it returns `chromium`, `gecko`, or `webkit`.
-   Requirement 8: Fall back to `UserAgentClassifier` in `DeviceComponents` only when `measuredEngine()` returns `null`. Keep `lightpanda` mapped to `null`.
-   Requirement 9: Extend `src/Support/UserAgentSummary.php:L61-L114` to summarise `FxiOS/` as `Firefox <major>`, `OPiOS/` as `Opera <major>`, and Apple `WKWebView` as `WebKit WebView`.

### 4. Constraints and guardrails

-   Preserve framework-free PHP 8.2+ execution so `tools/prove-standalone.php:L62-L195` passes with zero external packages or PSR, Symfony, or Laravel references.
-   Preserve the single-root-cause ceiling in `src/CheckRegistry.php:L197-L204` so `ua_vs_engine`, `ja4_vs_ua`, and `ua_vs_feature_version` share `claimed_identity` and never reach `block` alone.
-   Never parse `Mac OS X 10_15_7` or frozen iOS 26 `CPU iPhone OS 18_6` tokens as Safari major versions in `ua_vs_feature_version`.
-   Preserve all 22 pinned fixture digests and `components_sha256` hashes in `tools/golden-check.php:L121-L215`, including v2 fixtures in `demo/fixtures.php:L18-L93`.
-   Retain coarse entropy reduction in `src/Support/UserAgentSummary.php:L46-L114` by dropping minor versions, device models, OS versions, and host app names.
-   Changes to the TypeScript collector under `resources/js/collector/` are out of scope because envelope v3 already sends `tier1.engineIdentity` marks.

### 5. Acceptance criteria

-   Run `php tools/prove-standalone.php`, `php tools/golden-check.php`, `php tools/probe-bypass-shapes.php`, and `php demo/standalone-demo.php` with zero errors or golden hash regressions.
-   Verify in PHPUnit that `SingleRootCauseInvariantTest` in `tests/Unit/SingleRootCauseInvariantTest.php:L109-L182` and `HardwareIdentityTest` in `tests/Unit/HardwareIdentityTest.php:L93-L170` pass without modification.
-   Verify that all 9 WebKit User-Agents in `/tmp/artifacts/ios-webview-webkit-mapping-audit.php:L48-L58` return `webkit` from `uaEngineFamily()` and score 53 against V8 runtime marks.
-   Verify that honest iOS 17, 18, and 26 Safari, iOS browsers, and Apple `WKWebView` claims score 0 on WebKit JA4.
-   Verify that overriding `navigator.userAgent` on a Chromium capture does not change `components['engine']`, `components['gpu']`, or `DeviceKeys::$hardwareIdentity` in `src/Keys/DeviceKeyDeriver.php:L233-L251`.
-   Verify that `FxiOS` upgrades and `WKWebView` switches emit distinct `UserAgentSummary` values and zero `temporal_ja4_changed_without_ua_change` findings in `src/Rules/TemporalConsistency.php:L133-L180`.

### Evidence Sources

- **[audit_v8_spoof_bypass]**: /tmp/artifacts/ios-webview-webkit-mapping-audit.php (lines 248-317) and /tmp/artifacts/ios-webview-webkit-mapping-results.json (lines 97-198): headed V8 spoofs of seven WebKit User-Agents score 0 (pass) at 94% confidence.
- **[audit_crios_ja4_and_device_splits]**: /tmp/artifacts/ios-webview-webkit-mapping-results.json (lines 200-470): honest CriOS scores 39 on ja4_vs_ua, iPhone WebKit splits into 2 hardware identities, and Mac WKWebView vetoes at 0.8808.
- **[environment_consistency_ua_parsers]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3310-L3356: uaEngineFamily() maps only CriOS/ and Version/ to webkit and returns null for FxiOS, EdgiOS, OPiOS, and WKWebView.
- **[environment_consistency_measured_engine]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L3247-L3295: measuredEngine() and engineFromMarks() identify chromium, gecko, webkit, or lightpanda from Error marks independently of the User-Agent.
- **[ja4_vs_ua_safari_token_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1666-L1689: ja4_vs_ua exits early when uaEngineFamily() is null and requires both Version/ and Safari/ tokens for webkit JA4 profiles.
- **[transport_integrity_webkit_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L305-L312 and https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L310-L332: team commentary documents CriOS/, FxiOS/, and EdgiOS/ as WebKit without Version/ tokens while using an ad-hoc negated Referer gate.
- **[smart_signals_private_mode]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/SmartSignals.php#L201-L233: SmartSignals::privateMode() requires engineFromMarks() to match uaEngineFamily() and returns null on unmapped WebKit clients.
- **[device_components_ua_engine_coupling]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L163-L192, https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L449, https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L636-L641, and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L966: fromClaims() and engineFor() read uaEngineFamily() and prefix gpuCaps and WebGL gpu with unknown when null.
- **[device_key_deriver_hardware_identity]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L233-L251: hardwareIdentity() hashes HARDWARE_IDENTITY components including gpu, so prefix splits fork hardware identities.
- **[device_matcher_and_policy_webkit_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L374-L454 and https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherPolicy.php#L100-L106: core neutrality, WebGL comparability, font exemptions, and the 0.90 threshold require engine to equal webkit.
- **[user_agent_summary_and_temporal_ja4]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/UserAgentSummary.php#L61-L68 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/TemporalConsistency.php#L133-L180: omitting FxiOS, OPiOS, and WKWebView produces Unknown browser and fires temporal_ja4_changed_without_ua_change.
- **[feature_ship_versions_safari_26]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/FeatureShipVersions.php#L22-L100: eight features record safari major 26, confirming frozen 10_15_7 or iOS 26 18_6 tokens cannot substitute for Version majors.
- **[single_root_cause_claimed_identity_group]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L197-L204: ja4_vs_ua, ua_vs_engine, and ua_vs_feature_version belong to claimed_identity, capping single-cause effective weight at 45.

---

## 6. Drop client digests and pace WebKit collection

**Priority:** P2 | **Altitude:** Low | **Task:** Unused client digest and WebKit timers stall collection

### 1. Goal and root cause

-   Root cause: `digestOf` in `resources/js/collector/index.ts:L141-L157` clones and SHA-256 hashes every claim set, but `src/Envelope/ClientClaimsEnvelope.php:L118-L121` accepts `""` and ignores `digest`. In addition, `resources/js/collector/integrity.ts:L1330-L1352` repeats sync probes, `buildFingerprint` loads unread ICU tables, `resources/js/collector/value-probes.ts:L3295-L3315` starves WebKit frames, and SPA runs cache nothing.
-   Goal: The collector eliminates unused client hashing and duplicate probe work while pacing WebKit slices and memoising invariant probes across SPA calls.

### 2. Proposed changes

1.  Remove runtime digest hashing in `resources/js/collector/index.ts`
    -   Delete `stableClaims` and `digestOf` in `resources/js/collector/index.ts:L141-L157`, and return `digest: ''` from `collect` (`resources/js/collector/index.ts:L217`) and `collectTier2` (`resources/js/collector/index.ts:L255`).
    -   Keep `canonicalise` and `claimDigest` in `resources/js/collector/canonical.ts:L108-L189` for `resources/js/collector/harness.ts:L43` and `measurePhases` in `resources/js/collector/index.ts:L777-L784`.
2.  Reuse sync integrity results and single `engineMarks` reads in `resources/js/collector/integrity.ts`
    -   Pass sync `resistance`, `canvasFill`, and `canvasPattern` outputs from `collectIntegrity` (`resources/js/collector/integrity.ts:L1150-L1301`) into `collectDeferredIntegrity` (`resources/js/collector/integrity.ts:L1330-L1352`) and `startDeferred` (`resources/js/collector/index.ts:L283-L320`).
    -   Filter reused entries through `policyRunner` (`resources/js/collector/integrity.ts:L1355-L1360`) so `tier2` envelopes satisfy `src/Scoring/ProbeOmission.php:L125` without new canvas reads or timer spins.
    -   Compute `engineMarks` (`resources/js/collector/realm.ts:L215-L233`) once per `collectIntegrity` call and pass it to `automationMarks` (`resources/js/collector/integrity.ts:L853`) and `resistance` (`resources/js/collector/integrity.ts:L1082`).
3.  Disable `buildFingerprint` by default and memoise invariant probes for SPA callers
    -   Add `'buildFingerprint'` to `ProbeRegistry::DEFAULT_DISABLED` in `src/ProbeRegistry.php:L190` to skip its cold ICU load (`resources/js/collector/value-probes.ts:L750-L782`) without coverage loss (`src/Scoring/ConfidenceScorer.php:L183-L205`).
    -   Keep `objectShape` and `removedApiBoundary` (`resources/js/collector/value-probes.ts:L816-L893`) in `tier1` so `DeviceKeyDeriver::stabilise` (`src/Keys/DeviceKeyDeriver.php:L259-L335`) derives identical `browser_key` hashes.
    -   Cache `state: 'ok'` results of invariant hardware and engine probes in `resources/js/collector/value-probes.ts:L3242-L3251` and `resources/js/collector/value-probes.ts:L3400-L3492` for `collect`, `collectTier2`, and `collectForIdentity`.
    -   Skip the cache for live session, preference, and tamper probes, and export a helper for test resets from `resources/js/collector/value-probes.ts:L2192-L2195`.
4.  Pace WebKit fallback slices across frames in `resources/js/collector/value-probes.ts` and `resources/js/collector/index.ts`
    -   Lower `FALLBACK_SLICE_MS` to `8` in `resources/js/collector/value-probes.ts:L3268` and schedule `nextIdle` (`resources/js/collector/value-probes.ts:L3295-L3315`) after `requestAnimationFrame` plus a post-paint macrotask.
    -   Add a backoff delay in `runDeferred` (`resources/js/collector/value-probes.ts:L3412-L3435`) and `scheduleTier2Send` (`resources/js/collector/index.ts:L484-L488`) after overrun slices or recent user input.
5.  Update Vitest specs and PHPUnit probe assertions
    -   Update tests for empty digests, probe reuse, WebKit pacing, and SPA caching in `resources/js/collector/__tests__/collector.spec.ts:L1096-L1150`, `resources/js/collector/__tests__/policy.spec.ts:L127-L133`, `resources/js/collector/__tests__/scheduler.spec.ts:L68-L83`, and `tests/Unit/ProbeSetTest.php:L143-L177`.

### 3. Blast radius and edge cases

-   Blast radius: The changes stay inside `resources/js/collector/` and `ProbeRegistry::DEFAULT_DISABLED` in `src/ProbeRegistry.php:L190`. Envelope wire shapes (`v: 3`, `PROBE_SET = 5`), `ClientClaimsEnvelope::parse` (`src/Envelope/ClientClaimsEnvelope.php:L118-L121`), `ProbeOmission::DEFERRED_INTEGRITY` (`src/Scoring/ProbeOmission.php:L125`), and `browser_key` derivation (`src/Keys/DeviceKeyDeriver.php:L259-L335`) stay unchanged.
-   Edge cases: Standalone `collectTier2` calls without prior `collect` fall back to measuring `resistance`, `canvasFill`, and `canvasPattern` directly. Hidden tabs and jsdom environments where `requestAnimationFrame` stalls fall back to a bounded timer in `nextIdle`, and `resources/js/collector/index.ts` exports no new names (`resources/js/collector/__tests__/harness.spec.ts:L16-L25`).

### Evidence Sources

- **[client_digest_cloning_and_hashing]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L141-L255 shows stableClaims and digestOf cloning and SHA-256 hashing claims in collect and collectTier2 despite comments stating that the server ignores the digest.
- **[server_empty_digest_acceptance]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L53-L121 accepts empty string digests in parse() while zero server classes read $envelope->digest.
- **[canonicaliser_format_divergence]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Canonicaliser.php#L45-L156 prefixes maps with m: and numbers with d:i or d:f, diverging from https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/canonical.ts#L108-L189.
- **[duplicate_deferred_integrity_and_engine_marks]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/integrity.ts#L853-L1360 re-runs resistance, canvasFill, and canvasPattern in collectDeferredIntegrity and calls engineMarks repeatedly across automationMarks and resistance.
- **[deferred_integrity_omission_and_trust_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L125 and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L248-L255 expect resistance, canvasFill, and canvasPattern inside tier2 envelope integrity data.
- **[unread_probes_and_browser_key_derivation]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L17-L29 notes zero rules for buildFingerprint, objectShape, and removedApiBoundary. https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L47-L335 hashes objectShape and removedApiBoundary into browser_key and excludes tier2.
- **[default_disabled_probe_policy]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L103-L190 marks buildFingerprint non-core and defines DEFAULT_DISABLED, which https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ConfidenceScorer.php#L183-L205 excuses from coverage.
- **[webkit_fallback_scheduling_and_spa_runs]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L359-L488 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L3268-L3492 use fixed timers or 0 ms scheduler.yield slices on WebKit and memoise zero SPA probes.
- **[production_entry_export_guard]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/harness.spec.ts#L16-L25 asserts that https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts does not export diagnostic or test-only helpers.
- **[overhead_and_scheduling_benchmark]**: /tmp/artifacts/client-overhead-scheduling-results.json records 0 of 6 matching digests, 8 getImageData calls, 22-26 WebKit slices with 0 ms gaps, and 0 memoised SPA probes.

---

## 7. Harden JA4 checks and preserve session baselines

**Priority:** P2 | **Altitude:** Low | **Task:** JA4 and temporal checks miss resumed TLS spoofs

### 1. Goal and root cause

-   Root cause: `src/Rules/TemporalConsistency.php:L205` uses `&&` and clears swaps on version bumps, while `src/Support/PreviousObservation.php:L24-L40` drops `hardwareIdentity` and baselines. Meanwhile, `src/Rules/EnvironmentConsistency.php:L1651` compares full strings instead of `Ja4::correlator()`, and `src/Transport/Ja4.php:L61` accepts hex counts without calling `looksLikeABrowser()`.
-   Goal: The engine detects resumed TLS spoofs, partial ClientHello swaps, and replayed cookies while keeping `src/Support/ObservationReader.php:L35` compatible for host apps.

### 2. Proposed changes

1.  Validate decimal counts and expose correlators in `src/Transport/Ja4.php` and `src/Transport/TransportIntegrity.php`
    -   Change `Ja4::SECTION_ONE` at `src/Transport/Ja4.php:L61` to `[0-9]{4}` and add `maskedCorrelator()` at `src/Transport/Ja4.php:L112-L115`.
    -   Record `ja4_correlator` and emit a soft finding when `Ja4::looksLikeABrowser()` fails in `src/Transport/TransportIntegrity.php:L351-L390`.
2.  Normalize profile lookups in `src/Rules/EnvironmentConsistency.php`
    -   Match `ja4_profiles` using the witness, `Ja4::correlator()`, and `maskedCorrelator()` in `src/Rules/EnvironmentConsistency.php:L1644-L1690` and `src/Rules/EnvironmentConsistency.php:L2845-L2856`.
    -   Check optional `header_order_profiles` against the Cookie-stripped `header_order` witness from `src/Transport/TransportIntegrity.php:L392-L399` and `src/Transport/RawHeaderOrder.php:L56-L94`.
3.  Harden temporal predicates in `src/Rules/TemporalConsistency.php` and `src/Support/PreviousObservation.php`
    -   Replace `&&` with `||` in `src/Rules/TemporalConsistency.php:L205` and validate browser upgrades in `src/Rules/TemporalConsistency.php:L163-L179`.
    -   Add optional `hardwareIdentity` (`src/Keys/DeviceKeyDeriver.php:L233-L251`) and baseline fields to `src/Support/PreviousObservation.php:L24-L40` to block `N=3` laundering and oscillation.
4.  Register check weights and add tests in `src/CheckRegistry.php` and `tests/Unit/`
    -   Register the new soft codes in `src/CheckRegistry.php:L105-L124` and `src/Rules/EnvironmentConsistency.php:L259-L293`, and verify `tools/golden-check.php:L77-L90`.
    -   Add unit tests in `tests/Unit/TransportIntegrityTest.php` and `tests/Unit/AgentShapeRulesTest.php` for resumed TLS, cipher swaps, and replayed cookies.

### 3. Blast radius and edge cases

-   Blast radius: `ObservationReader::latestFor()` in `src/Support/ObservationReader.php:L35` keeps its signature for host adapters in `README.md:L431`, and single-cause weights stay within `MAX_WEIGHT` (`src/Rules/EnvironmentConsistency.php:L106`).
-   Edge cases: `TemporalConsistency` ignores TCP-to-QUIC switches (`src/Rules/TemporalConsistency.php:L201`) and missing terminators, while `DeviceKeyDeriver` returns null `hardwareIdentity` for protected browsers (`src/Keys/DeviceKeyDeriver.php:L236-L240`).

### Evidence Sources

- **[ja4_correlator_stability_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/Ja4.php#L43-L47 and https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/Ja4.php#L106-L115 document unstable section 3 on resumed TLS sessions and define Ja4::correlator() for profile tables.
- **[ja4_section_one_hex_and_browser_check]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/Ja4.php#L61-L217 matches [0-9a-f]{4} for decimal counts in SECTION_ONE and defines Ja4::looksLikeABrowser() with zero callers in https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L351-L399 or server rules.
- **[transport_integrity_witnesses]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/TransportIntegrity.php#L351-L399 emits full 3-section ja4 and header_order witnesses without calling Ja4::looksLikeABrowser().
- **[raw_header_order_pairs]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Transport/RawHeaderOrder.php#L56-L94 recovers wire-order HTTP header pairs for TransportIntegrity.
- **[environment_consistency_ja4_profile_lookup]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L1644-L1690 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2845-L2856 index ja4_profiles with raw 3-section witnessString('ja4').
- **[temporal_consistency_stack_and_ua_escape]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/TemporalConsistency.php#L163-L219 uses && in stackChanged() and clears findings whenever UserAgentSummary changes.
- **[previous_observation_and_reader_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/PreviousObservation.php#L24-L40 and https://github.com/JW-1980/device-id/blob/HEAD/src/Support/ObservationReader.php#L27-L36 store four N-1 fields via latestFor().
- **[hardware_identity_derivation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L233-L251 derives keyed hardwareIdentity over measured hardware components.
- **[check_registry_and_single_cause_cap]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L105-L124 and https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L106 cap single-cause weights at MAX_WEIGHT = 45.
- **[empirical_transport_and_temporal_audit]**: /tmp/artifacts/temporal-ja4-transport-audit.php:L52-L429 and /tmp/artifacts/temporal-ja4-transport-results.json:L1-L165 verify cipher swaps, resumed TLS misses, N=3 laundering, GPU swaps, and hex counts.

---

## 8. Demote panel veto with zoom tolerance in DeviceMatcher

**Priority:** P2 | **Altitude:** Medium | **Task:** Display zoom and monitor changes split honest devices

### 1. Context and objectives

-   Problem statement: Routine page zoom, display scaling, and monitor changes split 3 of 10 honest desktop captures into new devices. `DeviceKeyDeriver::stabilise()` keeps screen dimensions in `src/Keys/DeviceKeyDeriver.php:L72-L335`, and `DeviceMatcher::linkVeto()` vetoes any `panel` mismatch in `src/Matching/DeviceMatcher.php:L198-L214`.
-   Business goal: Preserve cross-session identity for returning desktop users across zoom changes, external monitors, and browser updates without re-keying stored devices.
-   Hypothesis: Removing the desktop `panel` veto and neutralizing zoom-ratio shifts will eliminate false splits without increasing cross-device false merges.
-   Success metrics:
    -   Link all 10 honest Chromium context captures on `dacc57c74d71` against `tests/Fixtures/fingerprint/redteam/dacc57c74d71.linux.baseline.headed.honest-baseline.json:L407-L423` with zero false splits.
    -   Link desktop Chromium captures across 100% to 200% page zoom after browser updates and across Firefox switches.
    -   Pass all existing regression checks in `tools/golden-check.php:L354-L707` and `tests/Unit/MatcherSettingsTest.php:L21-L35` without re-recording device keys.

### 2. User scenarios

-   Scenario: Returning desktop user switches monitors or changes display scaling
    -   User intent: Dock a laptop to an external monitor or change OS scaling without losing device continuity.
    -   Desired experience: `DeviceMatcher::match()` in `src/Matching/DeviceMatcher.php:L176-L185` links the visit through high-entropy hardware agreement, and `DeviceCandidateSource::addBrowserKey()` in `src/Matching/DeviceCandidateSource.php:L48` records the new `browser_key`.
-   Scenario: Returning desktop user zooms a page and updates the browser
    -   User intent: Browse at 110% to 200% page zoom across routine browser updates or in a second desktop browser.
    -   Desired experience: `DeviceComponents::panel()` in `src/Keys/DeviceComponents.php:L810-L841` shifts with zoom, but `DeviceMatcher` treats standard desktop zoom ratios as neutral and links the session.
-   Scenario: Two distinct mobile devices share an OS version and GPU family
    -   User intent: Access the application from separate touch devices that differ in physical screen size.
    -   Desired experience: `DeviceMatcher` keeps the `panel` veto active when `touch` equals `1`, preventing false merges across mobile models.

### 3. Functional requirements

-   Requirement 1: Add a `desktopPanelCanVeto` boolean setting (default `false`) to `MatcherPolicy` in `src/Matching/MatcherPolicy.php:L29-L64`, read from `fingerprint.matcher_policy.desktop_panel_can_veto`.
-   Requirement 2: Update `DeviceMatcher::linkVeto()` in `src/Matching/DeviceMatcher.php:L198-L214` to skip `panel` vetoes when both sides report `touch === 0` and `desktopPanelCanVeto` is `false`.
-   Requirement 3: Keep `panel` as an active veto in `src/Matching/DeviceMatcher.php:L206-L214` whenever either side reports `touch === 1` or a host enables `desktopPanelCanVeto`.
-   Requirement 4: Update `DeviceMatcher::agreement()` in `src/Matching/DeviceMatcher.php:L374-L457` so desktop `panel` pairs return `null` when their ratio matches a zoom step within 4%.
-   Requirement 5: Support standard browser zoom factors (`1.1`, `1.25`, `1.3333`, `1.5`, `1.75`, `2.0`, `2.5`, `3.0`) symmetrically in `DeviceMatcher` to match `DeviceComponents::PANELS` in `src/Keys/DeviceComponents.php:L107-L110`.
-   Requirement 6: Score non-zoom desktop `panel` differences (such as `1366` versus `1920`) as `-weight` in `DeviceMatcher::score()` (`src/Matching/DeviceMatcher.php:L255-L276`) and in `LearnedMatcher::comparisons()` (`src/Matching/LearnedMatcher.php:L78-L92`).

### 4. Constraints and guardrails

-   Do not modify `DeviceKeyDeriver::stabilise()` in `src/Keys/DeviceKeyDeriver.php:L259-L336` because changing stabilised tier-1 claims re-keys every existing device on deploy.
-   Do not change the normalised array shape or default `veto_components` in `src/Matching/MatcherSettings.php:L90-L110` so host settings tests in `tests/Unit/MatcherSettingsTest.php:L21-L35` stay compatible.
-   Preserve `link_requires_high_entropy_agreement` in `src/Matching/DeviceMatcher.php:L216-L226` so desktop candidates still require agreement on `fonts`, `gpu`, or `voices` before linking.
-   Keep client collector code in `resources/js/collector/value-probes.ts:L575-L628` unchanged to maintain the 30 ms tier-1 budget and avoid client bundle rebuilds.
-   Collect zero raw PII, add zero cookies, and trigger zero browser permission prompts.

### 5. Acceptance criteria

-   Confirm `CaptureAnalysis::match()` in `tools/capture/CaptureAnalysis.php:L219-L294` links `ctx-dsf2`, `ctx-viewport-1366`, and `ctx-viewport-2560` against `honest-baseline` with `veto` equal to `null`.
-   Confirm `tests/Fixtures/fingerprint/claims-chromium.viewport_1920x1080.json:L1` and `tests/Fixtures/fingerprint/claims-chromium.dsf_2.json:L1` link to `tests/Fixtures/fingerprint/claims-chromium.json:L1` and `tests/Fixtures/fingerprint/claims-firefox.json:L1` via `MatchResult::METHOD_HARDWARE` (`src/Matching/MatchResult.php:L44`).
-   Verify desktop Chromium pairs at 100% through 200% zoom return `null` for `panel` comparison in `DeviceMatcher::comparisons()` (`src/Matching/DeviceMatcher.php:L297-L350`).
-   Verify touch pairs (`touch === 1`) with disagreeing `panel` values (`1334` versus `2556`) still return `MatchResult::VETO_HIGH_ENTROPY_DISAGREEMENT` in `src/Matching/DeviceMatcher.php:L212`.
-   Run `php tools/golden-check.php` (`tools/golden-check.php:L709-L747`) and PHPUnit suites (`tests/Unit/MatcherSettingsTest.php`, `tests/Unit/MatcherSurveyEvidenceTest.php`, `tests/Unit/DeviceMatcherCrossEngineTest.php`) with zero failures.

### Evidence Sources

- **[matcher_policy_never_veto_and_thresholds]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherPolicy.php#L29-L106 defines additive non-veto policy rules and stricter 0.9 link posteriors for touch and WebKit devices without altering MatcherSettings.
- **[device_matcher_link_veto_and_agreement]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L198-L457 enforces veto_components in linkVeto() and compares panel by strict string equality at line 456.
- **[device_components_panel_snap_quantisation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L107-L110 and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L810-L841 multiply CSS screen dimensions by devicePixelRatio and snap within 4% of known widths.
- **[matcher_settings_pinned_defaults]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherSettings.php#L98-L100 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/MatcherSettingsTest.php#L21-L35 pin default veto_components to ['fonts', 'gpu', 'panel'].
- **[candidate_source_add_browser_key]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceCandidateSource.php#L44-L49 records secondary browser_key values on cluster roots after a hardware link.
- **[golden_check_key_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/golden-check.php#L371-L466 pins derived browser_key, device_key, and components_sha256 values across captured Chromium fixtures.
- **[honest_context_split_benchmark]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L219-L294 and /tmp/artifacts/zoom-monitor-split-results.json:L3-L45 show ctx-dsf2, ctx-viewport-1366, and ctx-viewport-2560 splitting on panel veto despite 0.9999 to 1.0 posteriors.

---

## 9. Score soft signals across distinct rule families

**Priority:** P2 | **Altitude:** High | **Task:** Risk scoring ignores soft and network signals

### 1. Context and objectives

-   Problem statement: Headed stealth browsers produce no JavaScript lies per [README stealth notes](https://github.com/JW-1980/device-id/blob/HEAD/README.md#L365-L369), and `src/Scoring/VerdictScorer.php:L78-L130` leaves 28 optional features in `src/Model/FeatureCatalogue.php:L45-L111` unscored. `src/Scoring/ModelScorer.php:L214-L229` blocks escalation because `src/CheckRegistry.php:L172-L178` puts all smart rules in `environment`, while `src/Signals/AccountNovelty.php:L106-L178` and `src/Signals/Velocity.php:L155-L173` skip anonymised takeovers.
-   Business goal: Detect stealth automation and account takeovers by fusing network, velocity, novelty, and email signals without blocking honest users.
-   Hypothesis: Scoring soft signals across distinct rule families lets `VerdictScorer` and `ModelScorer` escalate multi-signal attacks while protecting single-cause visitors.
-   Success metrics:
    -   Headed stealth fixtures reach `elevated` or `challenge` when adversarial network, reputation, and velocity signals co-occur.
    -   `ModelScorer` applies positive `model_adjustment` or sets `suggestsReview` when two or more distinct rule families fire.
    -   Every perturbation in `tests/Unit/SingleRootCauseInvariantTest.php:L108-L302` stays below `block` at score 80.
    -   Foreign takeovers on new devices over Tor, hosting, or VPN set `suggestsStepUp` while known-device VPN visits stay silent.

### 2. User scenarios

-   Scenario: Consuming application defends login endpoints against headed stealth drivers
    -   User intent: Host engineers want `VerdictScorer` and `ModelScorer` to challenge stealth bots that combine cloud or Tor exits with high velocity.
    -   Desired experience: `VerdictScorer` emits low-weight disagreements across `network`, `velocity`, and `environment` families, and `ModelScorer` escalates the session.
-   Scenario: Honest visitor browses through a commercial VPN on a known laptop
    -   User intent: Privacy-conscious users want normal access without false blocks or step-up prompts when they enable a VPN.
    -   Desired experience: `VerdictScorer` counts the `network` evidence group once at low weight, `AccountNovelty` recognizes the device, and the visit passes.
-   Scenario: Attacker accesses an existing account from a new device over Tor or cloud hosting
    -   User intent: Host applications want a step-up challenge before sensitive actions when an unknown device arrives over an anonymised exit.
    -   Desired experience: `AccountNovelty` and `Velocity` corroborate the device change across the anonymised jump to set `suggestsStepUp` and emit travel evidence.

### 3. Functional requirements

-   Requirement 1: Move network checks in `src/CheckRegistry.php:L172-L178` to `network` and add low-weight checks for `network`, `velocity`, `novelty`, and `email` families.
-   Requirement 2: Group correlated soft checks in `src/CheckRegistry.php:L189-L224` so one IP, burst, novelty shift, or mailbox counts once.
-   Requirement 3: Keep default weights synchronized in `src/CheckRegistry.php:L74-L179` and `src/Rules/EnvironmentConsistency.php:L508-L555` so weight `0` silences any check completely.
-   Requirement 4: Accept optional reputation, velocity, novelty, and email inputs in `src/Scoring/VerdictScorer.php:L78-L130` and `src/Scoring/ShadowWeights.php:L44-L89` with backward-compatible defaults.
-   Requirement 5: Retain the two-family and two-group check in `src/Scoring/ModelScorer.php:L224-L229` so distinct soft families unlock bounded model escalation.
-   Requirement 6: Update `src/Signals/AccountNovelty.php:L106-L121` to set `suggestsStepUp` when `acct_new_device` pairs with `anonymised` and `acct_new_os`, `acct_new_language`, Tor, or hosting.
-   Requirement 7: Update `src/Signals/Velocity.php:L155-L197` to report travel when consecutive sessions switch from residential to anonymised on another `device_key`.

### 4. Constraints and guardrails

-   Clamp every rule weight and evidence group at `MAX_WEIGHT` (`45`) in `src/Rules/EnvironmentConsistency.php:L106` to preserve [README single-cause bounds](https://github.com/JW-1980/device-id/blob/HEAD/README.md#L551-L575).
-   Preserve Bound 4 in `src/Scoring/ModelScorer.php:L238-L243` so `ModelScorer` never moves a non-blocking rules verdict into `block`.
-   Silence network soft checks when `protectedGecko()` in `src/Rules/EnvironmentConsistency.php:L2867-L2882` verifies Firefox `resistFingerprinting` or Tor Browser.
-   Keep context-only features (`email_free`, `email_tagged`, `sig_private_mode`) in `src/Reasons/ReasonCatalogue.php:L92` unscored on their own.
-   Maintain framework-free PHP 8.2+ execution with zero request-path I/O or PII storage, verified by `tools/prove-standalone.php:L62-L90`.

### 5. Acceptance criteria

-   `VerdictScorer` scores Tor exit, abuse-list, bad-network history, velocity, novelty, and high-risk email signals across separate `CheckRegistry` families.
-   All four headed stealth captures in `tests/Fixtures/fingerprint/redteam/expectations.json:L21-L180` move above `pass` when adversarial soft signals fire together.
-   `ModelScorer` in `bounded` mode emits positive `model_adjustment` or `suggestsReview` when rules fire in at least two families and groups.
-   `AccountNovelty::assess()` sets `suggestsStepUp` to `true` on new-device Tor, hosting, and corroborated VPN takeovers while sparing known devices.
-   `Velocity::impossibleTravel()` detects rapid cross-country residential-to-anonymised switches on a new `device_key` and ignores same-device VPN toggles.
-   `vendor/bin/phpunit`, `SingleRootCauseInvariantTest`, `ReasonCatalogueTest`, and `php tools/prove-standalone.php` pass cleanly.

### Evidence Sources

- **[stealth_benchmark_audit]**: /tmp/artifacts/model-gate-soft-signal-audit.php:L110-L410 shows all 4 headed stealth drivers staying in pass at score 30 and all 3 anonymised types suppressing suggestsStepUp.
- **[readme_headed_stealth_limits]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L365-L369 documents that headed stealth drivers leave no JavaScript-visible lie on a fresh profile.
- **[readme_single_cause_invariant]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L551-L575 documents that MAX_WEIGHT (45) and ModelScorer Bound 4 ensure no single root cause or model adjustment reaches block (80).
- **[feature_catalogue_optional_37]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/FeatureCatalogue.php#L45-L111 defines 37 optional reputation, network, signal, velocity, email, and novelty features.
- **[check_registry_single_family]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L172-L224 assigns all 7 smart-signal rules to the single environment family and defines EVIDENCE_GROUPS.
- **[environment_consistency_smart_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2503-L2607 implements only 7 smart-signal checks and defines MAX_WEIGHT = 45 at line 106.
- **[verdict_scorer_disagreement_curve]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L78-L192 scores EnvironmentConsistency and transport disagreements on the diminishing-returns curve.
- **[model_scorer_family_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L214-L253 returns zero positive adjustment unless rules fire in at least 2 distinct families and 2 evidence groups.
- **[account_novelty_anonymised_skip]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/AccountNovelty.php#L106-L178 marks VPN, hosting, and Tor visits as anonymised and suppresses acct_new_country and suggestsStepUp.
- **[velocity_impossible_travel_skip]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Signals/Velocity.php#L155-L197 skips consecutive session pairs in impossibleTravel() whenever either endpoint is anonymised.
- **[reason_catalogue_soft_families]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reasons/ReasonCatalogue.php#L45-L93 already organizes soft reasons into email, novelty, velocity, network, and environment families.
- **[shadow_weights_comparison]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ShadowWeights.php#L44-L89 evaluates candidate check weights in shadow mode before live promotion.
- **[single_root_cause_invariant_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L234-L302 enforces that no single evidence group or single group plus ModelScorer reaches block.

---

## 10. Derive hardware sketch tokens and block software GL

**Priority:** P2 | **Altitude:** Medium | **Task:** Hardware identity diverges across browsers on one device

### 1. Context and objectives

-   Problem statement: Host apps lose cross-browser vote deduplication under the [hardware identity contract](https://github.com/JW-1980/device-id/blob/HEAD/README.md#L109-L120) because `src/Keys/DeviceKeyDeriver.php:L233-L251` matches on 0 of 19 pairs. In addition, `resources/js/collector/realm.ts:L497-L609` misses masked WebKit software renderers and leaks `0a1f3839` across unrelated hosts.
-   Business goal: Restore cross-browser hardware correlation on shared machines without false cross-host links, invasive permissions, or database queries during key derivation.
-   Hypothesis: Keyed MinHash sketches for fonts, split subspaces for scripts, and denylists for software shaders correlate browsers while blocking `llvmpipe` leaks.
-   Success metrics:
    -   Same-machine capture pairs across Chromium, Firefox, and WebKit share at least two hardware sketch tokens in `src/Keys/DeviceKeys.php:L29-L45`.
    -   Masked WebKit captures on Mesa `llvmpipe` emit null `gpuMath` in `src/Keys/DeviceComponents.php:L367-L386` across all seven software fixtures.
    -   All single-bit tamper assertions in `tests/Unit/HardwareIdentityTest.php:L91-L120` pass without regressions, including `tier2.gpuMath.software` flips.

### 2. User scenarios

-   Scenario: One voter submits ballots from Chrome, Firefox, and Safari on one device
    -   User intent: A host application like WelZoLekker deduplicates votes per physical machine across different installed browsers.
    -   Desired experience: `DeviceKeyDeriver` emits matching keyed sketch tokens across all three browsers, so the host counts one hardware vote.
-   Scenario: Unrelated visitors run WebKit over software-rendered Mesa `llvmpipe`
    -   User intent: Distinct Linux containers or virtual machines visit a host application without a physical GPU.
    -   Desired experience: The collector and server suppress the shared `0a1f3839` shader hash, preventing false hardware correlation across unrelated visitors.

### 3. Functional requirements

-   Requirement 1: Add `hardwareIdentityTokens` as a list of keyed strings on `src/Keys/DeviceKeys.php:L35-L44` while retaining `hardwareIdentity` as the primary digest.
-   Requirement 2: Compute four keyed MinHash tokens over `tier2.fontMetrics.pairs` and `emoji` in `src/Keys/DeviceKeyDeriver.php:L233-L251` to absorb font Jaccard variance.
-   Requirement 3: Partition `tier2.scripts.bits` into two disjoint eight-bit subspace tokens in `src/Keys/DeviceKeyDeriver.php:L233-L251` to tolerate single-bit fallback flips.
-   Requirement 4: Emit an engine-independent GPU token from WebGPU vendor in `src/Keys/DeviceComponents.php:L928-L936` or verified hardware `gpuMath` without `webgl:<engine>` prefixes.
-   Requirement 5: Reject known software shader signatures including `highp:23|0a1f3839` and `highp:23|3ecaf193` inside `src/Keys/DeviceComponents.php:L367-L386`.
-   Requirement 6: Probe a `failIfMajorPerformanceCaveat` WebGL context for masked renderers in `resources/js/collector/realm.ts:L540-L609` and `resources/js/collector/shared.ts:L25-L48`.
-   Requirement 7: Ignore client `tier2.gpuMath.software` booleans during sketch derivation in `src/Keys/DeviceKeyDeriver.php:L233-L251` so no client flag alters tokens.

### 4. Constraints and guardrails

-   Preserve `isSoftwareRenderer('Apple GPU') === false` in `resources/js/collector/__tests__/notes22.spec.ts:L430-L440` so real Apple Silicon GPUs keep hardware `gpuMath` signals.
-   Preserve client-flag invariance in `tests/Unit/HardwareIdentityTest.php:L91-L100` by reading raw measured claims without applying `src/Keys/DeviceComponents.php:L248-L310`.
-   Return null `hardwareIdentity` and empty `hardwareIdentityTokens` under verified `protectedGecko()` or `protectedBrave()` in `src/Keys/DeviceKeyDeriver.php:L236-L240`.
-   Use only PHP 8.2 `ext-hash` and `ext-json` functions with zero external network calls, permissions, cookies, or PII storage.
-   Execute the masked-renderer caveat check at most once per shared WebGL collection in `resources/js/collector/shared.ts:L25-L48` to protect tier-2 budgets.

### 5. Acceptance criteria

-   Cross-engine unit tests verify token overlap across same-machine Chromium, Firefox, and WebKit captures in `tests/Unit/HardwareIdentityTest.php:L91-L171`.
-   Headed and headless Firefox captures on `dacc57c74d71` share their undisturbed script subspace token despite a one-bit `scripts` flip.
-   All seven WebKit `llvmpipe` captures derive null `gpuMath` in `src/Keys/DeviceComponents.php:L367-L386` and add zero false `src/Matching/DeviceMatcher.php:L321-L327` score.
-   Flipping `canvasFill.exact`, `canvasPattern.exact`, unverified `resistance` flags, or `tier2.gpuMath.software` never changes `hardwareIdentity` or `hardwareIdentityTokens`.
-   Forging a measured `scripts` bit in `tests/Unit/HardwareIdentityTest.php:L112-L116` still mutates the affected subspace token and primary digest.

### Evidence Sources

- **[readme_hardware_identity_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L109-L120 defines DeviceKeys::$hardwareIdentity for one-vote-per-hardware correlation and client-flag invariance.
- **[deriver_exact_canonical_hash]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L233-L251 hashes exact Canonicaliser::canonicalise strings over non-null HARDWARE_IDENTITY entries.
- **[device_keys_value_object]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeys.php#L24-L45 exposes hardwareIdentity on the readonly DeviceKeys result object.
- **[components_gpu_engine_prefix]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L928-L967 embeds engine-specific WebGPU architectures and webgl:<engine> prefixes into gpu.
- **[components_gpumath_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L367-L386 gates gpuMath solely on client tier2.gpuMath.software === false without a software hash denylist.
- **[collector_realm_software_renderer]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/realm.ts#L497-L609 evaluates isSoftwareRenderer('Apple GPU') as false on masked WebKit contexts over Mesa llvmpipe.
- **[collector_shared_webgl_caveat]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/shared.ts#L25-L48 creates the shared WebGL context with failIfMajorPerformanceCaveat set to false.
- **[notes22_apple_gpu_assertion]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/notes22.spec.ts#L430-L440 asserts isSoftwareRenderer('Apple GPU') === false for real Apple hardware.
- **[hardware_identity_flag_invariance_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/HardwareIdentityTest.php#L91-L120 enforces that client tamper flags never alter hardwareIdentity while forged measurements do.
- **[cross_engine_audit_benchmark]**: /tmp/artifacts/cross-engine-hardware-id-results.json:L12-L122 records 0 of 19 cross-engine agreements and 7 of 7 WebKit fixtures leaking llvmpipe hash 0a1f3839.

---

## 11. Gate RFP canvas, audio, and permission probes

**Priority:** P2 | **Altitude:** Low | **Task:** Collector triggers RFP canvas prompts and console warnings

### 1. Goal and root cause

-   Root cause: `collectIntegrity` (`resources/js/collector/integrity.ts:L1155-L1166`), `collectDeferredIntegrity` (`resources/js/collector/integrity.ts:L1330-L1338`), and `canvasRealmHash` (`resources/js/collector/realm.ts:L465-L480`) read canvas pixels under Firefox `resistFingerprinting`. Also, `sharedAudioContext` (`resources/js/collector/shared.ts:L51-L68`) constructs an `AudioContext` before user activation for core-locked probes (`src/ProbeRegistry.php:L97-L113`), while `permissions` (`resources/js/collector/value-probes.ts:L640-L684`) queries 17 unread capability names.
-   Goal: The collector skips canvas reads under Firefox `resistFingerprinting` or Tor Browser, gates `AudioContext` creation on user activation, and queries only `notifications`. `ProbeRegistry` also unlocks `audioRealtime` and `audioHardware` so operators can disable them.

### 2. Proposed changes

1.  Gate canvas reads on RFP in `resources/js/collector/integrity.ts`
    -   Run `resistance` first in `collectIntegrity` (`resources/js/collector/integrity.ts:L1155-L1166`). Return `unavailable('rfp')` for `canvasDual`, `canvasFill`, and `canvasPattern` when `rfp` or `tor` is true.
    -   Return `unavailable('rfp')` for `canvasFill` and `canvasPattern` in `collectDeferredIntegrity` (`resources/js/collector/integrity.ts:L1334-L1338`) when `resistance` reports `rfp` or `tor`.
    -   Share Gecko coarse-timer detection in `resources/js/collector/realm.ts:L465-L480`. Skip `getImageData` in `windowCanvasHash` (`resources/js/collector/value-probes.ts:L966-L975`) and `workerCanvasHash` (`resources/js/collector/scope.worker.ts:L149-L157`) under RFP or Tor.
2.  Gate `AudioContext` and unlock audio in `src/ProbeRegistry.php`
    -   Check `navigator.userActivation.hasBeenActive` in `sharedAudioContext` (`resources/js/collector/shared.ts:L51-L68`). Return `unavailable('no-user-activation')` from `audioRealtime` (`resources/js/collector/value-probes.ts:L556-L572`) and `audioHardware` (`resources/js/collector/value-probes.ts:L2275-L2285`) when it is false.
    -   Set `core` to `false` for `audioRealtime` and `audioHardware` in `src/ProbeRegistry.php:L97` and `src/ProbeRegistry.php:L113`. Remove both names from `CORE_PROBES` in `resources/js/collector/protocol.ts:L119-L131`.
3.  Query only `notifications` in `resources/js/collector/value-probes.ts`
    -   Set `names` to `['notifications']` in `permissions` (`resources/js/collector/value-probes.ts:L645-L684`). Keep `supported`, `states`, and `notificationPermission` intact for `src/Rules/EnvironmentConsistency.php:L2096-L2152`.
    -   Update the `permissions` probe description in `src/ProbeRegistry.php:L98` to describe the single `notifications` query.
4.  Update tests in `resources/js/collector/__tests__/` and `tests/Unit/`
    -   Update `CORE_PROBES` and `permissions` assertions in `resources/js/collector/__tests__/policy.spec.ts:L52-L58`, `resources/js/collector/__tests__/policy.spec.ts:L142-L152`, and `resources/js/collector/__tests__/collector.spec.ts:L489-L513`.
    -   Add tests for zero RFP canvas reads, pre-gesture audio gating, and `CORE_PROBES` parity in `tests/Unit/ProbeSetTest.php:L94-L105` and `tests/Unit/ConfidenceCatalogueTest.php:L53-L61`.

### 3. Blast radius and edge cases

-   Blast radius: Collection entrypoints in `resources/js/collector/index.ts:L182-L407` and notification rules in `src/Rules/EnvironmentConsistency.php:L2096-L2152` keep their existing wire contracts. `DeviceKeyDeriver` (`src/Keys/DeviceKeyDeriver.php:L47`), `DeviceComponents` (`src/Keys/DeviceComponents.php:L70`), `ProbeOmission` (`src/Scoring/ProbeOmission.php:L140-L180`), and `ConfidenceScorer` (`src/Scoring/ConfidenceScorer.php:L56-L98`) preserve all device keys and coverage scoring.
-   Edge cases: Returning `unavailable('rfp')` inside `policyRunner` (`resources/js/collector/integrity.ts:L1355-L1360`) keeps disabled probes absent while satisfying `ProbeOmission::isReport` when enabled. Allowing `AudioContext` creation when `navigator.userActivation` is undefined preserves compatibility with `jsdom` tests and older browsers.

### Evidence Sources

- **[integrity_sync_probe_order]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/integrity.ts#L1150-L1166 runs canvasDual, canvasFill, and canvasPattern in collectIntegrity before resistance.
- **[integrity_deferred_probe_order]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/integrity.ts#L1330-L1352 runs canvasFill and canvasPattern unconditionally in collectDeferredIntegrity after resistance.
- **[realm_canvas_hash_reads]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/realm.ts#L465-L480 executes two getImageData reads in canvasRealmHash for window and worker snapshots.
- **[worker_scope_canvas_callers]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L966-L975 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/scope.worker.ts#L149-L157 invoke canvasRealmHash from windowCanvasHash and workerCanvasHash without checking Firefox resistFingerprinting.
- **[shared_audio_context_creation]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/shared.ts#L51-L68 instantiates AudioContext in sharedAudioContext before checking navigator.userActivation.
- **[audio_probes_callers]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L556-L572 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L2275-L2285 call sharedAudioContext from audioRealtime and audioHardware during idle collection.
- **[probe_registry_core_locks]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L21-L34 and https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L97-L113 document canvas prompts under Firefox RFP and mark audioRealtime and audioHardware as core.
- **[protocol_core_probes]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/protocol.ts#L119-L131 locks audioRealtime and audioHardware in CORE_PROBES against operator disable policies.
- **[permissions_probe_and_rules]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L640-L684 queries 18 capability names while https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2096-L2152 reads only notifications.
- **[omission_and_key_contracts]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ProbeOmission.php#L140-L180 counts unavailable tags as reported, https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L70 drops canvas components under protectedGecko, and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ProbeSetTest.php#L94-L131 enforces registry parity.

---

## 12. Unify matcher stages and normalize blocking keys

**Priority:** P2 | **Altitude:** Medium | **Task:** Network gating and hard blocking mislink mobile sessions

### 1. Context and objectives

-   Problem statement: `src/Matching/DeviceMatcher.php:L95-L127` short-circuits `browser_key` hits before scoring, merging distinct machines on one subnet and splitting cross-network visits. Strict `os|arch|touch` blocking in `src/Keys/DeviceComponents.php:L35-L36` and empty weights in `src/Matching/MatcherSettings.php:L62-L75` also drop mobile and standalone recall to zero.
-   Business goal: Keep cross-session device identity stable across networks, browsers, and device modes while preventing false cluster merges.
-   Hypothesis: Unified stage scoring, normalized `os|arch` blocking, and baseline policy weights will restore recall and block shared-subnet collisions.
-   Success metrics:
    -   Distinct machines sharing one `/24` or `/56` network never merge into a `final` cluster on `browser_key` alone.
    -   Returning browsers on new networks and iPadOS or touch-mode switches link `final` when high-entropy hardware signals agree.
    -   Standalone hosts using default configuration link same-device cross-browser captures above the `link_posterior` threshold.

### 2. User scenarios

-   Scenario: Mobile user moves from home Wi-Fi to carrier 5G
    -   User intent: Continue an active session in the same mobile browser after switching networks.
    -   Desired experience: `src/Matching/DeviceMatcher.php:L85-L191` scores both `browser_key` and hardware components, linking `final` when high-entropy hardware signals agree without vetoes.
-   Scenario: Distinct coworkers share one office `/24` subnet
    -   User intent: Browse independently on separate laptops that share an OS release and browser version.
    -   Desired experience: `src/Matching/DeviceMatcher.php:L198-L227` preserves `high_entropy_disagreement` when `gpu`, `fonts`, or `panel` conflict and records a separate device.
-   Scenario: iPadOS or 2-in-1 user switches browser or touch mode
    -   User intent: Open Chrome on iPadOS after desktop-mode Safari, or dock and undock a touchscreen laptop.
    -   Desired experience: `src/Keys/DeviceComponents.php:L555-L567` produces a consistent `os|arch` blocking key without raising `temporal_hard_component_changed` in `src/Rules/TemporalConsistency.php:L112-L128`.

### 3. Functional requirements

-   Requirement 1: Remove the unconditional Stage 1 return in `src/Matching/DeviceMatcher.php:L95-L127` when `linkVeto` reports `high_entropy_disagreement`.
-   Requirement 2: Demote same-subnet `browser_key` matches with conflicting `fonts`, `gpu`, or `panel` values to `possible` with `deviceId` set to `null`.
-   Requirement 3: Apply one network rule across `browser_key` and hardware stages in `src/Matching/DeviceMatcher.php:L95-L191` using `src/Matching/MatcherPolicy.php:L39-L106`.
-   Requirement 4: Promote cross-network matches to `final` only when high-entropy components agree without vetoes above a cross-network threshold.
-   Requirement 5: Cap weaker cross-network matches with `MatchResult::belowLink()` in `src/Matching/MatchResult.php:L112-L115` and mark `provisional` as `true`.
-   Requirement 6: Update `MatchResult::isLink()` in `src/Matching/MatchResult.php:L122-L125` to return `false` whenever `provisional` is `true`, matching `src/Matching/LinkState.php:L37-L48`.
-   Requirement 7: Move `touch` from `DeviceComponents::HARD` to `DeviceComponents::SOFT` in `src/Keys/DeviceComponents.php:L35-L50` so `hardware_key` and `block_tuple` hash `os|arch`.
-   Requirement 8: Canonicalize Apple ARM devices reporting `Macintosh` with multi-touch (`maxTouchPoints > 1`) to `ios` in `src/Keys/DeviceComponents.php:L650-L660`.
-   Requirement 9: Populate the measured baseline weights from `tools/capture/CaptureAnalysis.php:L44-L47` into `MatcherPolicy::$defaultWeights` in `src/Matching/MatcherPolicy.php:L39-L43`.
-   Requirement 10: Add `codecsHw` to the agree-only guard in `src/Matching/DeviceMatcher.php:L329-L331` to honor `MatcherPolicy::NEVER_VETO` in `src/Matching/MatcherPolicy.php:L32`.

### 4. Constraints and guardrails

-   Preserve the framework-free PHP 8.2+ runtime without external network calls, raw PII storage, or third-party cookies.
-   Keep `MatcherSettings::fromConfig([])` returning an empty `weights` array in `src/Matching/MatcherSettings.php:L62-L75` to satisfy `tests/Unit/MatcherSettingsTest.php:L21-L47`.
-   Keep `DeviceCandidateSource` and `MatchCandidate` method signatures unchanged in `src/Matching/DeviceCandidateSource.php:L19-L49` and `src/Matching/MatchCandidate.php:L14-L44`.
-   Retain protected Gecko cohort isolation in `src/Matching/DeviceMatcher.php:L87-L89` so Tor and Firefox RFP visits stay unlinked.
-   Database schema migrations and new candidate tables in consuming host applications are out of scope for this option.

### 5. Acceptance criteria

-   Two distinct machines with colliding `browser_key` values on one `/24` subnet return `method = possible` and `linkVeto = high_entropy_disagreement`.
-   A returning browser moving from Wi-Fi to 5G with matching high-entropy hardware signals links `final` instead of `provisional`.
-   `MatchResult::isLink()` returns `false` on every `provisional` result and aligns with `LinkState::derive()` in `src/Matching/LinkState.php:L37-L48`.
-   Desktop-mode iPadOS Safari (`Macintosh` with `maxTouchPoints > 1`) and mobile iPadOS browsers derive identical `hardware_key` and `block_tuple` hashes.
-   Toggling touch mode or iPadOS desktop mode under one cookie produces zero `temporal_hard_component_changed` findings in `src/Rules/TemporalConsistency.php:L112-L128`.
-   Standalone `DeviceMatcher` runs with default configuration link Linux cross-engine captures from `tests/Fixtures/fingerprint/captures/` and ignore `codecsHw` disagreements.

### Evidence Sources

- **[stage1_browser_key_short_circuit]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L95-L127 returns early on exact browser_key hits and clears linkVeto when sameNetwork sets posterior to 1.0.
- **[stage2_network_omission_and_veto]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L129-L227 scores hardware candidates and checks linkVeto without reading the request network token.
- **[match_result_provisional_and_is_link]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatchResult.php#L101-L125 defines provisionalPosterior and belowLink while isLink checks only whether deviceId is non-null.
- **[link_state_r3_s2_derivation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/LinkState.php#L13-L48 restricts final cluster membership to posteriors at or above link_posterior.
- **[hard_tuple_and_os_derivation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L35-L50 and https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L650-L660 include touch in HARD and derive os before iPadOS normalization.
- **[temporal_hard_component_penalty]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/TemporalConsistency.php#L112-L128 and https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L115 add weight 25 when block_tuple changes under one cookie.
- **[matcher_settings_and_policy_weights]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherSettings.php#L62-L75 and https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherPolicy.php#L32-L43 ship empty settings weights and partial policy defaults.
- **[codecs_hw_agree_only_omission]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L329-L331 omits codecsHw from the agree-only guard despite MatcherPolicy::NEVER_VETO.
- **[capture_analysis_baseline_weights]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L44-L47 defines the measured baseline component weights used by capture regression tests.
- **[benchmark_mismatch_results]**: /tmp/artifacts/network-blocking-mismatch-results.json reproduces cross-network link inversions, same-subnet false merges, iPadOS zero recall, and standalone zero recall.
