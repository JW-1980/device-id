# Optimize System Performance — Recommended Solutions

This document compiles all 12 recommended (rank 1) technical solution specifications from the **Optimize System Performance** loop for `jw-1980/device-id`. Solutions are ordered by priority (**P1** first, followed by **P2**), and each specification preserves its full goal, root cause, proposed changes, context, scenarios, requirements, constraints, acceptance criteria, blast radius, edge cases, and evidence sources.

## Table of Contents

### P1

1. [Index CIDR lists with PrefixSet in IpRangeDirectory](#1-index-cidr-lists-with-prefixset-in-iprangedirectory) — *Problem: Repeated CIDR parsing slows traffic classification on requests*

### P2

2. [Prune sequential cache reads in network lookups](#2-prune-sequential-cache-reads-in-network-lookups) — *Problem: Lookups in network database trigger cache waterfalls*
3. [Cut cache waterfalls in checks of email domains](#3-cut-cache-waterfalls-in-checks-of-email-domains) — *Problem: Checks of email domains trigger cache waterfalls*
4. [Shard IP reputation feeds behind memoized manifests](#4-shard-ip-reputation-feeds-behind-memoized-manifests) — *Problem: Lookups for IP reputation fetch full CIDR lists*
5. [Defer and reuse matcher policy across candidates](#5-defer-and-reuse-matcher-policy-across-candidates) — *Problem: Device matcher reads policy config per candidate*
6. [Extract device components once and project trust views](#6-extract-device-components-once-and-project-trust-views) — *Problem: Key derivation recomputes device components and secrets*
7. [Quote safe ASCII map keys without JSON encoding](#7-quote-safe-ascii-map-keys-without-json-encoding) — *Problem: JSON encoding of map keys slows canonicalisation*
8. [Cache verified models and check age dynamically](#8-cache-verified-models-and-check-age-dynamically) — *Problem: Model scorer bypasses cache with explicit timestamps*
9. [Reuse live findings and batch shadow probes](#9-reuse-live-findings-and-batch-shadow-probes) — *Problem: Comparison of shadow weights repeats rule scans*
10. [Overlap core probes with the challenge request](#10-overlap-core-probes-with-the-challenge-request) — *Problem: Browser collector stalls core probes behind challenge request*
11. [Overlap async probe waits across idle slices](#11-overlap-async-probe-waits-across-idle-slices) — *Problem: Deferred collector serializes asynchronous probes and idle waits*
12. [Use rank-sum AUC with pre-scored row slices](#12-use-rank-sum-auc-with-pre-scored-row-slices) — *Problem: Quadratic AUC loops stall slice evaluation at scale*

---

## 1. Index CIDR lists with PrefixSet in IpRangeDirectory

**Priority:** P1 | **Problem:** Repeated CIDR parsing slows traffic classification on requests

### 1. Goal and root cause

-   Root cause: `IpRangeDirectory::read()` in `src/Crawlers/IpRangeDirectory.php:L262-L285` skips `$this->memory` when `$this->cache` exists and calls `IpAddress::isCidr()` on every prefix. `IpRangeDirectory::contains()` in `src/Crawlers/IpRangeDirectory.php:L62-L82` then scans linearly and calls `IpAddress::parseCidr()` again on each prefix across `TrafficGate` monitors in `src/Crawlers/TrafficGate.php:L69-L73`.
-   Goal: Reuse `PrefixSet` from `src/Reputation/PrefixSet.php:L13-L59` and memoize validated entries in `IpRangeDirectory` to meet the 0.1 ms target in `README.md:L662`. Prototype benchmarks cut median latency for `TrafficGate::classify()` at 5,000 CIDRs from 9.89 ms to 0.04 ms with zero warm `parseCidr()` calls.

### 2. Proposed changes

1.  Store compiled entries in `src/Crawlers/IpRangeDirectory.php`
    -   Replace `$memory` and `$memoryFetchedAt` in `src/Crawlers/IpRangeDirectory.php:L35-L40` with an `$entries` map keyed by feed name.
    -   Store `fetched_at`, raw cached prefixes, validated CIDR strings, and a `PrefixSet` instance from `src/Reputation/PrefixSet.php:L13-L59` in each entry.
2.  Build and memoize entries in `write()` and `read()`
    -   Build `PrefixSet` once in `write()` at `src/Crawlers/IpRangeDirectory.php:L290-L303` and pass one timestamp to `$entries` and `$this->cache`.
    -   Check `$this->cache->get()` in `read()` at `src/Crawlers/IpRangeDirectory.php:L262-L285` and reuse `$entries[$key]` when `fetched_at` and raw prefixes match.
    -   Validate changed cache entries once with `IpAddress::isCidr()`, store `null` for empty results, and clear `$entries[$key]` in `forget()` at `src/Crawlers/IpRangeDirectory.php:L185-L192`.
3.  Match addresses with `PrefixSet` in `contains()`
    -   Share one helper across `contains()` and `prefixes()` in `src/Crawlers/IpRangeDirectory.php:L62-L104` to keep `$fetch` refreshes and stale fallbacks.
    -   Pack `$ip` first in `contains()` to return `null` on invalid input, then delegate valid lookups to `PrefixSet::contains()`.
    -   Read the memoized timestamp in `isStale()` at `src/Crawlers/IpRangeDirectory.php:L106-L111` so `TrafficGate::monitorsNeedingRefresh()` in `src/Crawlers/TrafficGate.php:L105-L112` skips reparsing.
4.  Add unit tests in `tests/Unit/Crawlers/MonitorAndGateTest.php`
    -   Test warm lookups, `forget()` invalidation, `$fetch` refreshes, stale fallbacks, invalid cache entries, and `null`, `false`, and `true` results.

### 3. Blast radius and edge cases

-   Blast radius: Only `src/Crawlers/IpRangeDirectory.php` changes in production code, while `TrafficGate` (`src/Crawlers/TrafficGate.php:L44-L112`) and `CrawlerVerifier` (`src/Crawlers/CrawlerVerifier.php:L133-L140`) keep identical contracts and cache keys. Standalone autoloading in `tools/prove-standalone.php:L62-L83` stays framework-free because `PrefixSet` already belongs to `DeviceId\Reputation`.
-   Edge cases: A throwing cache or an entry with zero valid CIDRs returns `null` so `CrawlerVerifier` never reports false forgery. Stale lists still match during vendor outages (`tests/Unit/Crawlers/MonitorAndGateTest.php:L100-L125`), and age checks still invoke `$clock` (`tests/Unit/Crawlers/UserTriggeredFetchersTest.php:L128-L140`).

### Evidence Sources

- **[readme_per_request_latency_budget]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L662 sets a per-request cache-read latency target of roughly 0.1 ms without network calls.
- **[ip_range_directory_read_and_write]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpRangeDirectory.php#L262-L303 skips in-memory state when CrawlerCache exists and calls IpAddress::isCidr() on every cached prefix during read().
- **[ip_range_directory_contains_and_stale]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpRangeDirectory.php#L62-L111 scans prefixes linearly with IpAddress::parseCidr() in contains() and reparses all prefixes in isStale().
- **[ip_range_directory_forget_invalidation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpRangeDirectory.php#L185-L192 clears in-memory entries and deletes the CrawlerCache key when forget() runs.
- **[ip_address_parse_cidr]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpAddress.php#L51-L95 runs filter_var() and inet_pton() in parseCidr() and delegates isCidr() to parseCidr().
- **[reputation_prefix_set_index]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/PrefixSet.php#L13-L59 indexes masked binary networks by byte length and prefix bits for hash-bucket lookups.
- **[ip_reputation_set_memoization]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/IpReputation.php#L172-L186 memoizes PrefixSet instances per cached feed entry in memory.
- **[traffic_gate_monitor_classification]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/TrafficGate.php#L44-L112 checks every enabled monitor via contains() on requests and via isStale() during refresh checks.
- **[crawler_verifier_range_check]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/CrawlerVerifier.php#L133-L140 calls IpRangeDirectory::contains() with fetch enabled when verifying crawlers that publish IP ranges.
- **[standalone_autoload_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/prove-standalone.php#L62-L83 verifies that every class under src/ autoloads without external framework dependencies.
- **[monitor_stale_while_failing_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Crawlers/MonitorAndGateTest.php#L100-L125 verifies that failed monitor refreshes keep the previous list until recovery.
- **[throwing_clock_fail_closed_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Crawlers/UserTriggeredFetchersTest.php#L128-L140 verifies that CrawlerVerifier returns unverifiable when clock evaluation throws inside IpRangeDirectory.
- **[baseline_cidr_reparsing_benchmark]**: /tmp/artifacts/ip-range-directory-cidr-reparsing-results.json records baseline TrafficGate::classify() median latency of 2.01 ms at 1,000 CIDRs and 9.89 ms at 5,000 CIDRs.

---

## 2. Prune sequential cache reads in network lookups

**Priority:** P2 | **Problem:** Lookups in network database trigger cache waterfalls

### 1. Goal and root cause

-   Root cause: `NetworkDatabase::lookup()` in `src/Network/NetworkDatabase.php:L147-L219` fetches manifests for both IP families, reads `bad_asn_list` upfront, and loads `iptoasn` flags separately. `NetworkDatabase::find()` in `src/Network/NetworkDatabase.php:L474-L494` scans shard arrays linearly and clears `$this->shards` at 8 entries, causing 7 cold reads and 100% warm misses in `/tmp/artifacts/network-database-cache-waterfall-results.json`.
-   Goal: Cut cold `CrawlerCache::get()` calls in `NetworkDatabase::lookup()` to 4 or 5 reads while preserving exact `NetworkFacts` values and staleness states. Eliminate steady-state shard misses and repeated `base64_decode()` work in warm workers to meet the `0.1 ms` target in the [Host API docs](https://github.com/JW-1980/device-id/blob/HEAD/README.md) (`README.md:L662-L664`).

### 2. Proposed changes

1.  Tag single-family feeds in `src/Network/NetworkFeed.php` and `src/Network/NetworkFeedCatalogue.php`
    -   Add a trailing `?int $addressLength = null` constructor property to `NetworkFeed` in `src/Network/NetworkFeed.php:L34-L48`.
    -   Pass `RangeTable::V4` for `country_ipv4` and `RangeTable::V6` for `country_ipv6` in `src/Network/NetworkFeedCatalogue.php:L67-L69` and `src/Network/NetworkFeedCatalogue.php:L118-L140`.
2.  Prune irrelevant manifest reads in `src/Network/NetworkDatabase.php`
    -   Skip feeds in `src/Network/NetworkDatabase.php:L159-L193` when `$feed->kind === NetworkFeed::KIND_HOSTING_ASN_LIST` or `$feed->addressLength` mismatches `strlen($packed)`.
    -   Read `NetworkFeed::KIND_HOSTING_ASN_LIST` manifests in `src/Network/NetworkDatabase.php:L196-L206` only when `$asn !== null && $category === null` or `$usable === 0`.
    -   Update `$usable` and `$unusable` when checking deferred `NetworkFeed::KIND_HOSTING_ASN_LIST` manifests in `src/Network/NetworkDatabase.php:L196-L206`.
3.  Embed flags and index manifests in `src/Network/NetworkDatabase.php`
    -   Include encoded `v` and `h` flags inside `iptoasn:manifest` in `src/Network/NetworkDatabase.php:L433-L441` while retaining `:flags` writes for rolling deploys.
    -   Precompute a flipped `shard_map`, decoded `flags`, and decoded `asns` bytes during 60-second manifest memoization in `src/Network/NetworkDatabase.php:L450-L469`.
    -   Return memoized manifest flags in `src/Network/NetworkDatabase.php:L500-L512`, and fall back to `:flags` when reading pre-upgrade manifests.
4.  Add LRU shard eviction in `src/Network/NetworkDatabase.php`
    -   Check `$shardMap[$shard]` via `isset()` in `src/Network/NetworkDatabase.php:L474-L494` instead of running `in_array()` across 1,280 shard names.
    -   Promote hit entries to the array tail and evict `array_key_first($this->shards)` at 128 cached shards.
5.  Add cache-read and eviction tests in `tests/Unit/Network/NetworkDatabaseTest.php`
    -   Verify cold read counts, legacy `:flags` fallback, `STATE_PARTIAL` handling, and zero warm misses across 16 prefixes in `tests/Unit/Network/NetworkDatabaseTest.php:L84-L169`.

### 3. Blast radius and edge cases

-   Blast radius: Changes stay within `src/Network/NetworkFeed.php`, `src/Network/NetworkFeedCatalogue.php`, and `src/Network/NetworkDatabase.php`, keeping all public method signatures and `NetworkFacts` outputs unchanged. CLI jobs in `tools/network/refresh.php:L114-L129` and visitor scoring flows in `README.md:L656-L668` require no configuration or caller updates.
-   Edge cases: Pre-upgrade caches without `v` and `h` in `iptoasn:manifest` fall back to `flagsOf()` in `src/Network/NetworkDatabase.php:L500-L512` until the next `refresh()`. Checking `bad_asn_list` when `$usable === 0` preserves `NetworkFacts::STATE_PARTIAL` when 14-day range feeds expire before the 1-year hosting list (`tests/Unit/Network/NetworkDatabaseTest.php:L147-L169`). Custom `NetworkFeed` instances that omit `$addressLength` default to `null` and continue matching both IPv4 and IPv6 lookups (`src/Crawlers/IpAddress.php:L23-L35`).

### Evidence Sources

- **[readme_per_request_lookup_budget]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md (lines 662-664 document per-request `$network->lookup($ip)` with a ~0.1 ms cache-only latency budget).
- **[network_database_lookup_waterfall]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php (lines 147-219 iterate all enabled feeds without IP-family filtering, fetch `bad_asn_list:manifest` upfront, and decode `manifest['asns']` on every uncategorized ASN lookup).
- **[network_database_store_and_manifest_memo]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php (lines 406-469 write `iptoasn` flags to a separate cache key and memoize raw manifests for 60 seconds without indexing shard lists or decoding ASN payloads).
- **[network_database_find_and_flags_helpers]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php (lines 474-512 scan `manifest['shards']` linearly with `in_array()`, wipe `$this->shards` whenever 8 shards accumulate, and fetch `:flags` via a separate `CrawlerCache::get()` call).
- **[network_feed_and_default_catalogue]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkFeed.php (lines 34-48) and https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkFeedCatalogue.php (lines 65-140 enable `country_ipv4`, `country_ipv6`, `iptoasn`, and `bad_asn_list` together without tagging single-family country feeds).
- **[range_table_and_ip_address_packing]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/RangeTable.php (lines 25-37 define 4-byte `V4` and 16-byte `V6` shard partitioning) and https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpAddress.php (lines 23-35 pack IPv4, IPv6, and folded IPv4-mapped addresses).
- **[network_database_unit_test_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Network/NetworkDatabaseTest.php (lines 84-169 pin IPv4, IPv6, VPN, hosting, private-range, and `STATE_PARTIAL` staleness behavior when 14-day range datasets expire before the 1-year hosting list).
- **[cache_waterfall_benchmark_artifacts]**: /tmp/artifacts/network-database-cache-waterfall-bench.php and /tmp/artifacts/network-database-cache-waterfall-results.json (measure 7 sequential `CrawlerCache::get()` reads taking 0.75-0.77 ms at 0.10 ms RTT and 2.52-2.53 ms at 0.35 ms RTT, plus 400 shard misses across 400 warm shard lookups).

---

## 3. Cut cache waterfalls in checks of email domains

**Priority:** P2 | **Problem:** Checks of email domains trigger cache waterfalls

### 1. Goal and root cause

-   Root cause: On synchronous requests ([docs for email checks](https://github.com/JW-1980/device-id/blob/HEAD/README.md), `README.md:L694-L700`), `DomainLists::lookup()` (`src/Email/DomainLists.php:L133-L172`) reads 3 manifests sequentially without short-circuiting `disposable_mx` and clears `$this->buckets` at 16 entries (`src/Email/DomainLists.php:L310-L323`). `EmailAssessor::assess()` (`src/Email/EmailAssessor.php:L44`) also calls unmemoized `DomainMailCheck::peek()` (`src/Email/DomainMailCheck.php:L57-L73`) on excluded domains, causing 8-14 sequential `CrawlerCache::get()` reads per cold request (`/tmp/artifacts/email-domain-cache-waterfall-results.json`).
-   Goal: Cut cold-request cache reads from 8-14 gets to 2-12 gets across 2-to-5-label domains and eliminate repeat reads on warm workers. Preserve identical `DomainFacts` states and `EmailAssessment` outputs across all valid, stale, and invalid inputs.

### 2. Proposed changes

1.  Consolidate manifests and bucket indexes in `src/Email/DomainLists.php`
    -   Record populated bucket IDs per category in each feed manifest inside `DomainLists::store()` (`src/Email/DomainLists.php:L240-L276`).
    -   Merge updated and existing per-feed manifests into `device-id:domains:manifests` at the end of `DomainLists::store()` (`src/Email/DomainLists.php:L272-L274`).
    -   Update `DomainLists::manifest()` (`src/Email/DomainLists.php:L286-L305`) to read `device-id:domains:manifests` once per 60 seconds and fall back to per-feed manifests.
    -   Clear cached manifest entries in `DomainLists::refresh()` (`src/Email/DomainLists.php:L99-L103`) after storing a refreshed feed.
2.  Short-circuit feeds and cache sets in `src/Email/DomainLists.php`
    -   Skip category lookups in `DomainLists::lookup()` (`src/Email/DomainLists.php:L153-L158`) when `$answers[$category]` is already `true` after checking manifest freshness.
    -   Return `false` in `DomainLists::listed()` (`src/Email/DomainLists.php:L310-L323`) without reading the cache when the manifest index omits that bucket.
    -   Store cached buckets as `array<string, true>` maps for `isset()` checks and evict the oldest entry past 128.
3.  Guard and memoize checks in `src/Email/EmailAssessor.php` and `src/Email/DomainMailCheck.php`
    -   Call `DomainMailCheck::peek()` in `EmailAssessor::assess()` (`src/Email/EmailAssessor.php:L39-L48`) only when `DomainMailCheck::shouldCheck($facts)` returns `true`.
    -   Memoize `DomainMailCheck::peek()` (`src/Email/DomainMailCheck.php:L67-L73`) for 60 seconds in a 256-entry LRU map.
    -   Invalidate the memoized domain entry in `DomainMailCheck::refresh()` (`src/Email/DomainMailCheck.php:L80-L124`) whenever `CrawlerCache::put()` writes a new status.
4.  Add regression tests for cache reads in `tests/Unit/Email/EmailModuleTest.php`
    -   Assert cold and warm `CrawlerCache::get()` counts, disposable short-circuiting, 128-bucket LRU retention, skipped mail checks, and fallback on legacy manifests (`tests/Unit/Email/EmailModuleTest.php:L141-L429`).

### 3. Blast radius and edge cases

-   Blast radius: This change modifies only `src/Email/DomainLists.php`, `src/Email/EmailAssessor.php`, `src/Email/DomainMailCheck.php`, and `tests/Unit/Email/EmailModuleTest.php`. Public signatures, `CrawlerCache` methods (`src/Crawlers/CrawlerCache.php:L14-L34`), `DomainFacts` states (`src/Email/DomainFacts.php:L12-L35`), and `EmailAssessment` outputs (`src/Email/EmailAssessment.php:L57-L101`) remain unchanged.
-   Edge cases: When pre-upgrade caches lack `device-id:domains:manifests` or `buckets` metadata, `DomainLists` falls back to per-feed manifest and bucket reads. Reload memoized manifests and mail statuses when `$now < $loaded` or `$now - $loaded > 60` to support rewound test clocks (`tests/Unit/Email/EmailModuleTest.php:L214-L224`).

### Evidence Sources

- **[readme_request_path_assess]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md (L694-L700): Documents EmailAssessor::assess() as the synchronous cache-only check on user requests.
- **[domain_lists_lookup_waterfall]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainLists.php (L133-L172): DomainLists::lookup() reads all enabled feed manifests sequentially and evaluates disposable_mx even after disposable_email_domains returns true.
- **[domain_lists_store_and_bucket_cache]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainLists.php (L240-L338): DomainLists::store() writes only non-empty buckets, while DomainLists::listed() scans buckets with in_array() and resets $this->buckets to [] at 16 entries.
- **[email_assessor_unconditional_peek]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/EmailAssessor.php (L23-L65): EmailAssessor::assess() calls DomainMailCheck::peek() unconditionally at L44, whereas EmailAssessor::checkDomain() guards refresh() with DomainMailCheck::shouldCheck().
- **[domain_mail_check_policy_and_peek]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainMailCheck.php (L57-L124): DomainMailCheck::shouldCheck() excludes free, disposable, and forwarding domains, while peek() queries CrawlerCache::get() without in-memory memoization.
- **[domain_facts_and_assessment_contracts]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Email/DomainFacts.php (L12-L35) and https://github.com/JW-1980/device-id/blob/HEAD/src/Email/EmailAssessment.php (L57-L101): Define DomainFacts state constants and EmailAssessment feature, reason, and training-bucket outputs.
- **[crawler_cache_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/CrawlerCache.php (L14-L34): Defines single-key get(), put(), add(), and forget() methods storing plain scalar arrays.
- **[email_module_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Email/EmailModuleTest.php (L141-L429): Verifies DomainFacts staleness, rewound clocks, disposable parent-domain matching, and DomainMailCheck two-strike confirmation.
- **[cache_waterfall_benchmark]**: /tmp/artifacts/email-domain-cache-waterfall-bench.php and /tmp/artifacts/email-domain-cache-waterfall-results.json: Measures 8-14 sequential CrawlerCache::get() calls per cold request (0.88-5.25 ms median across Redis RTTs) and a 100% warm bucket-cache miss rate across 8 cycling domains.

---

## 4. Shard IP reputation feeds behind memoized manifests

**Priority:** P2 | **Problem:** Lookups for IP reputation fetch full CIDR lists

### 1. Goal and root cause

-   Root cause: `IpReputation::refresh()` writes `fetched_at` and all raw CIDR strings into one entry at `src/Reputation/IpReputation.php:L83`, and `setFor()` reads it on every `lookup()` at `src/Reputation/IpReputation.php:L172-L186`. Warm workers decode up to 256.94 KB per call, and cold PHP-FPM requests rebuild `PrefixSet` at `src/Reputation/PrefixSet.php:L21-L29`, breaking the 0.1 ms budget in `README.md:L662-L666`.
-   Goal: Store each feed as a `:manifest` and versioned `RangeTable` shards so both persistent workers and PHP-FPM lookups stay under 0.1 ms. Sandbox benchmarks across five feeds cut median latency from 1.89 ms to 0.011 ms warm and from 22.92 ms to 0.049 ms in PHP-FPM.

### 2. Proposed changes

1.  Compile feeds into versioned `RangeTable` shards in `src/Reputation/IpReputation.php`
    -   Convert parsed CIDRs in `refresh()` at `src/Reputation/IpReputation.php:L77-L85` into sorted, merged ranges per family using `IpAddress::parseCidr()` from `src/Crawlers/IpAddress.php:L51-L90`.
    -   Pack narrow ranges with `RangeTable::add()` from `src/Network/RangeTable.php:L66-L90`, write base64 shards to `device-id:reputation:<key>:<now>:<shard>` first, and write `device-id:reputation:<key>:manifest` last.
    -   Store rare prefixes shorter than IPv4 `/4` or IPv6 `/8` in the manifest `wide` list to cap shard counts.
2.  Memoize manifests and match single shards in `src/Reputation/IpReputation.php`
    -   Add `manifest()` following `src/Network/NetworkDatabase.php:L450-L469` to memoize `:manifest` for 60 seconds via `currentTime()` while checking `maxAgeSeconds` on every `lookup()`.
    -   Bypass manifest memoization in `refreshStale()` at `src/Reputation/IpReputation.php:L109-L123` to check `freshSeconds`, and clear memoized state in `refresh()`.
    -   Pack the target IP once in `lookup()` and probe one `RangeTable::find()` shard with a bounded 32-shard cache.
3.  Preserve legacy cache fallback in `src/Reputation/IpReputation.php`
    -   Read legacy `device-id:reputation:<key>` when `:manifest` is absent and cache a fallback `PrefixSet` until the next `refresh()` writes shards.
4.  Expand unit and cache-read tests in `tests/Unit/ReputationTest.php`
    -   Test overlapping and cross-shard CIDRs, invalid IPs, IPv4-mapped addresses, and legacy cache fallback in `tests/Unit/ReputationTest.php:L105-L247`.
    -   Assert zero cache reads on warm lookups, atomic manifest writes, and exact `maxAgeSeconds` expiry via the injected clock.

### 3. Blast radius and edge cases

-   Blast radius: Public signatures on `IpReputation`, `PrefixSet`, and `ReputationResult` stay unchanged for all host callers and `NetworkFacts::withReputation()`. Behavior for `freshSeconds`, `maxAgeSeconds`, `minimumRefreshSeconds`, `acceptUnverified`, and stale-while-failing matches `src/Reputation/IpReputation.php:L41-L191`.
-   Edge cases: Unpack invalid IPs to `null` so `lookup()` skips shard reads while still reporting `ok`, `partial`, or `unavailable` from feed manifests. Interrupted refreshes leave the previous `:manifest` active, and superseded shard keys expire after `maxAgeSeconds * 4`.

### Evidence Sources

- **[readme_per_request_lookup_budget]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L662-L666 documents per-request IpReputation::lookup() alongside NetworkDatabase::lookup() with an expected 0.1 ms cache-read budget.
- **[ip_reputation_monolithic_cache_read]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/IpReputation.php#L83 and https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/IpReputation.php#L172-L186 store fetched_at with raw prefixes and call CrawlerCache::get() on every lookup().
- **[prefix_set_cidr_rebuild_cost]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Reputation/PrefixSet.php#L21-L29 parses and masks every CIDR string on cold PHP-FPM requests via https://github.com/JW-1980/device-id/blob/HEAD/src/Crawlers/IpAddress.php#L51-L90.
- **[network_database_manifest_and_sharding]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Network/NetworkDatabase.php#L430-L494 and https://github.com/JW-1980/device-id/blob/HEAD/src/Network/RangeTable.php#L66-L124 write versioned binary shards before :manifest and memoize manifests for 60 seconds.
- **[reputation_unit_test_contracts]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ReputationTest.php#L105-L247 pins freshness, maxAgeSeconds expiry, minimumRefreshSeconds, licence gating, and clock injection for IpReputation.
- **[reputation_cache_overfetch_benchmark]**: /tmp/artifacts/ip-reputation-monolithic-cache-overfetch-bench.php and /tmp/artifacts/ip-reputation-monolithic-cache-overfetch-results.json record 21.41 to 256.94 KB decoded per lookup, taking up to 1.85 ms warm and 22.67 ms in PHP-FPM.

---

## 5. Defer and reuse matcher policy across candidates

**Priority:** P2 | **Problem:** Device matcher reads policy config per candidate

### 1. Goal and root cause

-   Root cause: `DeviceMatcher::match()` calls `MatcherPolicy::current()` at `src/Matching/DeviceMatcher.php:L92` before `exact()` returns, and `DeviceMatcher::comparisons()` calls `MatcherPolicy::current()` again per candidate at `src/Matching/DeviceMatcher.php:L302`. Because `Config::raw()` runs `Config::resolveWith()` live at `src/Support/Config.php:L127-L131` (`README.md:L450-L458`) and `LearnedMatcher::comparisons()` calls `comparisons()` at `src/Matching/LearnedMatcher.php:L80`, one match executes up to 2,002 policy reads.
-   Goal: Reuse one `MatcherPolicy` instance across candidate and learned scoring while skipping policy reads on exact or empty matches. This change cuts `Config::resolveWith()` reads per match from up to 2,003 to at most 2 while preserving every public signature.

### 2. Proposed changes

1.  Defer policy resolution in `src/Matching/DeviceMatcher.php`
    -   Remove the eager `MatcherPolicy::current()` and `effectiveWeights()` calls before `exact()` at `src/Matching/DeviceMatcher.php:L92-L93`. Resolve `MatcherPolicy::current()` after `candidates()` at `src/Matching/DeviceMatcher.php:L129` only when `$candidates` is non-empty, and guard `$linkThreshold` at `src/Matching/DeviceMatcher.php:L168`.
2.  Pass an optional policy parameter through `DeviceMatcher` and `LearnedMatcher`
    -   Add `?MatcherPolicy $policy = null` to `score()` at `src/Matching/DeviceMatcher.php:L255` and `comparisons()` at `src/Matching/DeviceMatcher.php:L297`, and use `$policy ?? MatcherPolicy::current()` at `src/Matching/DeviceMatcher.php:L302`. Add `?MatcherPolicy $policy = null` to `posterior()` and `comparisons()` in `src/Matching/LearnedMatcher.php:L61-L81`, and pass `$policy` from `src/Matching/DeviceMatcher.php:L138` and `src/Matching/DeviceMatcher.php:L155`.
3.  Remove duplicate object allocation in `src/Matching/MatcherPolicy.php`
    -   Define `DEFAULT_WEIGHTS` on `MatcherPolicy` and replace `new self` at `src/Matching/MatcherPolicy.php:L48` so `current()` allocates one object instead of two.
4.  Add unit tests for policy reads in `tests/Unit/MatcherSurveyEvidenceTest.php`
    -   Use `Config::resolveWith()` to assert zero policy reads on exact hits, one read across candidates, and fallback reads in `score()`.

### 3. Blast radius and edge cases

-   Blast radius: Device matching in `src/Matching/DeviceMatcher.php:L85-L191` and shadow or active scoring in `src/Matching/LearnedMatcher.php:L61-L92` keep identical scores, posteriors, link thresholds, and vetoes. Direct callers of `score()` and `comparisons()` in `tools/capture/CaptureAnalysis.php:L290`, `tests/Unit/DeviceMatcherCrossEngineTest.php:L220`, `tests/Unit/MatcherSurveyEvidenceTest.php:L239`, and `tests/Unit/LearnedMatcherTest.php:L309` require no changes because `$policy` is optional.
-   Edge cases: When `$policy` is `null` in `DeviceMatcher::comparisons()`, the method calls `MatcherPolicy::current()` so live updates to config in `tests/Unit/MatcherSurveyEvidenceTest.php:L255-L261` apply immediately. When `candidates()` returns an empty list at `src/Matching/DeviceMatcher.php:L129`, `$policy` stays `null` and `match()` skips `MatcherPolicy::current()` while returning `MatchResult::METHOD_NEW`.

### Evidence Sources

- **[device_matcher_eager_policy_and_loop]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L85-L191 - DeviceMatcher::match() resolves MatcherPolicy::current() at L92 before exact() returns at L113, scores candidates in a loop at L137-L147, calls LearnedMatcher::posterior() at L155, and computes linkThreshold at L168.
- **[device_matcher_score_and_comparisons]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/DeviceMatcher.php#L255-L305 - DeviceMatcher::score() calls comparisons() at L260, and comparisons() calls MatcherPolicy::current() per candidate at L302.
- **[matcher_policy_current_allocation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/MatcherPolicy.php#L45-L64 - MatcherPolicy::current() reads Config::array('fingerprint.matcher_policy') at L47, allocates a default MatcherPolicy at L48, and allocates a second instance at L59.
- **[learned_matcher_comparisons_forwarding]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Matching/LearnedMatcher.php#L61-L92 - LearnedMatcher::posterior() calls LearnedMatcher::comparisons() at L68, which calls DeviceMatcher::comparisons() at L80.
- **[config_live_resolver_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Config.php#L46-L58 - Config::raw() at L127-L131 invokes Config::resolveWith() directly on every read with no caching.
- **[readme_host_resolver_read_budget]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L450-L458 - Documents that FingerprintServiceProvider registers Config::resolveWith() for live reads guarded by FingerprintSettingsReadBudgetTest.
- **[external_callers_score_and_comparisons]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/capture/CaptureAnalysis.php#L290, https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/DeviceMatcherCrossEngineTest.php#L220, https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/MatcherSurveyEvidenceTest.php#L239-L261, and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/LearnedMatcherTest.php#L309 - External callers invoke DeviceMatcher::score() and LearnedMatcher::comparisons() directly without a policy argument.
- **[candidate_policy_waterfall_benchmark]**: /tmp/artifacts/device-matcher-candidate-policy-waterfall-bench.php and /tmp/artifacts/device-matcher-candidate-policy-waterfall-results.json - Baseline benchmark measuring 2 to 2,003 Config::resolveWith() calls and 563.2 ms median latency at 2,000 candidates (250 us store), reduced to 1 to 2 calls and 38.7 ms in sandbox verification.

---

## 6. Extract device components once and project trust views

**Priority:** P2 | **Problem:** Key derivation recomputes device components and secrets

### 1. Context and objectives

-   Problem statement: `DeviceKeyDeriver::keys()` (`src/Keys/DeviceKeyDeriver.php:L148-L170`) evaluates all 22 `DeviceComponents` fields twice per visit (`src/Keys/DeviceComponents.php:L161-L199` and `src/Keys/DeviceKeyDeriver.php:L242`). This duplicate work runs up to 60 redundant HMACs in 750.64 microseconds and triggers 6 live `Config::raw()` reads (`src/Support/Config.php:L127-L146` and `README.md:L450-L458`). `DeviceComponents::fromClaims()` also hashes untrusted font pairs (`src/Keys/DeviceComponents.php:L854-L871`) before `src/Keys/DeviceComponents.php:L194-L196` sets them to `null`.
-   Business goal: Cut ingest latency and live configuration reads per fingerprinted visit while keeping every derived key and component hash identical.
-   Hypothesis: Single-pass extraction and secret reuse remove all duplicate HMACs and cut 50-font `DeviceKeyDeriver::keys()` latency from 761.86 to 505.77 microseconds (1.51x speedup).
-   Success metrics:
    -   `DeviceKeyDeriver::keys()` reads `fingerprint.device_key_secret` from `Config::raw()` once per call instead of 6 times (`src/Keys/DeviceKeyDeriver.php:L115-L126`).
    -   `DeviceKeyDeriver::keys()` runs 59 HMACs instead of 119 on 50-font honest claims, and 3 instead of 63 under Brave shields.
    -   Mean `DeviceKeyDeriver::keys()` latency across 22 golden fixtures drops from 273.43 to 198.16 microseconds (1.38x speedup).
    -   Median `DeviceKeyDeriver::keys()` latency on 50-font Brave shields claims drops from 527.98 to 271.56 microseconds (1.94x speedup).

### 2. User scenarios

-   Scenario: Host application ingests an honest or client-flagged visit.
    -   User intent: A visitor loads a protected page while the host application scores the visit and correlates hardware.
    -   Desired experience: The engine derives browser keys, hardware keys, trusted components, and hardware correlation handles in one pass.
-   Scenario: Host application ingests a visit from a privacy-protected browser.
    -   User intent: A visitor browses with Firefox fingerprint resistance, Tor Browser, or Brave shields enabled.
    -   Desired experience: The engine verifies engine protection gates once and skips untrusted component hashing and hardware correlation.

### 3. Functional requirements

-   Requirement 1: The system resolves the scoped secret and salt version once per request and reuses both across all key calculations.
-   Requirement 2: The system evaluates browser engine evidence and protection rules once per request across trust checks and hardware correlation.
-   Requirement 3: The system skips extracting and hashing any device signal that neither trusted output nor hardware correlation requires.
-   Requirement 4: The system extracts required signals in one pass, correlates hardware from high-entropy signals, and clears untrusted entries before returning.
-   Requirement 5: The system evaluates only the six high-entropy correlation signals during standalone hardware correlation requests.

### 4. Constraints and guardrails

-   Preserve all public method signatures and return types on `DeviceKeyDeriver` (`src/Keys/DeviceKeyDeriver.php:L115-L259`), `DeviceComponents` (`src/Keys/DeviceComponents.php:L146-L641`), and `DeviceKeys` (`src/Keys/DeviceKeys.php:L29-L45`).
-   Preserve the exact 22-key insertion order of `DeviceComponents::fromClaims()` (`src/Keys/DeviceComponents.php:L169-L192`) so `json_encode($keys->components)` matches `components_sha256` in `tools/golden-check.php:L211`.
-   Keep `DeviceKeyDeriver::hardwareIdentity()` invariant to client-reported noise flags as documented in `README.md:L111-L119` and `src/Keys/DeviceKeyDeriver.php:L214-L229`.
-   Keep `DeviceKeyDeriver` and `DeviceComponents` stateless across calls and add no new public classes or cross-request caches.
-   Changes to `DeviceKeyDeriver::stabilise()` (`src/Keys/DeviceKeyDeriver.php:L259-L336`) and `Config::raw()` (`src/Support/Config.php:L127-L146`) are out of scope.

### 5. Acceptance criteria

-   `php tools/golden-check.php` (`tools/golden-check.php:L189-L214`) passes all 22 fixtures and both self-checks without changing recorded constants (`tools/golden-check.php:L354-L707`).
-   All 8 `DeviceKeys` fields (`src/Keys/DeviceKeys.php:L35-L44`) match baseline outputs bit-for-bit across all 22 golden fixtures.
-   Unit tests in `tests/Unit/DeviceComponentsTest.php:L197-L304` and `tests/Unit/HardwareIdentityTest.php:L91-L170` pass for client-flag invariance and Brave shields handling.
-   One `DeviceKeyDeriver::keys()` call reads `fingerprint.device_key_secret` once, reads `transport_integrity.ja4_profiles` (`src/Rules/EnvironmentConsistency.php:L2852`) at most once, and runs zero duplicate HMACs.

### Evidence Sources

- **[deriver_keys_and_secret_calls]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L115-L251: keys(), derive(), saltVersion(), hardwareKey(), and hardwareIdentity() invoke secret() 6 times and DeviceComponents::fromClaims() twice per keys() call.
- **[components_eager_eval_before_nulling]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L161-L199: fromClaims() evaluates all 22 component fields in storage order before overwriting untrusted entries with null.
- **[components_font_pair_hmacs]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L854-L871: fonts() executes one HMAC-SHA256 per unique font width pair up to FONTS_MAX_LENGTH.
- **[components_trust_and_engine_gates]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceComponents.php#L248-L310: untrusted() evaluates EnvironmentConsistency::engineEvidence() and protectedBrave() to determine untrusted component names.
- **[environment_ja4_and_protection_gates]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L2790-L2910: engineEvidence(), ja4Family(), protectedGecko(), and protectedBrave() check engine marks and read transport_integrity.ja4_profiles.
- **[live_config_resolver_reads]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Config.php#L127-L146: Config::raw() invokes the registered live resolver on every read without caching.
- **[readme_hardware_identity_and_live_config]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L111-L119 and https://github.com/JW-1980/device-id/blob/HEAD/README.md#L450-L458: documents the 6-component HARDWARE_IDENTITY correlation contract and live per-read Config::resolveWith() in NutriCompare.
- **[device_keys_value_object]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeys.php#L29-L45: defines the 8 readonly fields returned by DeviceKeyDeriver::keys().
- **[golden_check_fixture_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/golden-check.php#L189-L214: pins derived keys, json_encode($keys->components) SHA-256 digests, and untrusted lists across all 22 golden fixtures.
- **[unit_tests_components_and_hardware_identity]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/DeviceComponentsTest.php#L197-L304 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/HardwareIdentityTest.php#L91-L170: verify soft components, client-flag invariance, and Brave shields behavior.
- **[baseline_and_option1_verification_benchmarks]**: /tmp/artifacts/device-key-deriver-duplicate-components-results.json and /tmp/solutions_verify/verification_results.json: verify 22/22 golden fixture bit-for-bit parity and measure 761.86 us to 505.77 us (1.51x) on 50-font claims and 527.98 us to 271.56 us (1.94x) under Brave shields.

---

## 7. Quote safe ASCII map keys without JSON encoding

**Priority:** P2 | **Problem:** JSON encoding of map keys slows canonicalisation

### 1. Goal and root cause

-   Root cause: `Canonicaliser::canonicaliseMap()` in `src/Canonicaliser.php:L98-L109` copies stringified keys, sorts them, and calls `json_encode()` on every map key. `DeviceKeyDeriver::keys()` in `src/Keys/DeviceKeyDeriver.php:L148-L251` and `Canonicaliser::digest()` repeat this recursive map pass four times per scored visit.
-   Goal: Sort map copies in place with `ksort()` and quote safe ASCII keys directly in `src/Canonicaliser.php:L98-L109`. This change preserves exact canonical strings and cuts `Canonicaliser::claims()` latency by 22.6% across browser captures.

### 2. Proposed changes

1.  Sort map copies in place in `src/Canonicaliser.php`
    -   Replace `array_map()` and `sort()` in `src/Canonicaliser.php:L100-L101` with `ksort($value, SORT_STRING)` on `$value`. Iterate `$value` as `$key => $item` to skip extra key allocations and hash lookups.
2.  Add a safe ASCII fast path for map keys in `src/Canonicaliser.php`
    -   Add `SAFE_KEY_ASCII` (`/\A[\x20\x21\x23-\x2e\x30-\x5b\x5d-\x7e]*\z/`) in `src/Canonicaliser.php:L43-L45` and quote matching keys directly in `src/Canonicaliser.php:L103-L107`. Fall back to `is_int($key) ? '"'.$key.'"' : json_encode($key, JSON_THROW_ON_ERROR)` when any key needs escaping.
3.  Add unit and golden regression checks in `tests/Unit/CanonicaliserTest.php`
    -   Test escaped characters, invalid UTF-8, mixed numeric keys, caller array immutability, and all 22 fixtures in `tools/golden-check.php:L208-L214`.

### 3. Blast radius and edge cases

-   Blast radius: `Canonicaliser::digest()` in `src/Canonicaliser.php:L153-L156`, key derivation in `src/Keys/DeviceKeyDeriver.php:L148-L251`, and envelopes from `src/Envelope/ClientClaimsEnvelope.php:L114` keep identical outputs. Client debugging digests in `resources/js/collector/canonical.ts:L135-L140` run independently and need no changes.
-   Edge cases: PHP `json_encode()` escapes `'/'` as `'\/'` without `JSON_UNESCAPED_SLASHES` and throws `JsonException` on invalid UTF-8, so `SAFE_KEY_ASCII` excludes `'/'` and bytes above `0x7E`. PHP also casts integer-like string keys to `int`, so the fallback branch quotes `int` keys and `\z` rejects trailing newlines.

### Evidence Sources

- **[canonicaliser_map_serialisation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Canonicaliser.php#L98-L109 - Canonicaliser::canonicaliseMap() copies stringified keys with array_map(), sorts them with SORT_STRING, and calls json_encode() per key.
- **[canonicaliser_digest_entry]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Canonicaliser.php#L143-L156 - Canonicaliser::claims() and Canonicaliser::digest() serialise and SHA-256 hash full claim sets on the server.
- **[device_key_deriver_callers]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Keys/DeviceKeyDeriver.php#L148-L251 - DeviceKeyDeriver::keys() invokes derive(), hardwareKey(), and hardwareIdentity(), which each call Canonicaliser::canonicalise().
- **[envelope_leaf_bound]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Envelope/ClientClaimsEnvelope.php#L114-L169 - ClientClaimsEnvelope::parse() bounds incoming claim trees to fingerprint.max_claim_leaves (1,000 leaves by default).
- **[collector_canonical_independence]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/canonical.ts#L135-L189 - The browser collector computes an unkeyed client debugging digest independently from server-side PHP canonicalisation.
- **[golden_check_pinned_digests]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/golden-check.php#L208-L214 - Golden check pins Canonicaliser::digest(), browserKey, hardwareKey, and device_key across 22 fixture claim sets.

---

## 8. Cache verified models and check age dynamically

**Priority:** P2 | **Problem:** Model scorer bypasses cache with explicit timestamps

### 1. Goal and root cause

-   Root cause: `ModelScorer::fromConfig` checks `$now !== null` at `src/Scoring/ModelScorer.php:L103` and bypasses `self::$loaded` on every timestamped call. Each reload in `src/Model/ModelSpec.php:L49-L84` reads the file and runs `ModelSpec::hash` at `src/Model/ModelSpec.php:L149-L182`, while `null` timestamps freeze staleness.
-   Goal: Cache verified `ModelSpec` payloads by path and `mtime` so `ModelScorer::fromConfig` checks model age per call within the `README.md:L662-L667` budget. Prototype benchmarks on the 78.3 KB model cut mean timestamped latency from 4.86 ms to 0.0045 ms and detect staleness in `README.md:L450-L458` workers.

### 2. Proposed changes

1.  Extract age checking into `ModelSpec::evaluateAge` in `src/Model/ModelSpec.php`
    -   Move the staleness check at `src/Model/ModelSpec.php:L136-L141` into a static helper on `ModelSpec` using `$model->trainedAt` from `src/Model/LogisticModel.php:L33`.
    -   Call `ModelSpec::evaluateAge` from `ModelSpec::fromArray` so `ModelSpec::load`, `ModelSpec::fromJson`, and `ModelSpec::fromArray` return identical `ok`, `stale`, and `corrupt` results.
2.  Cache verified models by path and `mtime` in `src/Scoring/ModelScorer.php`
    -   Update `ModelScorer::fromConfig` at `src/Scoring/ModelScorer.php:L99-L107` to key `self::$loaded` by `$path` and reload only when `@filemtime($path)` changes.
    -   Store clock-independent `LogisticModel` entries or terminal `absent`, `corrupt`, and `incompatible` results, and run `ModelSpec::evaluateAge` with `$now` on each call.
    -   Keep `ModelScorer::forgetLoadedModels` at `src/Scoring/ModelScorer.php:L119-L122` clearing `self::$loaded` to reset cached entries.
3.  Add regression tests for caching and staleness in `tests/Unit/Model/ModelScorerTest.php`
    -   Test repeated timestamped calls, dynamic expiration when `$now` is `null`, cache isolation after stale timestamps, live `max_age_days` updates, and `ModelScorer::forgetLoadedModels`.

### 3. Blast radius and edge cases

-   Blast radius: `ModelScorer::fromConfig` in `src/Scoring/ModelScorer.php:L88-L117` and `ModelSpec` in `src/Model/ModelSpec.php:L79-L142` change internally while keeping public signatures and `ModelOpinion` outputs identical. Existing tests in `tests/Unit/Model/ModelScorerTest.php:L250-L296`, `tests/Unit/Model/ModelSpecTest.php:L29-L118`, and `tests/Unit/SingleRootCauseInvariantTest.php:L289-L290` keep their exact behavior across all modes.
-   Edge cases: Missing, unreadable, corrupt, or incompatible files cache `null` models at `src/Model/ModelSpec.php:L51-L121` and reload automatically when `@filemtime($path)` changes. Live updates to `fingerprint.model.max_age_days` at `src/Scoring/ModelScorer.php:L100` apply immediately on the next call without reloading the file.

### Evidence Sources

- **[model_scorer_clock_cache_bypass]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L88-L117 - ModelScorer::fromConfig() bypasses self::$loaded whenever $now !== null and caches clock-dependent load results under $path.'|'.$maxAge.
- **[model_scorer_cache_reset]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ModelScorer.php#L119-L122 - ModelScorer::forgetLoadedModels() clears self::$loaded between test runs and configuration resets.
- **[model_spec_load_and_validation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/ModelSpec.php#L49-L142 - ModelSpec::load(), fromJson(), and fromArray() verify the sha256 seal, validate schema and features, hydrate LogisticModel, and check maxAgeDays against trained_at.
- **[model_spec_canonical_hash]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/ModelSpec.php#L149-L182 - ModelSpec::hash() and canonical() recursively re-encode and re-decode nested JSON nodes on every uncached model load.
- **[logistic_model_trained_at]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/LogisticModel.php#L24-L35 - LogisticModel stores the parsed integer trainedAt timestamp used for per-call staleness evaluation.
- **[readme_request_budget_and_workers]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L450-L458 - README.md documents live configuration inside long-lived Octane and queue workers alongside the ~0.1 ms per-request scoring path at lines 662-667 and 758-763.
- **[model_scorer_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Model/ModelScorerTest.php#L250-L296 - ModelScorerTest verifies fallback behavior for absent, stale, and corrupt models and calls ModelScorer::fromConfig() with explicit timestamps.
- **[model_spec_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Model/ModelSpecTest.php#L29-L118 - ModelSpecTest pins ok, absent, corrupt, incompatible, and stale states for ModelSpec.
- **[single_root_cause_invariant_test]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/SingleRootCauseInvariantTest.php#L289-L290 - SingleRootCauseInvariantTest invokes ModelScorer::fromConfig() with an explicit timestamp in bounded mode.
- **[model_scorer_clock_bypass_benchmark]**: /tmp/artifacts/model-scorer-clock-cache-bypass-bench.php and /tmp/artifacts/model-scorer-clock-cache-bypass-results.json - Baseline benchmark measuring 4.86 ms mean latency and 78.3 KB disk reads per timestamped ModelScorer::fromConfig() call versus 0.0044 ms cached.

---

## 9. Reuse live findings and batch shadow probes

**Priority:** P2 | **Problem:** Comparison of shadow weights repeats rule scans

### 1. Goal and root cause

-   Root cause: `ShadowWeights::compare()` runs `EnvironmentConsistency::contradictionsWith()` (`src/Scoring/ShadowWeights.php:L54`) and then calls `ShadowWeights::firesAtAll()` (`src/Scoring/ShadowWeights.php:L76`) for every silent shadow rule. Each `firesAtAll()` call (`src/Scoring/ShadowWeights.php:L97-L106`) invokes `ruleCodes()` (`src/Rules/EnvironmentConsistency.php:L528-L531`) and `contradictionsWith()` (`src/Rules/EnvironmentConsistency.php:L579-L620`), rebuilding 85 closures (`src/Rules/EnvironmentConsistency.php:L627-L2608`) and clearing `$effectiveMemo` (`src/Rules/EnvironmentConsistency.php:L616`).
-   Goal: Reuse `$live->disagreements` for active rules and evaluate live-silenced shadow rules in at most one `EnvironmentConsistency::contradictionsWith()` pass. Across three browser fixtures at 20 silent shadow rules, benchmark latency drops from 1.94 ms (3,570 closures) to 0.012 ms (0 closures).

### 2. Proposed changes

1.  Cache rule codes in `src/Rules/EnvironmentConsistency.php`
    -   Store the static list of 85 rule codes in a private static property inside `EnvironmentConsistency::ruleCodes()` (`src/Rules/EnvironmentConsistency.php:L528-L531`). Return the cached list on subsequent calls without calling `EnvironmentConsistency::rules()` (`src/Rules/EnvironmentConsistency.php:L627-L2608`) or allocating 85 closures.
2.  Reuse live disagreements in `src/Scoring/ShadowWeights.php`
    -   Read `EnvironmentConsistency::weights()` (`src/Rules/EnvironmentConsistency.php:L508-L521`) once in `ShadowWeights::compare()` (`src/Scoring/ShadowWeights.php:L44-L90`) and re-weight `$live->disagreements` directly. Keep entries with positive shadow weights or code `model_adjustment` (`src/Scoring/ShadowWeights.php:L58`), and delete `ShadowWeights::firesAtAll()` (`src/Scoring/ShadowWeights.php:L97-L106`).
3.  Probe silenced shadow rules once in `src/Scoring/ShadowWeights.php`
    -   Probe shadow codes in `ruleCodes()` with live weight `<= 0` once, or include active rules when `$live->isAllowed()` (`src/Support/Verdict.php:L120-L123`) clears disagreements. Record matched probe codes for `fired` flags and append only positive-weight shadow hits to `$disagreements`.
4.  Add unit and regression tests in `tests/Unit/ShadowWeightsTest.php`
    -   Test silent multi-rule sets, zero-weight live and shadow rules, `transport_*` findings (`src/Scoring/VerdictScorer.php:L228-L244`), `model_adjustment`, and single-pass call counts in `tests/Unit/ShadowWeightsTest.php:L68-L155`.

### 3. Blast radius and edge cases

-   Blast radius: Only `ShadowWeights::compare()` (`src/Scoring/ShadowWeights.php:L44-L90`, documented in `README.md:L723`) and `EnvironmentConsistency::ruleCodes()` (`src/Rules/EnvironmentConsistency.php:L528-L531`) change. Public method signatures, `ShadowComparison` fields (`src/Scoring/ShadowComparison.php:L16-L48`), and `CheckRegistry::effectiveWeight()` group deduplication (`src/CheckRegistry.php:L259-L271`) stay unchanged.
-   Edge cases: Non-claim `transport_*` codes (`src/Scoring/VerdictScorer.php:L228-L244`) skip `ruleCodes()` probes and read `fired` from `$live->disagreements`, including weight-0 `transport_agent_self_identified`. Rules with both live weight `0` and shadow weight `0` still run in the single probe batch, preserving `fired` without adding shadow weight. Allowed verdicts from `Verdict::withAllowance()` (`src/Support/Verdict.php:L106-L118`) with cleared disagreements evaluate active and zero-weight shadow rules together in one `contradictionsWith()` call.

### Evidence Sources

- **[shadow_weights_compare_and_fires_at_all]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ShadowWeights.php#L44-L106 - ShadowWeights::compare() evaluates contradictionsWith() once and invokes ShadowWeights::firesAtAll() per non-firing shadow rule
- **[shadow_weights_contract_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/ShadowWeights.php#L21-L30 - ShadowWeights class contract specifying silenced weight-0 rules and carryover of untargeted live disagreements, transport findings, and model_adjustment
- **[environment_consistency_rule_codes_and_contradictions]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L508-L620 - EnvironmentConsistency::weights(), ruleCodes(), and contradictionsWith() rebuild rule closures and reset $effectiveMemo after each call
- **[environment_consistency_rules_and_integrity_memo]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Rules/EnvironmentConsistency.php#L627-L2608 - EnvironmentConsistency::rules() allocates 85 rule closures per invocation while effectiveFindings() at L3069-L3079 recomputes IntegrityFindings::effective() when $effectiveMemo is null
- **[verdict_scorer_live_and_transport_disagreements]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Scoring/VerdictScorer.php#L78-L130 - VerdictScorer::score() and transportDisagreements() at L228-L244 populate live claim contradictions and transport_* findings including weight-0 entries
- **[verdict_allowance_clearing]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Support/Verdict.php#L106-L123 - Verdict::withAllowance() and Verdict::isAllowed() clear disagreements when keepAnalysis is false
- **[check_registry_effective_weight]**: https://github.com/JW-1980/device-id/blob/HEAD/src/CheckRegistry.php#L259-L271 - CheckRegistry::effectiveWeight() deduplicates correlated findings by taking the maximum weight per evidence group
- **[readme_shadow_weights_usage]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L723 - Documentation instructing host applications to call ShadowWeights::compare() alongside live verdicts when fingerprint.constraint_weights_shadow is configured
- **[shadow_weights_unit_tests]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/ShadowWeightsTest.php#L57-L155 - Existing unit test suite verifying positive, zero, and live-silenced shadow weight comparisons

---

## 10. Overlap core probes with the challenge request

**Priority:** P2 | **Problem:** Browser collector stalls core probes behind challenge request

### 1. Context and objectives

-   Problem statement: In `resources/js/collector/index.ts:L588-L613`, `collectAndSendDetailed` awaits `requestChallenge` before it runs mandatory `CORE_PROBES` from `resources/js/collector/protocol.ts:L119-L131` or starts the worker at `resources/js/collector/index.ts:L193`. This network waterfall delays Tier-1 confirmation (`README.md:L198-L206`) by 15 to 33 ms (`resources/js/collector/value-probes.ts:L33-L37`) and stalls worker readiness (`tests/Fixtures/fingerprint/claims-chromium.json:L1`).
-   Business goal: Reduce latency of confirmation on sign-in and guest-vote flows while preserving probe policies and privacy rules.
-   Hypothesis: Overlapping core probes with `requestChallenge` cuts Tier-1 send latency by 6 to 10.4 ms and worker delay by 15.6 to 32.6 ms.
-   Success metrics:
    -   Post-challenge main-thread work before `sendClaims` drops by the runtime of mandatory core integrity and `TIER.ONE` probes.
    -   Dedicated worker startup begins right after `requestChallenge` resolves whenever the challenge policy keeps `workerScope` enabled.
    -   Zero toggleable probes execute before `challenge.disabledProbes` confirms that the operator policy enables them.
    -   All Vitest collector specs and PHP parity tests pass with identical canonical digests and envelope shapes.

### 2. User scenarios

-   Scenario: Visitor submits a guest vote or sign-in action that waits for Tier-1 confirmation
    -   User intent: Complete a vote or sign-in check quickly without extra browser wait time.
    -   Desired experience: The collector runs mandatory core probes during the challenge request and posts Tier-1 claims sooner after challenge arrival.
-   Scenario: Privacy-conscious visitor loads a protected page while an operator disables optional canvas or worker probes
    -   User intent: Browse without unwanted permission prompts on canvas reads or disabled background workers.
    -   Desired experience: The collector waits for the challenge policy before it touches any optional probe and skips every disabled probe.
-   Scenario: Challenge endpoint rejects the request or fails on the network
    -   User intent: Keep using the host page normally even when the fingerprint challenge fails.
    -   Desired experience: The collector discards pre-collected core results cleanly, stops input listeners, and sends no claims or decline report.

### 3. Functional requirements

-   Requirement 1: When a challenged collection starts, the collector must request a challenge and start mandatory core probes concurrently.
-   Requirement 2: During the challenge request, the collector must run only mandatory core checks and first-tier probes that no policy can disable.
-   Requirement 3: The collector must hold back all toggleable checks and worker startup until the challenge response delivers the active policy.
-   Requirement 4: Once the challenge response arrives, the collector must start the background worker immediately if the active policy allows it.
-   Requirement 5: The collector must then run only enabled toggleable checks and merge them with core results in the established order.
-   Requirement 6: If the challenge request fails, the collector must stop input listeners and discard pre-collected results without sending any payload.
-   Requirement 7: If collection fails unexpectedly after a valid challenge arrives, the collector must stop input listeners and send a decline report.

### 4. Constraints and guardrails

-   Toggleable probes outside `CORE_PROBES` (`resources/js/collector/protocol.ts:L119-L131` and `src/ProbeRegistry.php:L61-L128`), such as `canvasDual`, `canvasFill`, `canvasPattern`, `lieBattery`, and `workerScope`, must never run before `challenge.disabledProbes` arrives.
-   Canvas probes can trigger permission prompts under Firefox `resistFingerprinting` (`src/ProbeRegistry.php:L21-L24` and `resources/js/collector/integrity.ts:L422`), so speculative execution of toggleable probes is out of scope.
-   Merged integrity `findings` and `data` keys must keep the exact order in `resources/js/collector/integrity.ts:L1170-L1300` so digests in `resources/js/collector/index.ts:L141-L157` stay identical.
-   Direct callers of `collect` (`resources/js/collector/index.ts:L182-L220`) and `collectIntegrity` (`resources/js/collector/integrity.ts:L1150-L1301`) must keep their existing signatures, return shapes, and `BUDGET_MS` reporting (`resources/js/collector/index.ts:L96-L97`).
-   The collector must keep all guardrails in `resources/js/collector/index.ts:L58-L68`: no persistent DOM mutations, no `console` calls, no `eval`, and no uncaught rejections.
-   Changes to server endpoints, challenge storage, and host HTML templates are out of scope for this option.

### 5. Acceptance criteria

-   Calling `collectAndSendDetailed`, `collectAndSend`, `collectAndConfirm` (`resources/js/collector/index.ts:L575-L659`), or `initFingerprint` (`resources/js/collector/boot.ts:L82-L120`) starts all 10 `TIER.ONE` probes (`resources/js/collector/value-probes.ts:L3154-L3165`) and 4 mandatory integrity checks (`resources/js/collector/integrity.ts:L1155-L1166`) before `requestChallenge` settles.
-   Test spies on `canvasDual`, `canvasFill`, `canvasPattern`, `mathDual`, `domBlockers`, `automationMarks`, `lieBattery`, and `Worker` record zero calls before `requestChallenge` settles or when `challenge.disabledProbes` disables them (`resources/js/collector/__tests__/policy.spec.ts:L202-L216`).
-   When `challenge.disabledProbes` keeps `workerScope` enabled, `prestartWorkerScope` (`resources/js/collector/value-probes.ts:L1194-L1208`) spawns the worker before toggleable integrity checks and `digestOf` complete (`resources/js/collector/__tests__/workerScope.spec.ts:L353-L370`).
-   When `requestChallenge` returns `challenge: null`, `collectAndSendDetailed` returns `status: 'no-challenge'`, stops behavior listeners, spawns no worker, and posts nothing to `claimsUrl` (`resources/js/collector/__tests__/collector.spec.ts:L1322-L1334`).
-   When collection throws unexpectedly after `requestChallenge` returns a token, `collectAndSendDetailed` returns `status: 'collect-failed'` and posts a decline envelope (`resources/js/collector/__tests__/collector.spec.ts:L1356-L1372`).
-   Canonical `digest` values, `integrity.findings`, `integrity.data` keys, and envelope ordering (`resources/js/collector/__tests__/tier2AfterTier1.spec.ts:L109-L170`) match baseline outputs for identical browser states.

### Evidence Sources

- **[collector_waterfall_orchestration]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L575-L627 (collectAndSendDetailed awaits requestChallenge before calling collect and sendClaims)
- **[collector_sync_collect_worker_order]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L182-L220 (collect runs collectIntegrity and runTier before calling prestartWorkerScope at line 193)
- **[protocol_core_probes_policy]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/protocol.ts#L119-L152 (CORE_PROBES defines 15 mandatory probes and effectiveDisabled strips core names from disabledProbes)
- **[integrity_core_and_toggleable_probes]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/integrity.ts#L1137-L1301 (collectIntegrity runs 4 non-disableable checks alongside 7 operator-toggleable checks in fixed order)
- **[tier1_value_probes_and_worker_prestart]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1194-L1208 (prestartWorkerScope checks disabledProbes for workerScope, and lines 3154-3165 list all 10 core TIER.ONE probes)
- **[server_probe_registry_privacy_guardrail]**: https://github.com/JW-1980/device-id/blob/HEAD/src/ProbeRegistry.php#L21-L93 (documents why canvas probes under Firefox resistFingerprinting must remain operator-stoppable and marks TIER_ONE probes core)
- **[collector_decline_and_policy_specs]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/__tests__/collector.spec.ts#L1322-L1372 (verifies no-challenge and collect-failed decline contracts alongside policy.spec.ts#L202-L216)
- **[active_decision_entry_points_readme]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L198-L206 (documents collectAndSend, collectAndConfirm for guest votes, and initFingerprint)
- **[captured_browser_timings]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/fingerprint/claims-chromium.json#L1 (records captured browser integrity and workerScope timings)

---

## 11. Overlap async probe waits across idle slices

**Priority:** P2 | **Problem:** Deferred collector serializes asynchronous probes and idle waits

### 1. Context and objectives

-   Problem statement: `scheduleTier2Send` in `resources/js/collector/index.ts:L484-L488` and `startDeferred` in `resources/js/collector/index.ts:L293` chain two idle waits that add 416 ms on WebKit. Next, `runDeferred` in `resources/js/collector/value-probes.ts:L3437-L3490` awaits each asynchronous probe sequentially and stalls capture runs up to 2,079 ms in `tests/Fixtures/fingerprint/claims-firefox.json:L1`.
-   Business goal: Deliver complete Tier-2 and identity claim sets quickly across all browsers without main-thread long tasks or leaked timers.
-   Hypothesis: Single-hop idle entry, detached asynchronous waits, and concurrent queries in `storageProfile` and `fontFaces` cut Tier-2 latency in half and prevent 5,000 ms truncations.
-   Success metrics:
    -   `scheduleTier2Send` enters Slice 0 after one `nextIdle` wait and removes the 400 ms WebKit timer in `resources/js/collector/index.ts:L484-L488`.
    -   `storageProfile` in `resources/js/collector/value-probes.ts:L1701-L1720` leaves zero active 1,500 ms timers after settlement and halves wait time for storage queries.
    -   `collectForIdentity` in `resources/js/collector/index.ts:L359-L407` settles all 24 default-enabled deferred probes within the 5,000 ms cap under contended IPC.

### 2. User scenarios

-   Scenario: Visitor signs in on Safari or WebKit where the browser lacks native idle callbacks
    -   User intent: Submit the sign-in form smoothly while the page records full device claims in the background.
    -   Desired experience: The collector sends Tier-1 claims immediately, starts Tier-2 after one short yield, and posts full Tier-2 claims before navigation.
-   Scenario: Single-pass check runs under slow browser IPC or an empty list of speech voices
    -   User intent: Complete an identity check on a busy device without losing hardware or browser signals.
    -   Desired experience: Off-thread waits overlap with idle slices so the collector returns all enabled probes well before the 5,000 ms timeout.

### 3. Functional requirements

-   Requirement 1: The deferred scheduler must yield once before deferred integrity work instead of chaining two separate idle waits.
-   Requirement 2: The deferred loop must start each probe in an idle slice and detach asynchronous waits so later slices continue.
-   Requirement 3: Asynchronous probes that settle must record their results immediately so partial snapshots on timeout include every completed signal.
-   Requirement 4: The storage probe must run quota estimation and directory access concurrently and clear both timeout timers upon completion.
-   Requirement 5: The font probe must load the sentinel and all target families in one batch before checking honesty.
-   Requirement 6: The scheduler must finish all other synchronous and asynchronous probes before taking the final passive behavior snapshot.

### 4. Constraints and guardrails

-   Keep synchronous and stepped probes (`fontMetricsSteps` and `scriptsSteps` in `resources/js/collector/value-probes.ts:L1836-L1984`) strictly inside `IdleBudget` slices (`MIN_SLICE_REMAINING_MS` and `heavy` rules).
-   Wait for `fontsReady` in `resources/js/collector/value-probes.ts:L3322-L3341` before the first `needsFonts` probe and reset the slice budget afterward.
-   Run `late` audio probes (`audioRealtime`, `audioOffline`, and `audioHardware` in `resources/js/collector/value-probes.ts:L3190-L3213`) only after all earlier slices dispatch.
-   Execute `behavior` (`late: true` in `resources/js/collector/value-probes.ts:L3217`) last, after all in-flight asynchronous probes settle and right before `stopBehaviorCollection` in `resources/js/collector/index.ts:L459`.
-   Hold `acquireShared` in `resources/js/collector/index.ts:L291-L307` and `resources/js/collector/shared.ts:L103-L113` until every started probe settles so `releaseShared` keeps active WebGL, audio, and worker handles open.
-   Emit `UnitTrace` entries in `resources/js/collector/value-probes.ts:L3422-L3435` in monotonic slice order so `measureDeferred` in `resources/js/collector/index.ts:L738-L744` preserves slice attribution for Long Tasks.
-   Keep wire shapes of claims, `claimDigest` inputs in `resources/js/collector/index.ts:L141-L157`, and server policies in `src/ProbeRegistry.php:L190` unchanged.

### 5. Acceptance criteria

-   `scheduleTier2Send` in `resources/js/collector/index.ts:L447-L490` delegates idle entry to `collectTier2` without an extra 400 ms `setTimeout` wrapper.
-   `runDeferred` in `resources/js/collector/value-probes.ts:L3400-L3492` overlaps off-thread `Promise` waits across probes while honoring `aborted` checks between slices and steps.
-   `behavior` in `resources/js/collector/behavior.ts:L480-L490` captures input events dispatched during pending asynchronous waits such as the 300 ms `VOICES_WAIT_MS` window.
-   `storageProfile` in `resources/js/collector/value-probes.ts:L1699-L1726` clears every 1,500 ms timeout handle in `.finally()` and passes `resources/js/collector/__tests__/storageProfile.spec.ts:L43-L93`.
-   `fontFaces` in `resources/js/collector/value-probes.ts:L2762-L2799` requests `FONT_FACE_SENTINEL` first in a single `Promise.allSettled` batch and passes `resources/js/collector/__tests__/contract2Probes.spec.ts:L117-L172`.
-   All Vitest suites for the collector pass, including `resources/js/collector/__tests__/scheduler.spec.ts:L105-L331` and `resources/js/collector/__tests__/reviewFixes.spec.ts:L66-L151`.

### Evidence Sources

- **[double_idle_entry]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L283-L308 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L447-L490 chain a 400 ms setTimeout fallback in scheduleTier2Send with a second 16 ms nextIdle wait in startDeferred.
- **[identity_timeout_cap]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/index.ts#L342-L407 caps collectForIdentity at IDENTITY_TIER2_TIMEOUT_MS (5,000 ms) and aborts remaining probes when sequential waits overrun.
- **[sequential_run_deferred]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L3400-L3492 awaits each probe sequentially inside runDeferred, stalling later slices across 9,300 ms of cumulative probe timeouts.
- **[storage_profile_serial_timer_leak]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L1699-L1726 awaits storage.estimate and storage.getDirectory sequentially and leaks two uncleaned 1,500 ms setTimeout handles per call.
- **[font_faces_serial_sentinel]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L2762-L2799 awaits hasLocalFont on FONT_FACE_SENTINEL before starting Promise.allSettled across the 34 OS font families.
- **[voices_empty_wait_stall]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L2380-L2446 and https://github.com/JW-1980/device-id/blob/HEAD/tests/Fixtures/fingerprint/claims-firefox.json#L1 show empty speechSynthesis.getVoices stalling collection for 300 ms and pushing elapsedMs to 2,079 ms.
- **[shared_context_and_behavior_lifecycle]**: https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/shared.ts#L103-L151 and https://github.com/JW-1980/device-id/blob/HEAD/resources/js/collector/value-probes.ts#L3190-L3218 require holding acquireShared across active probes and running behavior last among late probes.

---

## 12. Use rank-sum AUC with pre-scored row slices

**Priority:** P2 | **Problem:** Quadratic AUC loops stall slice evaluation at scale

### 1. Context and objectives

-   Problem statement: `Evaluator::evaluate` (`src/Model/Evaluator.php:L28-L95`) takes 18.20 seconds on 15,000 rows because `Metrics::auc` (`src/Model/Metrics.php:L18-L33`) runs nested quadratic loops across duplicated slices. `ModelBuilder::build` (`src/Model/ModelBuilder.php:L73-L75`) repeats this evaluation on three splits and spends 88.8% of build time outside fitting.
-   Business goal: Keep pure-PHP model training and slice evaluation under one second at promotion scale (`README.md:L791-L800` and `tools/ml/train.php:L18-L21`).
-   Hypothesis: Tie-aware rank-sum sorting in `Metrics::auc` and single-pass row pre-scoring in `Evaluator::evaluate` cut 15,000-row evaluation to 0.38 seconds.
-   Success metrics:
    -   `Metrics::auc` finishes 15,000 items in under 15 milliseconds instead of 4,024.70 milliseconds at baseline.
    -   `Evaluator::evaluate` finishes 15,000 rows with model and rule calibration in under 500 milliseconds instead of 18,201.29 milliseconds at baseline.
    -   `Evaluator::evaluate` invokes `$modelProbability` once per row instead of five times across overlapping slices (`src/Model/Evaluator.php:L30-L66`).
    -   Every AUC, FPR, precision, recall, and ECE value matches baseline rounding to 6 decimal places.

### 2. User scenarios

-   Scenario: Operator trains a candidate model on traffic exports from the server.
    -   User intent: An operator runs `tools/ml/train.php` (`tools/ml/train.php:L68-L98`) on 15,000 de-identified rows to build a sealed model and markdown report.
    -   Desired experience: Validation, calibration, and training evaluations finish in under half a second per split without stalling the CPU.
-   Scenario: Continuous integration gates model promotion on slice regressions.
    -   User intent: A pipeline runs `tools/ml/evaluate.php` (`tools/ml/evaluate.php:L62-L86`) with `--fail-on-slice-regression` across engine, device, privacy, and class slices.
    -   Desired experience: The evaluator computes exact slice metrics in milliseconds and returns the identical exit status.

### 3. Functional requirements

-   Requirement 1: The metric calculator must compute ROC area in log-linear time and award one-half credit to tied positive-negative pairs.
-   Requirement 2: The metric calculator must report an undefined ROC area when a slice lacks positive rows or negative rows.
-   Requirement 3: The evaluator must score each row once for rule risk, calibrated rule probability, and model probability before building slices.
-   Requirement 4: The evaluator must reuse pre-scored values across overall, engine, device, privacy, and label slices without repeating predictions.
-   Requirement 5: The evaluator must compute all target thresholds for false-positive rate in a slice from one sorted pass per class.
-   Requirement 6: The evaluator must compute expected calibration error and reliability bins once per model slice instead of running duplicate passes.

### 4. Constraints and guardrails

-   Preserve the public signatures and return types of `Metrics::auc`, `Metrics::ece`, `Metrics::atFalsePositiveRate`, and `Evaluator::evaluate` (`src/Model/Metrics.php:L18-L103` and `src/Model/Evaluator.php:L28-L45`).
-   Match 6-decimal-place `round(..., 6)` AUC values across heavily tied integer scores from 0 to 100 (`src/Model/Metrics.php:L32`).
-   Keep sealed SHA-256 hashes from `ModelBuilder::build` and `ModelSpec::seal` identical for fixed inputs (`src/Model/ModelBuilder.php:L80-L102` and `tests/Unit/Model/ModelSpecTest.php:L101-L117`).
-   Leave live request scoring in `LogisticModel::predict` (`tests/Unit/Model/LogisticModelGoldenTest.php:L31-L59`) and fitting in `LogisticTrainer::fit` unchanged.
-   Use pure PHP 8.2+ arrays and standard sorting functions without external extensions or caching layers.

### 5. Acceptance criteria

-   `Metrics::auc` (`src/Model/Metrics.php:L18-L33`) matches the baseline Mann-Whitney loop across tied integer scores, continuous probabilities, signed zeros, and single-class inputs.
-   `Evaluator::evaluate` (`src/Model/Evaluator.php:L28-L95`) returns identical slice reports and calls `$modelProbability` exactly once per input row.
-   Existing unit tests in `tests/Unit/Model/TrainingTest.php:L135-L266`, `tests/Unit/Model/LogisticModelGoldenTest.php:L31-L106`, and `tests/Unit/Model/ModelSpecTest.php:L30-L117` pass without edits.
-   New unit tests verify rank-sum AUC parity on heavy ties and assert exact callback counts across multi-slice datasets.
-   Benchmark runs on 15,000 rows confirm `Evaluator::evaluate` completes under 500 milliseconds with zero output drift.

### Evidence Sources

- **[readme_promotion_slice_scale]**: https://github.com/JW-1980/device-id/blob/HEAD/README.md#L791-L800 requires at least 1,000 held-out honest rows per slice, 200 non-honest rows, and slice ECE at most 0.05.
- **[metrics_quadratic_auc_loop]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/Metrics.php#L18-L33 computes Mann-Whitney ROC AUC with nested positive-by-negative loops in quadratic time and rounds to 6 decimal places.
- **[metrics_ece_and_fpr_sorting]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/Metrics.php#L41-L103 computes 10-bin ECE and re-filters and re-sorts negative scores on every target FPR call.
- **[evaluator_fivefold_slice_scoring]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/Evaluator.php#L28-L95 copies each row into five slices, invokes model callbacks five times per row, and calls Metrics::ece twice per model slice.
- **[model_builder_three_split_evaluation]**: https://github.com/JW-1980/device-id/blob/HEAD/src/Model/ModelBuilder.php#L73-L102 runs Evaluator::evaluate across validation, calibration, and training splits and seals metrics into the SHA-256 document.
- **[train_cli_runtime_contract]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/ml/train.php#L18-L21 documents pure-PHP server training that finishes in seconds for tens of thousands of rows.
- **[evaluate_cli_slice_regression_gate]**: https://github.com/JW-1980/device-id/blob/HEAD/tools/ml/evaluate.php#L51-L86 passes LogisticModel::predict to Evaluator::evaluate and enforces the --fail-on-slice-regression CI check.
- **[training_test_metric_invariants]**: https://github.com/JW-1980/device-id/blob/HEAD/tests/Unit/Model/TrainingTest.php#L135-L266 pins Metrics::auc tie behavior, FPR resolution limits, deterministic sealing, and slice reporting.
