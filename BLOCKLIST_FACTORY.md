# Automated All In One List V2 · From source to extension

[Overview](README.md) · [Source contracts](sources/gsheet/SCHEMA.md) · [Decisions and follow-up](STATUS.md) · [Agent instructions](CLAUDE.md)

This guide describes how `blocklist-v4` turns shared inputs into files for extension products and how to find where a change stopped. All paths start at this repository root unless a product is named. Product examples are local observations from 2026-12-18 at the factory baseline `7562daa6`. Verify the exact adapter and release before generalizing.

## Find the first difference

| Symptom | Start here | Then compare |
|---|---|---|
| A click closes a tab or shows a landing page | [Navigation and popups](#navigation-and-popups) | Request destination, initiator, redirect target, packaged popup worker |
| A domain is missing from the bulk list but still blocked | [Domain ownership](#domain-ownership), especially E | Inline rule 2002 where applicable, packaged rules, personal rules, competing allows |
| A host is still hidden after an exclusion | [Cosmetic effects](#cosmetic-effects) | Q, parent keys, generic CSS, local package, inline and personal selectors |
| A popular whitelist entry has no effect | [Votes and exclusions](#votes-and-exclusions) | Export date, H and I, curation membership, product merge, installed exception |
| A market list is missing | [Market data](#market-data) | Endpoint result, global and market files, selected market key, product cache |
| A refresh is late, red or unexpectedly small | [Publication and failures](#publication-and-failures) | Last changed input, ledger, compile, catalog, local mirror and version markers |
| The server publishes valid JSON but behavior differs | [Product handoff](#product-handoff) | Actual response, installed rule IDs, engine limits and the relevant document or request |

Start with the product ID, package and manifest version, operation, affected page, requested host, resource type, initiating frame, user settings and observation time in UTC. Distinguish a manual click from a script-opened tab. Keep sensitive URL parameters, account identifiers, browsing histories and tokens out of reports.

### Verify a generation

Use a complete `Automated All In One List V2` checkout on the intended revision. The similarly named project without V2 has a different contract. Run these commands from this repository root with Python 3.9+.

```sh
git status -sb
git log -1 --format='%H %cI %s'
git log -1 --format='%h %cI %s' -- dist/manifest.json
python3 -B build/verify/verify_factory.py
python3 -B build/verify/verify_factory.py --host linksprf.com --host search.yahoo.com
```

A local tracking branch can be stale. When a remote comparison is needed, `git ls-remote origin refs/heads/main` reads the remote head. Compare the Git revision, manifest version and individual artifact SHA-256 separately. The manifest version hashes the ordered path-to-digest map. Its timestamp can stay unchanged when the outputs are identical.

The [verifier](build/verify/verify_factory.py) is read-only. By default it uses its own checkout. For another complete snapshot pass its root as the positional argument. Use `--expect-version` with an independently obtained full manifest version. It checks indexed artifact bytes and content versions, curation input hashes and provenance stamp, rule IDs, budgets, redirect placeholders, selected list relationships, exporter files, market copies and the catalog's binding and action slices.

A failure returns a nonzero exit code with the first discrepancy. If the catalog is missing or out of date, repeat with `--canonical-only` to omit catalog checks and references. Check whether the canonical commit succeeded. A partial snapshot between refresh stages can legitimately be inconsistent. Re-run on the completed generation. The check never refreshes the sources, runs DNS or confirms a product deployment.

A matching catalog binding alone does not prove freshness. For example, changing F can leave both the canonical version and the curation provenance unchanged. Full verification compares the raw domain cells with their source mirrors. Check the actual catalog commit for changes to notes and for other source paths outside this comparison. A discrepancy between registered exporters and files on disk or a missing P/Q mirror merits investigation even when the upstream job tolerated it. B can legitimately yield no `global.json`. The verifier reports a notice in that case so the product baseline can be checked separately.

`--host` accepts a bare ASCII hostname, including punycode. For each host it reports named matches and parents, the exact ledger entry, selected drop evidence and up to 20 candidate rules. Parent hits in H are leads only because H uses exact equality. The lookup cannot evaluate arbitrary URL patterns, frame context or browser precedence. Use an ID from the current run to inspect the entire condition, for example with `jq`.

```sh
id=21051
jq --argjson id "$id" '.[] | select(.id == $id)' dist/network/rules.json
```

## Producer map

```text
Source registry             sources/upstream.yml
    Sheets, endpoint B, hosts, EasyList      product CSV exports
                      ↓                             ↓
               sources/ mirrors ← separate refresh jobs
                      ↓
             build/curate/curate.php → sanitized/ including provenance.json
                      ↓                         ↘
          build/verify/ledger.php                 ↓
             state/domain-ledger.json → build/compile/compile.php ← direct inputs
                                                ↓
                        dist/manifest.json + canonical artifacts
                                   ↓                          ↘
                    product mirror and policy          build/catalog/catalog.php
                                   ↓                       dist/catalog/
                 asset or inline response → client → installed effect

Separate release path     Automated Static Bundle + product build inputs
                                      ↓
                          packaged rules, selectors and popup data
```

Use executable code, the selected inputs and the resulting bytes to resolve factual conflicts. Record a policy conflict against the applicable owner decision. Human editors own the input sheets. `curated/vetoes.txt` is a separate, reviewed pattern veto. Machine-generated mirrors, ledger, catalog, reports and outputs are evidence. Hand edits would be overwritten or distort the next comparison.

**Where compilation ends.** V2 centralizes the preparation of shared lists. The product still owns its packaged data, inline policy, personal choices and adapters. In 25 and 28, `generate_compiled_rules.php` and `generate_cosmetic_rules.php` remain active product entry points for validation, transformation and publication. Start there when factory bytes look right and product output differs. The factory's `build/compile/server-reference/` files are historical references.

### Code and data owners

| Question | Read |
|---|---|
| Which inputs are real? | [Registry](sources/upstream.yml), [A–Q parser](build/ingest/fetch_sheets.php), [snapshot fetcher](build/ingest/fetch_upstreams.php) and [exporter fetcher](build/ingest/fetch_extension_whitelists.php). The hosts and EasyList snapshot guard rejects a size change over 40% when the previous file exceeds 10,240 bytes. Minimums are 20,000 bytes for hosts and 50 for EasyList. |
| Where do rules first appear? | [Curate](build/curate/curate.php) executes the category generators for adult, easylist, easyprivacy and fanboy from `build/compile/`. `build/compile/.work/` is temporary. The [scrub engine](build/compile/lib/scrub.php) strips covered targets and carves children out of parent blocks. It retains self-protection allows and removes curated members from mixed destination batches. |
| Why did a host disappear or return? | [Ledger](build/verify/ledger.php), [curation drops](state/review/curation-drops.json) and [compile drops](state/review/compile-drops.json). Check the source-specific stages before deciding the DNS pass is responsible. |
| Which output is canonical? | [Compile](build/compile/compile.php) writes the [manifest](dist/manifest.json). [Catalog](build/catalog/catalog.php) builds [source views](dist/catalog/catalog.json) separately. `dist/derived/` contains inspection helpers. Catalog domain rollups only cover named domains and simple anchors, so check the complete rules for path filters. |

### Domain ownership

The registry has 17 labels A–Q at this revision. Sixteen point to Google Sheets. B is a CSV service. Use the source name alongside the letter. The table gives factory behavior. A product can add another rule later.

| Label and source | What to inspect |
|---|---|
| A · `popup` | Pivot export → `sources/gsheet/popup.json` → `sanitized/gsheet/popup.json` → DNS and compile filters → `dist/blocklist/popup.json`. |
| B · `traffic-quality-trackers` | Per-market hostname data, published outside network rules. |
| C · `default-whitelist` | After H and I, `dist/whitelist/default.json` supplies a product allowance. Block targets can remain in the bulk rules. Check the consumer and feature scope. |
| D · `default-blocklist` and G · `manual-blocklist` | Append subresource blocks after curation. E and I still veto them. These appends bypass DNS. Inspect `append_vs_whitelist_conflicts` and `append_parent_overrides`. |
| E · `default-blocklist-not-to-add`, tab `blocklist_but_do_not_add` | Excludes domains and descendants from factory blocking, including appends. The same data ships in `dist/standalone/default-blocklist-not-to-add.json` for products to **block separately**. Never infer a global exemption from E. |
| F · `manual-whitelist` | Mirrored with no active curation recipe. |
| H · `omit-from-whitelist` | Exact host veto for community, J, C and blanket upstream allows. Check `scrubGVetoAllows` in `build/compile/lib/scrub.php` for scoped exceptions. |
| I · `omit-from-blocklist` | Own infrastructure, including descendants. Vetoes factory blocks and appends. Removes entries from C, J and community derivations. |
| J · `download-sites` | The normalized, H/I-filtered set removes upstream blocks and produces priority-50 allows for seven subresource types. Check `sanitized/download-sites/allow.json` and `dist/whitelist/download-sites.json`. There is no `main_frame` type in this allowance. |
| K–O · `whitelisted-domains-injection-enabled`, `tracking-whitelist`, `allow-request-domains`, `initiator-allowed-domains`, `rule101xtra` | Standalone JSON under `dist/standalone/`. Verify each reader and condition before claiming an effect. |
| P · `redirectors-affiliate` | Protects listed click destinations and descendants in the unscoped navigation paths described below. No blanket allow. |
| Q · `omit-from-cosmetic` | Removes host keys from two merged cosmetic maps. Network rules remain independent. |

**E example.** In Ninja 25, follow `backend/infomaniak/generate_default_blocklist.php` → `default_blocklist_cache.json` → `ninjaback.php::default_blockdom()` → inline rule `2002`. It blocks scripts, XHR, subframes, images and media at priority 3 subject to destination and initiator exclusions. Check the inline response and actual competing rules. A successful bulk refresh cannot supply a missing default block cache.

### Votes and exclusions

1. Check exporter eligibility separately for each product. File presence, activation, registration in `sources/upstream.yml`, successful retrieval and actual use are separate facts. The reviewed registry listed 23, 24, 25 and 26. Ninja's local `user-whitelisted-domains.php` used `WL_MIN_USERS = 20` per domain. Verify that threshold independently of the factory vote threshold.
2. Inspect `build/ingest/fetch_extension_whitelists.php` and `sources/extension/whitelist/raw/extension-*.csv`. The merge sums counts per domain across files. One person may be represented in multiple products. Compare the registered IDs, actual files and per-export status. A retained old file still contributes.
3. `build/curate/curate.php` applies `COMMUNITY_MIN_VOTES = 50` to `all-extension.csv`, then H and I. Compare `sanitized/extension/user-whitelist-raw.json`, `user-whitelist.json` in the same directory and `dist/whitelist/community.json`. In `state/review/curation-drops.json` the historical suffixes `_by_G` and `_by_H` refer to today's H and I respectively.
4. The active curation set is **I ∪ E ∪ filtered J**. See `build/curate/curate.php` near `TEST 2026-09-18`. Older summaries can show an obsolete formula including votes. Verify `sanitized/curation-set.json`. In the reviewed Ninja endpoint the community merge into `defaultWhiteList` is also commented out. Check normal and degraded paths independently on other products. A personal allowance is a third decision.

**Conflict review.** [whitelist_conflicts.php](build/review/whitelist_conflicts.php) compares merged votes against A, C, F and the ledger. Its `HIGH_VOTES` review threshold is separate from the publication threshold. In [the report](state/review/whitelist-conflicts.json) `sheet-E` is a historical value for F. A flagged domain can be below the vote threshold. Inspect the reason and consult the current source name before proposing a change.

### Navigation and popups

`dist/blocklist/popup.json` is A's shipped contribution. `popup-curated.json` adds the KADhosts contribution. `dist/network/rules.json` also has navigation redirects derived from tracker and EasyList rules. The two flat files cannot explain all redirects. Local product 20 reads the union. Product 24 keeps only redirects with a nonempty destination set entirely inside the shipped A list. The product entry points reviewed were `20/backend/adbgenius-v1_6.php` and `24/backend/generate_compiled_rules.php`, where the number identifies the product root.

For a specific request compare `requestDomains`, `excludedRequestDomains`, `initiatorDomains`, `excludedInitiatorDomains`, resource types, `domainType`, URL and regex conditions, priority and action. An initiator match describes where the request originated. A parent domain can cover a child that has its own exclusion. Use `state/review/compile-drops.json` and inspect the actual rule.

- P filters unscoped navigation destinations on the covered domain lists and carves out children of listed parents. An initiator-scoped popup rule, a path filter or a subresource block can still matter. Check `redirectors_affiliate_dropped`. Its `trackers` field is a count.
- The EasyList redirect copy requires a main-frame-only domain rule without `urlFilter` or `domainType`. See `twin_scoped_source_skipped`. Check `curated/vetoes.txt` for block pattern removals.
- For a missing or persistent host inspect `state/domain-ledger.json`. `st` is new (`n`), active (`a`) or dead (`d`). Read source tags `s`, last listing `ll`, last success `lo`, failures `f` and next check `nc`. Only sanitized A and four hosts lists supply DNS candidates. Dead entries are filtered on these paths. Untested entries can ship. Non-dead, delisted hosts can return from remembered source tags, subject to curation. Purge occurs after more than 180 days delisted for dead entries or 365 days for any status.
- Check the packaged popup data separately. Ghost 26 reads P directly during the static build. Streaming 28 reads a local CSV derived from P. Updating the factory does not rewrite installed packages. For 28, compare `backend/redirectors-affiliate-domains.csv` (header, hosts in the first column) with P, then check `build/build-popups.mjs` and `extension/data/popups/domains.json`. An isolated rebuild with 205 P hosts instead of 202 and identical staged filters removed only `linksprf.com`. This identifies a packaging difference. A manual navigation and a script-opened popup still require separate tests.

**Worked example at `7562daa6`.** A lookup for `linksprf.com` finds raw and curated entries in EasyList and AdGuard DNS. Its ledger row is active. The EasyList branch of `redirectors_affiliate_dropped` records P's navigation exclusion. Rule `21051` still names the host as a block target with implicit resource types. It does not by itself explain a tab closure. Check the product's packaged popup worker and observe the actual navigation separately.

### Cosmetic effects

Compare `sources/gsheet/omit-from-cosmetic.json` → `$omitCosmeticPath` in `build/compile/compile.php` → `omit_from_cosmetic_dropped` → `dist/cosmetic/specific.json` and `extended.json`. Q filters listed keys and descendants. A parent key can survive. `generic.css` and `unhide.json` remain separate. Verify which files the product reads, how it combines hides and exceptions, and which static, dynamic or user styles affect the inspected frame.

At the audited revision `search.yahoo.com` lost two specific selectors and one extended entry. `yahoo.com` remained in both maps. If a page element is still hidden, identify the applied selector and owner in the rendered document before changing Q. Check the affected host, its parent and a control page.

**Ninja 25 example.** `backend/infomaniak/generate_cosmetic_rules.php:61–76` reads generic CSS, specific hides and unhide exceptions. This adapter skips `extended.json`. Follow `ninjaback.php:1062–1069` for the `ninja_css_*` and `ninja_specific_*` pointers, then `extension/js/background/identity.js:812–863` for download and storage. Under `extension/js/`, inspect `content.js:161–173,191–217` for early CSS and `background/css-manager.js:132–157` for the worker's selector merge. `scriptlets/host-match.js:111–133` supplies parent keys and the scope decision. Check whether the document is eligible before attributing an effect to the parent.

### Market data

B uses `advertiser-domains.php`. `build/ingest/fetch_sheets.php` expects `market,hostname,nb_click` and a configured token. Check the secret binding without printing its value. The parser drops the count. It groups hosts by market, sends blank markets to `global.json` and promotes hosts appearing in at least three literal markets before regional unions. Compare `sources/traffic_quality/` with `dist/traffic_quality/`, including `latam.json`, `apac.json` and `nordics.json`. Validate the product's market mapping and refresh its test cache in isolation. A fixed market count or the old `general_global.json` basename can mislead.

## Publication and failures

Workflow schedules below are UTC triggers. Actual completion and successful publication need separate evidence. These workflows also support manual dispatch. The automatic links check successful upstream runs on `main` through exact workflow names. The historical name `Ingest — mirror Sheets A–G` is still a dependency.

| Workflow in `.github/workflows/` | Trigger and writer | First check on failure |
|---|---|---|
| `ingest.yml` | 00:00 and 12:00. `build/ingest/fetch_sheets.php` and `fetch_upstreams.php` refresh mirrors and snapshots. | Successes can be committed before a failed run ends. Inspect per-source failures and previous bytes. Sheet size deltas can warn. A nonempty mirror parsing to zero rows is held. Snapshot downloads have separate size gates. |
| `extension.yml` | 06:00. Fleet CSV refresh and `build/review/whitelist_conflicts.php`. | A partial fetch failure can leave the job green with mixed input ages. All fetches failing makes the fetch step fail. Compare the per-product summaries. |
| `curate.yml` | After successful Ingest or Extension. `build/curate/curate.php` writes `sanitized/`, including `sanitized/provenance.json`, and the curation report. | Check the upstream conclusion, input hashes and `state/review/curation-drops.json`. Compare source names when old letters appear. |
| `verify.yml` | Independent 00:30 DNS pass. `build/verify/ledger.php` writes the ledger. | Check candidate age and the deferred queue. Compile can use the last committed ledger without a same-day Verify run. |
| `compile.yml` | After successful Curate and independently at 07:00. `build/compile/compile.php` assembles and publishes the canonical generation. `build/catalog/catalog.php` runs afterwards in a separate commit step. | Check the failing step. A catalog failure can follow a successful canonical publication. Compare `catalog.built_from.dist_manifest_version` with `manifest.version` before using source cells. |

The compile workflow runs the verifier as a final advisory step after both publication steps. A warning needs investigation even if the job succeeds. A failed earlier step can prevent the check from running. Run it locally on the exact revision to repeat the check.

**If the generation appears inconsistent**

1. Compare `sanitized/provenance.json` with its listed inputs and its SHA-256 with `manifest.sanitized_provenance`. This covers curation dependencies. Check direct compile inputs separately, including C, D, G, P, Q, standalone files, market files, vetoes, optional fleet blocklist and ledger. P and Q are absent from the catalog's source index at this revision. Check their mirrors directly. Missing P or Q can silently disable the respective exclusion.
2. Read `state/review/compile-drops.json`. Inspect `dist/catalog/raw/` before curation, `curated/` inside the catalog for per-source results and `merged/rules/` for canonical action subsets. Per-source IDs can be local to a file. `dist/network/rules-hosts.json` and `rules-easylist.json` preserve canonical IDs and omit A, J and appends. Use `dist/network/rules.json` as the full network reference.
3. Check `ID_BANDS` and `$assignId` in `build/compile/compile.php`. The block range 21000–30999 holds 10,000 IDs. The other reserved ranges are 11000–20999 for redirects, 31000–40999 for header changes, 41000–50999 for allows and 51000–90999 for `allowAllRequests`. Also check factory caps of 30,000 total, 5,000 redirect plus header changes and 1,000 regex rules. Browser headroom depends on the other installed groups.
4. Compare with the last accepted manifest. The change gate checks absolute rule count movement over 30% or a shipped-domain drop over 20% when comparison data exists. Ingest force confirms an intended wipe. Compile force concerns the change gate. Neither repairs stale provenance or exhausted IDs. Diagnose the cause and obtain the applicable decision before intervention.
5. For recovery identify the last compatible generation and all dependent product assets. Validate inputs before replacing recovery copies. Check publication order, output digest, version marker, client retry and actual engine state. Reverting a source, withdrawing a product policy and rebuilding a package have different effects. Preserve evidence before any cache reset.

## Product handoff

Trace the same product, build and revision at each step. Record the first point where expected and observed data diverge.

| Boundary | Evidence to collect |
|---|---|
| Factory → product | Record Git revision, `manifest.version` and SHA-256 for the selected artifact. Verify transformation, completeness and target page. Keep `sources/rules.json`, `compiled_rules_cache.json` and `compiled_rules_version.txt` separate. A bad download can damage the first while leaving the last two usable. |
| Product → response | Check the actual endpoint, normal and degraded responses, default block and allow seeds, advertised version and URL. In 25 and 28 the common cache retains `__EXT_ID__`. `compiled_rules.php` substitutes a validated `extid` per request. Check `v`, `extid`, ETag and local body together. An invalid ID can yield a dummy target. |
| Response → installation | Compare the served body after substitution, client validation, reconciliation result and actual `getDynamicRules()` contents. Compare static and session rules separately. A stored version can coexist with a truncated or missing group. |
| Installation → user | Reproduce the original request or DOM effect and a negative control under the same settings. Verify after restart, failure and recovery. Record scope, unresolved causes and the next discriminating check. |

**Product locators.** Ninja 25 uses `backend/infomaniak/ninjaback.php` → `ninja_rules_url` and `ninja_rules_version` → `extension/js/background/identity.js` (download and restoration) → `js/background/dnr.js` inside the extension (compiled group ≥11000). Streaming 28 uses `backend/mystreaming122026.php` → `streamingRulesUrl` and `streamingRulesVersion` → `extension/core/wire.js` → `extension/worker/update-seam.js` → `extension/worker/net-rules.js`. Streaming keeps the version and installed group. Ninja also caches rule data for restoration.

For a new adapter, document selected feeds, first-request seeds, export decision, supported bands, accepted resource types, packaged destination and failure behavior. For an update, compare old and new readers, cached decisions, user choices, restoration and rollback. Test two distinct extension IDs against the same version. Ensure the common cache retains the placeholder and a mismatch leaves the previous usable output available.

## Replay and recovery

### Reproduce a build offline

Use a disposable copy of the selected revision with its committed snapshots, ledger and previous manifest. Running these commands writes to that copy. PHP CLI 8.2 matches the workflows. Keep `exec` available for the category generators. Compare the result with an untouched export of the **same** revision.

```sh
php -d allow_url_fopen=0 build/curate/curate.php
php -d allow_url_fopen=0 build/compile/compile.php
php -d allow_url_fopen=0 build/catalog/catalog.php
python3 -B build/verify/verify_factory.py
```

Compare the manifest, files under `sanitized/` and `dist/`, and both drop reports. The generators write files by individual rename. A failed process can leave a mixed local tree. Check the actual commit and file digests before assuming any change was published. Do not run Curate and Catalog concurrently in the same working directory because both rebuild `build/compile/.work/`.

### Bootstrap only when inputs are absent

This is the dependency order for a data-free reconstruction. It differs from the recurring schedule. An ordinary checkout already contains the data. Live acquisition requires authorized endpoints, the configured token, PHP with cURL and intl, and DNS access for Verify. The workflow uses pcntl for parallel verification.

1. Ingest runs `build/ingest/fetch_sheets.php` and `build/ingest/fetch_upstreams.php`. The token is also required for B. Check every source summary.
2. Extension runs `build/ingest/fetch_extension_whitelists.php` and `build/review/whitelist_conflicts.php`. Check each CSV and the aggregate. Verify that retired exporters have no leftover file contributing votes.
3. Run Curate. Check the provenance and nonempty required inputs before proceeding.
4. Verify runs `build/verify/ledger.php`. A missing ledger seeds a backlog. An invalid existing ledger is rejected. Preserve the previous ledger and investigate corruption before considering a reseed. A pass is capped by `MAX_TESTS`, normally 60,000. Active entries are scheduled after seven days and failures back off for 1, 7, 30 then 90 days.
5. Compile, check the manifest, build the catalog and verify the resulting snapshot. Without a previous manifest the change comparison has no baseline. Verify against an independent known-good reference before any cutover.

### Escalate with evidence

For an explicit comparison against a compatible production cache, `php build/review/shadow_diff.php /path/to/compiled_rules_cache.json` writes `state/review/shadow-diff.json` in the working copy. Use a disposable copy. Confirm the cache's date, adapter transformations and matching schema before interpreting the gate. Its historical classification does not model every later exclusion.

Report the product and build if applicable, input revision, output hashes, symptom and control, first divergent layer, exact evidence, unresolved questions, proposed action and rollback. Keep remote status and browser effects unverified until observed.
