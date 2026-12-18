# Factory status and decisions

**Reviewed 2026-12-18** against `blocklist-v4` commit `7562daa6`. Use [the verifier](build/verify/verify_factory.py) and [manifest](dist/manifest.json) for the checkout under investigation. This record distinguishes dated observations from live service status.

## Current behavior

| Area | Status and evidence |
|---|---|
| Sources | [A–Q](sources/gsheet/SCHEMA.md), four hosts feeds and 59 EasyList-family snapshots in the reviewed registry. B uses an authenticated service. Read current exporter IDs from `extension_endpoints` in [upstream.yml](sources/upstream.yml). |
| Fleet feedback | 23, 24, 25 and 26 were registered at the reviewed revision. This is an exporter list. Other products can consume the factory. A failed exporter can leave a previous CSV in the merge. A fleet blocklist is optional and has no active fetch job here. |
| Community | **Published, excluded from curation.** The threshold is 50 summed votes before the two vetoes. Since `e0f8324` the factory uses I, E and filtered J for curation. Confirm any product's serving policy separately. |
| DNS | The independent ledger pass tests sanitized popup and hosts candidates. New candidates can ship before a test. Remembered hosts can survive removal from a source. |
| Publication | The compile workflow publishes canonical output before the catalog. The last offline check in that workflow is advisory and can flag a mismatch after publication. Check the step output as well as job status. |
| Product boundary | Backends can adapt redirect targets, apply E in inline rules and serve versioned files. The factory alone cannot establish active product behavior. The package build and the runtime refresh have separate inputs. |

## Dated verification

At `7562daa6` the canonical manifest followed compile commit `08f2c563`. It contained 236 artifacts, 10,842 network rules and 216 traffic-quality files including aggregates. The catalog indexed 117 artifacts. Offline regeneration from that revision's committed inputs and ledger reproduced the original outputs. The offline verifier checked both indexes, 70 curation input hashes and selected policy relationships. These values are examples, never fixed acceptance thresholds.

The stored [shadow comparison](state/review/shadow-diff.json) was generated on 2026-09-08 at `380ba383` for 10,292 staging rules. It predates the redirect-copy fix and later sources. A current comparison needs a fresh, authorized, compatible product cache and [shadow_diff.php](build/review/shadow_diff.php). The normal compile workflow does not run that comparison.

Offline checks do not attest to remote source health, recent DNS results, workflow deployment, host caches, an installed browser or store distribution.

## Open decisions and follow-up

| Topic | Next check or decision |
|---|---|
| Block ID capacity | At the reviewed revision 9,638 of 10,000 block IDs were occupied. In an isolated fixture 362 extra blocks fit. The next one reached ID 31000 and failed. Monitor headroom separately from the total rule budget. Coordinate any band change with consuming products. |
| Community suspension | Owner decision pending on permanence or restoration. Reassess the factory union, product normal and degraded paths, and the regression checks together. |
| Manual whitelist F | Role remains undecided. Conflict review and catalog membership do not activate a policy. |
| P and Q | The compiler tolerates absent P and Q mirrors. The verifier flags missing or empty protection inputs. A product can use older P data in its packaged popup rules. Compare the exact release inputs before diagnosing live behavior. |
| Catalog and history | P and Q currently have no source cells. The catalog is a separate commit. Monitor repository growth, index freshness and missing coverage before changing distribution. |
| Consumer recovery | In isolated adapter tests for 25 and 28, a wrong redirect target could replace the input mirror even while the last served cache and version survived. Verify each product's recovery copy independently. No product repair is implied. |
| Other pending work | Review fleet conflicts, verify usage before retiring legacy product routes and decide whether `dist/static-rulesets/` needs an owner. It remains reserved and outside the current compiler's pruning scope. |

## Implementation and history

| Responsibility | Maintained source |
|---|---|
| Mirror the registry and external snapshots | [A–Q](build/ingest/fetch_sheets.php), [hosts and EasyList](build/ingest/fetch_upstreams.php), [fleet CSVs](build/ingest/fetch_extension_whitelists.php) |
| Curate and check exceptions | [Recipes](build/curate/curate.php), [scrub engine](build/compile/lib/scrub.php), [shared helpers](build/compile/lib/util.php) |
| Maintain DNS state and review conflicts | [Ledger](build/verify/ledger.php), [conflicts](build/review/whitelist_conflicts.php) |
| Assemble and publish | [Compile](build/compile/compile.php), [catalog](build/catalog/catalog.php), [workflows](.github/workflows/) |
| Investigate a failure | [Troubleshooting guide](BLOCKLIST_FACTORY.md), [offline checks](build/verify/verify_factory.py) |

The historical port started in September 2026 from the earlier domain ledger, all-in-one generators and server scripts. `build/compile/server-reference/` contains historical donors. The active category generators run from snapshots under Curate and Catalog. The original file-by-file port notes remain available with `git show 7562daa6:STATUS.md` and `git show 7562daa6:CLAUDE.md`.

| Date | Decision or code anchor |
|---|---|
| 2026-09-08 | C became product-only. The community threshold moved from 200 to 50. Per-source curation, committed outputs and the DNS ledger replaced the old generation process. |
| 2026-09-10 | E inserted, source letters shifted. Popup batches split by origin. `dab4882` added three catalog stages. |
| 2026-09-11 | `920c97b` pinned J to priority 50 after lower priorities lost to packaged rules. |
| 2026-09-14 | `50cee9f` changed ordinary sheet size deltas to warnings while preserving the empty-mirror guard. |
| 2026-09-18 | `e0f8324` suspended the community term. `057674e` narrowed redirect copies. `4f6b880` published standalone E. |
| 2026-10-01 to 2026-10-05 | `4f43eab` moved B to the service. `dd36d09` added P and `692cc27` added Q. |
