# Automated All In One List V2

This repository, `blocklist-v4`, builds the shared network rules, cosmetic data and domain lists used by extension backends. Each product chooses its feeds and owns its mirrors, inline rules, packaged baseline and client behavior. Product adapters such as `generate_compiled_rules.php` and `generate_cosmetic_rules.php` still have a role after upstream compilation.

## Start here

| Task | Reference |
|---|---|
| Investigate a domain, a missing update or a broken page | [Factory architecture and troubleshooting](BLOCKLIST_FACTORY.md) |
| Identify an input, its columns, matching rules or actual owner | [Source contracts A–Q](sources/gsheet/SCHEMA.md) |
| Check active decisions, known gaps and historical results | [Status](STATUS.md) |
| Prepare a change or hand work to another agent | [Agent instructions](CLAUDE.md) |

## Inspect a checkout

Run from the repository root. The [offline verifier](build/verify/verify_factory.py) uses Python 3.9+ and the standard library. A full checkout contains the input snapshots, curation, domain ledger and generated files. No installation, secret, refresh or DNS query is needed for these checks.

```sh
git status -sb
git log -1 --format='%H %cI %s'
python3 -B build/verify/verify_factory.py
python3 -B build/verify/verify_factory.py --host linksprf.com --host search.yahoo.com
```

A successful check establishes internal consistency for the checks listed in the [guide](BLOCKLIST_FACTORY.md#verify-a-generation). Check upstream age, product mirrors and actual browser behavior separately. The local branch can lag behind the server.

## What gets published

- [Source registry](sources/upstream.yml) → `sources/` mirrors and snapshots → `sanitized/` curated inputs. A separate DNS job maintains `state/domain-ledger.json`.
- [Compile](build/compile/compile.php) combines curated and direct inputs with the ledger. [dist/manifest.json](dist/manifest.json) indexes the canonical files. Start with `dist/network/rules.json` for the complete network rule set.
- [Catalog](build/catalog/catalog.php) publishes a separate [index](dist/catalog/catalog.json) after the canonical commit. Compare its `built_from.dist_manifest_version` with the manifest and verify the raw input cells before using per-source views.
- Product backends mirror selected outputs. A release build can also use source P. A refreshed feed does not rebuild an installed extension.

The workflows commit generated data. Edit the owning input or generator. Keep the generated files available for inspection. See [publication and failures](BLOCKLIST_FACTORY.md#publication-and-failures) for triggers, [offline replay](BLOCKLIST_FACTORY.md#replay-and-recovery) for a reproducibility check and [status](STATUS.md#open-decisions-and-follow-up) for unresolved decisions.
