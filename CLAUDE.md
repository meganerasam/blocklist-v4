# Working on Automated All In One List V2

Read [README](README.md) for orientation, [STATUS](STATUS.md) for active decisions and [BLOCKLIST_FACTORY](BLOCKLIST_FACTORY.md) for the path from inputs to installed behavior. Use [SCHEMA](sources/gsheet/SCHEMA.md) before interpreting a letter or changing an input. Resolve conflicts against the actual code and the generation in question. Ask the owner before changing a policy whose intent is unclear.

## Start with evidence

1. Record the branch, commit, relevant local edits and `dist/manifest.json` version. Check `git status -sb` before an update. Preserve unrelated edits. Use an isolated checkout when comparing revisions.
2. Run `python3 -B build/verify/verify_factory.py`. For domain questions add `--host example.org`. Inspect the full rule condition, exclusions and initiator. A source match is a lead, not proof that the browser chose that rule.
3. Identify the first divergence across the input, curation, DNS history, compilation, product mirror, response and client. Distinguish published bytes from a deployed version or a successful browser test. Give file paths, symbols, revision, expected result, evidence and remaining unknowns.
4. Keep tokens, credential-bearing URLs, private identifiers and browsing history out of reports. Ordinary inspection needs no live data, secret, push or workflow dispatch.

## Preserve the factory contract

1. Register upstream URLs only in `sources/upstream.yml`. The PHP readers parse a limited YAML layout. Check all applicable loaders. Machines read the sheets. Humans own their contents. Preserve the distinction between bare and `www.` hosts at ingest.
2. Use the owning generator for machine-written files under `sources/`, `sanitized/`, `state/` and `dist/`. The schema and registry are maintained by hand. `curated/vetoes.txt` is the reviewed block-pattern exception list. Do not use it as a general allowlist.
3. Preserve the previous usable input on rejection. Inspect individual results even on a green run. A partial fleet refresh can reuse older files. A red ingest can commit successful inputs. Preserve the staging, provenance, pruning, change and budget checks. Never use a force option as an automatic retry.
4. Use H for exact-host allow vetoes and I for own infrastructure including descendants. E and I constrain factory blocks and appends. E also feeds a standalone product block list. C is a product allowance. F is parked. D and G append after curation and bypass DNS. Keep the P navigation and Q cosmetic exceptions scoped.
5. `build/curate/curate.php` alone derives `sanitized/curation-set.json`. Preserve the active union I + E + filtered J. Community votes are published separately during the suspension recorded in [STATUS](STATUS.md). Changing that decision requires explicit review of the factory and each affected product. Keep historical report keys compatible.
6. Keep each source separate through curation. Retain scoped exceptions, parent carve-outs and the guards against widening an initiator or destination. Keep J's priority and seven types aligned between curation and compilation. Preserve explicit rule ID ranges, budgets and `__EXT_ID__` in the shared cache. Verify the actual product substitution point.
7. Keep canonical publication independent of catalog publication. Preserve literal workflow names used by `workflow_run`. Keep catalog action subsets aligned with canonical IDs. Do not concatenate per-source rule IDs into a single ruleset.

## Maintain documentation with every behavior change

Update the affected documentation in the **same change**. Before handoff, compare the actual branch conditions, generated messages and tests against these owners.

| Change | Update together |
|---|---|
| Source, field, matching, validation or export | Registry, corresponding parser, [schema](sources/gsheet/SCHEMA.md), curation provenance where applicable and the affected recipes |
| Recipe, precedence, output, adapter contract or failure behavior | [Factory guide](BLOCKLIST_FACTORY.md), inline explanations, report labels, verifier and regression checks |
| Workflow, invocation, layout or prerequisite | [README](README.md), factory guide and workflow descriptions, including dependent workflow names |
| Suspension, rollout evidence, compatibility issue or outstanding decision | [Status](STATUS.md) with scope, date, evidence and remaining decision |
| Maintenance policy or agent workflow | This file and the linked instructions |

Keep live counts in generated indexes. Qualify historical values by date and revision. Avoid duplicating the full recipe across documents. Report any remaining discrepancy and which source settles it.

## Before handing off

- Lint changed PHP files with `php -l`. Check Markdown links, comments, workflow messages and old aliases. Test the normal case and a relevant rejection or recovery path.
- For generator changes, use the [isolated replay](BLOCKLIST_FACTORY.md#replay-and-recovery). Compare content hashes, counts and versions against the same input snapshot. Review every unexpected diff. Run the offline verifier on the result.
- State exactly which files changed and which checks ran. Separate local verification from Actions, endpoint and browser evidence. Leave publication, deployment, forced runs and consumer changes to their authorized scope.
