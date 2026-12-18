# Input contracts A–Q

[Factory guide](../../BLOCKLIST_FACTORY.md) · [Registry](../upstream.yml) · [Parser](../../build/ingest/fetch_sheets.php) · [Status](../../STATUS.md)

Use the registry's `name` and `mirror` when matching a log or a historical letter. The `sheets` section has **17 inputs**. A and C–Q use Google Sheets. B is an authenticated CSV endpoint. The workflow name still says A–G because another workflow matches that literal name.

## Wire formats and mirrors

| Format | Required leading columns | Result |
|---|---|---|
| A · popup pivot | `Block List v3` | The first column supplies domains. Strip pivot quoting and trailing commas. Ignore empty labels, the total row and other columns such as `COUNTA of Block List v3`. |
| B · tracker export | `market,hostname,nb_click` | Read market and hostname. Drop the click value. Write one array per market under `sources/traffic_quality/`. |
| C–Q · domain rows | `domain` | Read the first column only. Optional `added`, `reason` and P's `category` remain upstream. |

Headers are trimmed and lowercased before the leading columns are compared. Domain mirrors live at `sources/gsheet/<name>.json`. Each contains a sorted array of unique hostname strings, e.g. `["example.org","www.example.org"]`. Ingest lowercases, trims, strips an HTTP(S) prefix, path and trailing dots, and retains the `www.` distinction. It rejects invalid hostnames, IP addresses, single labels and spaces. Internationalized hostnames need ASCII conversion support when supplied as Unicode. See `normalize_domain` and `build_rows` for exact handling. Later recipes can normalize further.

## Source directory

| Key | Name | Use and scope |
|---|---|---|
| A | `popup` | Candidate popup destinations. Subtract curation, apply the ledger and P, then inspect `dist/blocklist/popup.json`. `popup-curated.json` also contains KADhosts. |
| B | `traffic-quality-trackers` | Market data only. Read the [market split](#market-split) below. |
| C | `default-whitelist` | H and I filter the product list at `dist/whitelist/default.json`. C does not remove bulk targets. |
| D | `default-blocklist` | Deliberate subresource block appends. E and I veto them. Keep D and E disjoint. |
| E | `default-blocklist-not-to-add` | The tab `blocklist_but_do_not_add` excludes factory blocks for hosts and descendants. It also ships under `dist/standalone/` for a separate product block. Check the backend before choosing E. |
| F | `manual-whitelist` | Mirrored, cataloged and inspected for conflicts. No active whitelist recipe. |
| G | `manual-blocklist` | Same append logic as D. Neither D nor G supplies DNS candidates. |
| H | `omit-from-whitelist` | Exact host. Vetoes community, C, J and blanket upstream allows. Scoped exceptions can remain. |
| I | `omit-from-blocklist` | Restricted own-infrastructure list. Domain and descendants. Vetoes upstream blocks and appends, also removed from community, C and J. |
| J | `download-sites` | Normalize and filter through H and I before using for curation and subresource allowances. See [J details](#download-sites). |
| K | `whitelisted-domains-injection-enabled` | Standalone product data. |
| L | `tracking-whitelist` | Standalone product data. |
| M | `allow-request-domains` | Standalone destination list. Verify how the product pairs it with initiators. |
| N | `initiator-allowed-domains` | Standalone initiator list. |
| O | `rule101xtra` | Standalone product data. |
| P | `redirectors-affiliate` | Compile-time exclusion on covered unscoped navigation destinations, including descendants. May also feed package builders. No global allow rule. |
| Q | `omit-from-cosmetic` | Compile-time removal of matching keys and descendants in merged `specific.json` and `extended.json`. Parent keys, generic CSS and unhide data remain. |

K–O and E are copied byte-for-byte into `dist/standalone/<name>.json`. K–O do not join the network merge. P and Q are direct compile inputs. Inspect their mirrors and `state/review/compile-drops.json` even when the catalog has no matching source cell.

### Market split

Since 2026-10-01, B uses `advertiser-domains.php`. Its registry entry names the `USER_WHITELIST_DOMAINS` environment binding. The PHP fetcher sends `X-Whitelist-Token` and disables redirects for token-bearing requests. Do not print or commit the token. Market aliases supplied by the exporter, such as GB → UK or XX → empty, belong to the upstream contract. Verify the received rows when diagnosing a particular market.

1. Normalize each host. Deduplicate by lowercase market and normalized hostname. Restrict the output market key to lowercase letters, digits, underscore and hyphen. An empty key goes to `global`. The service can also supply an explicit global group. Without either input or any qualifying promotion, the split can omit `global.json`. Check products expecting a global baseline.
2. Promote a hostname present in at least three distinct non-global market groups to `global`. Count before building regional unions.
3. Union member markets into `latam`, `apac` and `nordics` using `$ROLLUPS` in the parser. A same-named market merges with the union. Missing groups disappear on a successful refresh. The number of files varies.
4. Compare `sources/traffic_quality/*.json` with `dist/traffic_quality/*.json` and the product's baseline `global.json` plus selected keys. A promotion or regional union can repeat a host across files. The total size is different from the raw pair count.

### Download sites

`build/curate/curate.php` additionally strips protocol, path, query, fragment, port, trailing dot and a leading `www.` from J rows reaching curation. Malformed rows produce warnings. After H and I, the same accepted domains feed both the curation set and `sanitized/download-sites.txt`. The generated ABP template is `@@||example.org^$subdocument,stylesheet,font,xmlhttprequest,media,websocket,other`.

Compile checks the anchored domain form and seven resource types, mapping `subdocument` to `sub_frame`, with priority 50 from `DL_ALLOW_PRIORITY`. `dist/whitelist/download-sites.json` is extracted from the verified rules. Losing the whole J list can fail compilation even if an empty input was deliberately accepted at ingest.

## Ingest decisions

- Check `SPECS` for the parser and thresholds. A configured input with no matching specification fails. An empty or `TBD` URL is skipped. A missing required token, bad response, empty body or mismatched header fails that input. Invalid rows are reported separately.
- When the previous mirror is nonempty, parsing zero accepted rows is held unless an intentional wipe is confirmed via `INGEST_FORCE`. This override is specific to that guard. It cannot fix a failing fetch or header.
- With a nonempty baseline, a **change in count** warns for C, E, F, I, J, P and Q. A and B warn on a change greater than 30% when the earlier count is at least 20. B compares the totals across output groups. A replacement at equal size can change membership without a size warning. Inspect the diff.
- A failed input retains its preceding mirror. Other successful updates can still be committed. For hosts and EasyList, use the distinct snapshot checks in [fetch_upstreams.php](../../build/ingest/fetch_upstreams.php).

## Historical aliases

The 2026-09-08 insertion of download sites shifted older I–M to J–N. On 2026-09-10 E was inserted and older E–N became F–O. P and Q were added in October. In curation reports `*_vetoed_by_G` means today's H and `*_vetoed_by_H` means today's I. The legacy `sheet-E` value in the conflict report's `whitelisted_via` refers to `manual-whitelist`, now F. Keep these serialized aliases distinct from current source letters.
