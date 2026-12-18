#!/usr/bin/env python3
"""Read-only audit of an Automated All In One List V2 checkout. Python >=3.9.
No fetch, DNS, credentials, Git writes, network calls, or PHP execution.
Checks the documented factory contract. See BLOCKLIST_FACTORY.md for scope.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
from collections import Counter
from pathlib import Path
import re
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(test, why):
    if not test:
        raise ValueError(why)


def read(path):
    try:
        return json.loads(path.read_bytes())
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path} at line {exc.lineno}") from exc


def child(base, rel):
    target = (base / rel).resolve()
    require(target.is_relative_to(base.resolve()), "Unexpected path outside input directory")
    return target


def verify_index(directory, index, label):
    require(index['schema'] == 1, f"Review {label} schema")
    hashes = {}
    for rel, info in index['artifacts'].items():
        require(rel.startswith('catalog/') == (label == 'Catalog'), f"Wrong index for {rel}")
        data = child(directory, rel).read_bytes()
        require(len(data) == info['bytes'] and sha(data) == info['sha256'],
                f"{label} bytes or SHA-256 mismatch in {rel}")
        hashes[rel] = info['sha256']
    # Index files and reserved static-rulesets are outside the artifact maps.
    folders = ['catalog'] if label == 'Catalog' else [
        'network', 'blocklist', 'cosmetic', 'derived', 'standalone', 'traffic_quality', 'whitelist'
    ]
    actual = {p.relative_to(directory).as_posix() for folder in folders
              for p in (directory / folder).rglob('*') if p.is_file() and not p.name.startswith('.')}
    actual.discard('catalog/catalog.json')
    diff = set(hashes) ^ actual
    if diff:
        raise ValueError(f"{label} inventory mismatch at {sorted(diff)[0]}")
    packed = json.dumps(hashes, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    require(hashes and sha(packed.encode()) == index['version'], f"{label} version mismatch")
    print(f"{label} · {len(hashes)} artifacts verified · {index['version']}")


def parents(host):
    parts = host.lower().rstrip('.').split('.')
    return {'.'.join(parts[i:]) for i in range(len(parts) - 1)}


def verify_rules(root, manifest):
    dist = root / 'dist'
    rules = read(dist / 'network/rules.json')
    counts = manifest['counts']
    totals = Counter(r['action']['type'] for r in rules)
    require(totals == counts['network_rules_by_action'] and
            len(rules) == counts['network_rules_total'] == manifest['artifacts']['network/rules.json']['count'],
            'Canonical rule counts disagree with manifest')
    bands = {'redirect': (11000, 21000), 'block': (21000, 31000),
             'modifyHeaders': (31000, 41000), 'allow': (41000, 51000),
             'allowAllRequests': (51000, 91000)}
    ids = set()
    redirects = 0
    for r in rules:
        kind, ident = r['action']['type'], r['id']
        require(kind in bands, f"Review unknown action {kind}")
        low, high = bands[kind]
        require(type(ident) is int and low <= ident < high and ident not in ids,
                f"Band or uniqueness failure for {kind} ID {ident}")
        ids.add(ident)
        if kind == 'redirect':
            require(r['action']['redirect'].get('regexSubstitution') ==
                    r'chrome-extension://__EXT_ID__/pages/popup-tracker.html?url=\0',
                    f"Review redirect substitution in rule {ident}")
            redirects += 1
    if totals['allow'] and totals['block']:
        lowest = min(r['priority'] for r in rules if r['action']['type'] == 'allow')
        highest = max(r['priority'] for r in rules if r['action']['type'] == 'block')
        require(lowest > highest, 'Review allow and block priorities')
    require(redirects > 0, 'No redirect placeholders found')
    unsafe = totals['redirect'] + totals['modifyHeaders']
    regex = sum('regexFilter' in r['condition'] for r in rules)
    require(unsafe == counts['unsafe_rules'] and regex == counts['regex_rules'], 'Budget counters differ')
    for key, actual, cap in [('total_rules', len(rules), 30000), ('unsafe_rules', unsafe, 5000),
                             ('regex_rules', regex, 1000)]:
        require(manifest['budgets'][key] == cap and actual <= cap, f"Review budget {key}")
    print(f"Network · {len(rules)} rules · {dict(totals)} · {10000-totals['block']} unused block IDs")
    return rules


def verify_catalog(root, manifest, rules):
    dist = root / 'dist'
    catalog = read(dist / 'catalog/catalog.json')
    require(catalog['built_from']['dist_manifest_version'] == manifest['version'],
            'Catalog generation differs. Inspect the catalog commit or use --canonical-only.')
    verify_index(dist, catalog, 'Catalog')
    # F can change without affecting the canonical version or sanitized provenance.
    # Check all domain mirrors with raw cells, including F. B, P and Q have none.
    mirrors = root / 'sources/gsheet'
    expected = {p.stem for p in mirrors.glob('*.json')} - {'redirectors-affiliate', 'omit-from-cosmetic'}
    indexed = {k[7:] for k, v in catalog['sources'].items() if k.startswith('gsheet-') and v['raw']}
    require(expected == indexed, 'Review domain mirrors and raw catalog coverage')
    for name in sorted(expected):
        mirror = mirrors / f'{name}.json'
        key = f'gsheet-{name}'
        cell = catalog['sources'][key]['raw']['domains']
        rel = f'catalog/raw/{key}/domains.json'
        require(cell['path'] == rel and rel in catalog['artifacts'], f"Review catalog path for {key}")
        require(mirror.read_bytes() == (dist / rel).read_bytes(), f"Stale raw catalog cell for {key}")
    for kind in manifest['counts']['network_rules_by_action']:
        subset = read(dist / f'catalog/merged/rules/{kind}.json')
        require(subset == [r for r in rules if r['action']['type'] == kind],
                f"Catalog action slice differs for {kind}")


def votes(path):
    with path.open(encoding='utf-8', newline='') as f:
        rows = csv.reader(f)
        require(next(rows, None) == ['domain', 'count'], f"Check CSV header in {path.name}")
        seen = set()
        for i, row in enumerate(rows, 2):
            require(len(row) == 2 and re.fullmatch(r'[a-z0-9][a-z0-9.-]*', row[0])
                    and re.fullmatch(r'[1-9][0-9]*', row[1]) and row[0] not in seen,
                    f"Invalid or duplicate CSV row in {path.name} at line {i}")
            seen.add(row[0])
            yield row[0], int(row[1])


def verify_votes(root, never, veto, default):
    dist = root / 'dist'
    valid = root / 'sanitized'
    raw = root / 'sources/extension/whitelist/raw'
    merged = Counter()
    files = sorted(raw.glob('extension-*.csv'))
    registry = (root / 'sources/upstream.yml').read_text(encoding='utf-8')
    block = registry.partition('\nextension_endpoints:')[2]
    block = re.split(r'^\w+:\s*$', block, maxsplit=1, flags=re.M)[0]
    ids = re.findall(r"^  - id:\s*[\"']?(\d+)[\"']?\s*$", block, re.M)
    require(ids and len(ids) == len(set(ids)), 'Check exporter IDs in sources/upstream.yml')
    require({p.name for p in files} == {f'extension-{i}.csv' for i in ids},
            'Registered exporter IDs and extension-*.csv files differ')
    for path in files:
        for domain, count in votes(path):
            merged[domain] += count
    require(dict(votes(raw / 'all-extension.csv')) == merged, 'Merged vote counts disagree')
    eligible = {d for d, v in merged.items() if v >= 50}
    require(eligible == set(read(valid / 'extension/user-whitelist-raw.json')), 'Review vote threshold')
    for name, pool in [('community', eligible), ('default', default)]:
        kept = {d for d in pool if d not in veto and not parents(d) & never}
        require(kept == set(read(dist / f'whitelist/{name}.json')), f"Review {name} H/I filtering")
        if name == 'community':
            require(kept == set(read(valid / 'extension/user-whitelist.json')), 'Curated votes differ')
            print(f"Votes · {len(files)} source files · {len(eligible)} at threshold · {len(kept)} published")


def hostname(value):
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if len(value) > 253 or not re.fullmatch(label + r'(?:\.' + label + ')+', value):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return False


def expected_downloads(rows, veto, never):
    """An independent check of both uses of J, starting at the input mirror."""
    accepted = set()
    for row in rows:
        host = re.sub(r'^[a-z][a-z0-9+.-]*://', '', row.strip().lower().rstrip('.'))
        host = re.split(r'[/?#]', host, maxsplit=1)[0]
        host = re.sub(r':\d+$', '', host).rstrip('.').removeprefix('www.')
        if hostname(host) and host not in veto and not parents(host) & never:
            accepted.add(host)
    return accepted


def verify_policy(root, manifest, rules):
    dist = root / 'dist'
    sheets = root / 'sources/gsheet'
    valid = root / 'sanitized'

    def sheet(name):
        return set(read(sheets / (name + '.json')))

    never, veto = sheet('omit-from-blocklist'), sheet('omit-from-whitelist')
    delegated = sheet('default-blocklist-not-to-add')
    downloads = set(read(dist / 'whitelist/download-sites.json'))
    require(downloads == expected_downloads(sheet('download-sites'), veto, never),
            'J differs from the normalized source after H/I filtering')
    curation = set(read(valid / 'curation-set.json'))
    require(curation == never | delegated | downloads and len(curation) == manifest['counts']['curation_set']
            and curation == set(read(dist / 'derived/to-filter-out-domains-set.json')),
            'Review active curation union I + E + filtered J')
    verify_votes(root, never, veto, sheet('default-whitelist'))
    for name in ('default-blocklist-not-to-add', 'whitelisted-domains-injection-enabled',
                 'tracking-whitelist', 'allow-request-domains', 'initiator-allowed-domains', 'rule101xtra'):
        require((sheets / f'{name}.json').read_bytes() == (dist / f'standalone/{name}.json').read_bytes(),
                f"Standalone copy differs for {name}")
    jtypes = {'font', 'media', 'other', 'stylesheet', 'sub_frame', 'websocket', 'xmlhttprequest'}
    allows = [r['condition'].get('urlFilter') for r in rules if r['action']['type'] == 'allow'
              and r['priority'] == 50 and set(r['condition'].get('resourceTypes', [])) == jtypes]
    lane = read(valid / 'download-sites/allow.json')
    require(Counter(r['condition']['urlFilter'] for r in lane) == Counter(allows) and all(
        r['action']['type'] == 'allow' and r['priority'] == 50 and
        set(r['condition']['resourceTypes']) == jtypes
        for r in lane), 'Review sanitized J lane')
    require(downloads and len(allows) == len(downloads) and set(allows) == {'||'+d+'^' for d in downloads},
            'Review J scope, priority or domains')
    p, q = sheet('redirectors-affiliate'), sheet('omit-from-cosmetic')
    a = set(read(dist / 'blocklist/popup.json'))
    union = set(read(dist / 'blocklist/popup-curated.json'))
    require(p, 'Review empty P redirectors-affiliate mirror')
    require(q, 'Review empty Q omit-from-cosmetic mirror')
    require(a <= union and not any(parents(d) & p for d in union), 'Review popup sets or P')
    # Check concrete requestDomains on the covered paths, including retained parent rules.
    protected = never | delegated
    for rule in rules:
        if rule['action']['type'] not in ('block', 'redirect'):
            continue
        c = rule['condition']
        nav = rule['action']['type'] == 'redirect' or 'main_frame' in c.get('resourceTypes', [])
        check_p = nav and 'initiatorDomains' not in c
        targets = set(c.get('requestDomains', []))
        if not targets:
            continue
        exclusions = set(c.get('excludedRequestDomains', []))
        covered = protected | p if check_p else protected
        for d in targets:
            if parents(d) & covered:
                raise ValueError(f"Review E/I or P destination in rule {rule['id']}")
        if check_p and (rule['action']['type'] == 'redirect' or c.get('resourceTypes') == ['main_frame']):
            for d in p:
                if parents(d) & targets and not parents(d) & exclusions:
                    raise ValueError(f"Review P parent exclusion in rule {rule['id']}")
    for name in ('specific', 'extended'):
        require(not any(parents(d) & q for d in read(dist / f'cosmetic/{name}.json')),
                f"Q key remains in {name}")
    markets = {x.name for x in (root / 'sources/traffic_quality').glob('*.json')}
    require(markets and markets == {x.name for x in (dist / 'traffic_quality').glob('*.json')},
            'Review per-market input and output inventories')
    if 'global.json' not in markets:
        print('NOTICE · no global.json was produced. Check consumers that require a baseline.')
    for name in markets:
        require((root / 'sources/traffic_quality'/name).read_bytes() == (dist / 'traffic_quality'/name).read_bytes(),
                f"Market copy differs in {name}")
    print(f"Lists · curation {len(curation)} · E {len(delegated)} · J {len(downloads)} · P {len(p)} · Q {len(q)}")
    print(f"Popup · A {len(a)} · A + KADhosts {len(union)} · market files including rollups {len(markets)}")


def trace(root, rules, host, canonical_only):
    """Report named candidates only. An entry can be an exclusion or an initiator."""
    host = host.strip().lower().rstrip('.')
    require(hostname(host), 'Supply an ASCII hostname only')
    keys = parents(host)
    print(f"\n{host} · literal host and parent references only. No browser decision inferred.")
    paths = ['sources/gsheet/*.json', 'sanitized/gsheet/popup.json', 'sanitized/curation-set.json',
             'dist/blocklist/*.json', 'dist/whitelist/*.json', 'dist/cosmetic/*.json']
    if not canonical_only:
        paths.extend(['dist/catalog/raw/*/domains.json', 'dist/catalog/curated/*/domains.json'])
    for pattern in paths:
        for path in sorted(root.glob(pattern)):
            hits = keys.intersection(read(path))
            if hits:
                print(' ', path.relative_to(root), sorted(hits))
    # The ledger writer emits one domain per line. Avoid materializing the whole ledger.
    ledger_path = root / 'state/domain-ledger.json'
    row = None
    prefix = (json.dumps(host) + ':').encode()
    with ledger_path.open('rb') as f:
        for line in f:
            if line.startswith(prefix):
                row = json.loads(line[len(prefix):].rstrip(b', \r\n'))
                break
    print('  Exact ledger row', row or 'absent')
    curation = read(root / 'state/review/curation-drops.json')
    for key in ('sheet_a_dropped', 'user_whitelist_vetoed_by_G', 'user_whitelist_vetoed_by_H',
                'download_sites_vetoed_by_G', 'download_sites_vetoed_by_H'):
        if host in curation[key]:
            label = {'_G': 'current H', '_H': 'current I'}.get(key[-2:], 'A')
            print('  curation-drops.json', key, label)
    drops = read(root / 'state/review/compile-drops.json')
    if host in drops['sheet_a_dead_dropped']:
        print('  compile-drops.json sheet_a_dead_dropped')
    for key in ['redirectors_affiliate_dropped', 'omit_from_cosmetic_dropped']:
        for branch, items in drops[key].items():
            if isinstance(items, (list, dict)) and keys.intersection(items):
                print('  compile-drops.json', key, branch, sorted(keys.intersection(items)))
    found = 0
    for r in rules:
        c = r['condition']
        axes = [key for key in ('requestDomains','excludedRequestDomains','initiatorDomains',
                                'excludedInitiatorDomains') if keys.intersection(c.get(key, []))]
        m = re.match(r'^\|\|([a-z0-9.-]+)(?:\^|/|$)', c.get('urlFilter','').lower())
        if m and m.group(1) in keys:
            axes.append('urlFilter anchor')
        if axes:
            found += 1
            if found <= 20:
                print('  Rule', r['id'], r['action']['type'], 'priority', r['priority'], axes,
                      'conditions', sorted(c), 'types', c.get('resourceTypes', 'implicit'))
    print(f"  Named rule candidates {found} (first 20 shown). Inspect full filters, context and product overrides.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, nargs='?', default=Path(__file__).resolve().parents[2],
                        help='Factory V2 root (default is this checkout)')
    parser.add_argument('--canonical-only', action='store_true',
                        help='Skip the catalog, e.g. after the canonical commit and before catalog publication')
    parser.add_argument('--host', action='append', default=[], help='ASCII hostname for local tracing, repeatable')
    parser.add_argument('--expect-version', help='Expected full dist manifest version, if independently known')
    args = parser.parse_args()
    root = args.root.resolve()
    dist = root / 'dist'
    manifest = read(dist / 'manifest.json')
    print('Factory generation ·', manifest['generated_at'])
    if args.expect_version is not None:
        require(manifest['version'] == args.expect_version, 'Unexpected factory version')
    verify_index(dist, manifest, 'Manifest')
    prov = root / 'sanitized/provenance.json'
    require(sha(prov.read_bytes()) == manifest['sanitized_provenance'], 'Sanitized provenance stamp differs')
    inputs = read(prov)
    expected = {f'sources/gsheet/{x}.json' for x in (
        'omit-from-whitelist', 'omit-from-blocklist', 'download-sites', 'default-blocklist-not-to-add', 'popup')}
    expected.add('sources/extension/whitelist/raw/all-extension.csv')
    expected.update(f'sources/hosts/{x}.txt' for x in ('anudeep', 'peterlowe', 'adguarddns', 'kadhosts'))
    expected.update(p.relative_to(root).as_posix() for p in (root / 'sources/easylist').rglob('*') if p.is_file())
    if set(inputs) != expected:
        raise ValueError(f"Review curation input inventory at {sorted(set(inputs) ^ expected)[0]}")
    for key, digest in inputs.items():
        path = child(root, key)
        require(path.is_file() and sha(path.read_bytes()) == digest, f"Check curation input {key}")
    print(f"Provenance · {len(inputs)} registered inputs verified")
    rules = verify_rules(root, manifest)
    verify_policy(root, manifest, rules)
    if args.canonical_only:
        print('Catalog skipped by request')
    else:
        verify_catalog(root, manifest, rules)
    for host in args.host:
        trace(root, rules, host, args.canonical_only)
    print('PASS · selected offline checks. Freshness, live services and browser behavior remain unverified.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, csv.Error) as exc:
        sys.exit(f'CHECK FAILED · {exc}')
