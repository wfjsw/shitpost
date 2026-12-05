import os, re, collections, json

root = 'operations/client-server'
entries = []
for dirpath, dirnames, filenames in os.walk(root):
    for fn in filenames:
        if not fn.endswith('.rs'):
            continue
        p = os.path.join(dirpath, fn)
        txt = open(p, encoding='utf-8').read()
        if 'GeneratedEndpoint::new' not in txt:
            continue
        ops = re.findall(r'OPERATION_(\d+)_OPERATION_IDS: &\[&str\] = &\[([^\]]*)\]', txt)
        ids = []
        for _, body in ops:
            ids += re.findall(r'"([^"]+)"', body)
        method = re.search(r'METHOD: &str = "([^"]+)"', txt)
        route = re.search(r'ROUTE_PATH: &str\s*=\s*"([^"]+)"', txt)
        auth = re.search(r'AUTH_REQUIRED: bool = (true|false)', txt)
        rel = os.path.relpath(p, root).replace(os.sep, '/')
        g = rel.split('/')[0]
        entries.append(dict(group=g, method=method.group(1) if method else '?',
                            route=route.group(1) if route else '?',
                            auth=auth.group(1) if auth else '?',
                            ops=ids, file=rel))

entries.sort(key=lambda e: (e['group'], e['method'], e['route']))

by = collections.defaultdict(list)
for e in entries:
    by[e['group']].append(e)
total_ids = 0
for g in sorted(by):
    es = sorted(by[g], key=lambda e: (e['method'], e['route']))
    n = sum(len(e['ops']) for e in es)
    total_ids += n
    print(f'=== {g}: {len(es)} endpoints, {n} opIds ===')
    for e in es:
        print(f'  {e["method"]:6} {e["route"]:62} auth={e["auth"]:5} {",".join(e["ops"])}')
print('TOTAL opIds:', total_ids)
allids = sorted({i for e in entries for i in e['ops']})
print('unique opIds:', len(allids))
os.makedirs('docs/design', exist_ok=True)
json.dump(entries, open('docs/design/operation-catalog.json', 'w', encoding='utf-8'), indent=1)
print('wrote docs/design/operation-catalog.json')