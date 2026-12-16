#!/usr/bin/env python3
"""Second pass over survey entries marked unreachable.

The first pass can mark an endpoint unreachable when the resolver or the
network is under burst load. This pass re-probes only those entries with lower
concurrency, a small jittered pause and a retry inside _request, then merges
the results back into src/web/cors-index.json.
"""

import concurrent.futures
import datetime
import importlib.util
import json
import random
import sys
import time

def load_survey(path):
    # The survey file runs main() only under __main__, importing it is safe.
    s = importlib.util.spec_from_file_location('survey', path)
    mod = importlib.util.module_from_spec(s)
    s.loader.exec_module(mod)
    return mod


def main():
    survey_path = '/root/work/mcp-lens/tools/cors-survey.py'
    index_path = sys.argv[1] if len(sys.argv) > 1 else '/root/work/mcp-lens/src/web/cors-index.json'
    workers = int(sys.argv[2]) if len(sys.argv) > 2 else 6
    cs = load_survey(survey_path)
    doc = json.load(open(index_path))
    todo = [u for u, r in doc['data'].items() if r.get('cors') == 'unreachable']
    print(f'rechecking {len(todo)} unreachable endpoints with {workers} workers', flush=True)
    if not todo:
        return

    def work(u):
        time.sleep(random.random() * 0.4)
        return u, cs.probe(u, 12)

    changed = 0
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for u, rec in ex.map(work, todo):
            done += 1
            if rec.get('cors') != 'unreachable':
                doc['data'][u] = rec
                changed += 1
            if done % 200 == 0:
                print(f'  rechecked {done}/{len(todo)}, recovered {changed}', flush=True)

    counts = {}
    for r in doc['data'].values():
        counts[r['cors']] = counts.get(r['cors'], 0) + 1
    doc['counts'] = counts
    doc['generated_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    doc['probe']['recheck'] = f'Second pass over entries marked unreachable, {workers} workers, jittered retry.'
    tmp = index_path + '.tmp'
    json.dump(doc, open(tmp, 'w'), separators=(',', ':'))
    import os
    os.replace(tmp, index_path)
    print('done. recovered', changed, 'counts', counts, flush=True)


if __name__ == '__main__':
    main()
