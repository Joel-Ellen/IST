"""Explicitly synthetic probe sidecar; never use for real-data acceptance."""
import hashlib
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
source = ROOT / 'datasets/prepared/unsw2016-full-device-heldout-v1/samples.jsonl'
out = ROOT / 'datasets/simulated/probe-scenarios-v1'
out.mkdir(parents=True, exist_ok=True)
target = out / 'probe_results.jsonl'
if target.exists():
    raise SystemExit('Output exists; choose a new version')
counts = {}
with source.open(encoding='utf-8') as src, target.open('w', encoding='utf-8') as dst:
    for line in src:
        row = json.loads(line)
        obs = row['observation']
        group = obs['meta']['physical_group']
        rng = random.Random(int(hashlib.sha256(('probe-v1:' + group).encode()).hexdigest(), 16))
        # Shared, overlapping service profiles, independent of the class label.
        profile = rng.choice(['http', 'http_auth', 'http_gateway', 'closed'])
        rng = random.Random(int(hashlib.sha256(('probe-v1:' + row['device_uuid']).encode()).hexdigest(), 16))
        response = []
        if rng.random() > .20 and profile != 'closed':
            if profile.startswith('http'):
                response = [{'http_status': 401 if profile == 'http_auth' else 200,
                             'http_server_header': rng.choice(['nginx', 'lighttpd', 'embedded']),
                             'http_title': rng.choice(['Device Management', 'Home', 'Login'])}]
            else:
                response = [{'http_title': 'Service discovery gateway'}]
        counts['responding' if response else 'timeout_or_closed'] = counts.get('responding' if response else 'timeout_or_closed', 0) + 1
        dst.write(json.dumps({'device_uuid': row['device_uuid'], 'split': row['split'],
                              'synthetic': True, 'probe_results': response,
                              'profile': profile, 'truth_used': False}) + '\n')
(out / 'manifest.json').write_text(json.dumps({'synthetic': True, 'acceptance_eligible': False,
    'seed': 'sha256:probe-v1', 'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
    'counts': counts, 'limitations': 'Illustrative HTTP response scenarios; not measured device protocols; gateway profile is illustrative; not empirical fit. No class labels used.'}, indent=2), encoding='utf-8')
print(counts)
