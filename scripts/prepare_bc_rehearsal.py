"""Generate reproducible B/C rehearsal inputs; never claim real acceptance."""
import csv
import hashlib
import json
import platform
import random
import shutil
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / 'datasets/acceptance/bc-rehearsal-v1'
if out.exists():
    raise SystemExit('Version exists; refusing overwrite')
out.mkdir(parents=True)
rng = random.Random(20261118)
classes = ['security_camera', 'office_mobile_terminal', 'generic_iot_sensor']
fields = ['device_uuid','true_type','mac','ip','owner_org_id','space_id','building','room','is_shadow','truth_source','synthetic','physical_group','split']
with (out / 'campus_ledger.csv').open('w',newline='',encoding='utf-8') as f:
    w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
    for i in range(12000):
        group=f'sim-device-{i:05d}'
        w.writerow(dict(device_uuid=group,true_type=rng.choices(classes,[.5,.35,.15])[0],mac=f'02:ca:{(i>>24)&255:02x}:{(i>>16)&255:02x}:{(i>>8)&255:02x}:{i&255:02x}',ip=f'10.{64+i//65536}.{(i//256)%256}.{i%256}',owner_org_id=f'sim-org-{i%12}',space_id=f'sim-space-{i%300}',building=f'SIM-B{i%20:02d}',room=str(100+i%50),is_shadow=i%20==0,truth_source='synthetic_scenario_not_campus_gold',synthetic=True,physical_group=group,split=('train' if i%10<6 else 'dev' if i%10<8 else 'test')))
services=['NetApp','Suricata','Wazuh','PacketFence-CoA','Cilium-eBPF','OpenZiti','immudb','Milvus','vLLM','Keycloak','PostgreSQL','Kafka','NATS']
(out/'connections.template.json').write_text(json.dumps({'schema':'acceptance-intake-v1','services':[{'name':s,'endpoint':None,'credential_env':None,'ca_path':None,'sandbox':None,'status':'not_configured','evidence':None} for s in services]},indent=2),encoding='utf-8')
checks=[]
for mode in ['d1-center','d2-edge','d3-hybrid','d4-airgap']:
    checks.append({'id':'boot-'+mode,'status':'not_run','required_evidence':['hardware inventory','rendered configuration','process startup log','readiness response','restart recovery log']})
for name,evidence in {
 'kafka-rf3-tls':['three independent broker hosts','24 partitions RF=3 minISR>=2 metadata','TLS hostname and CA validation','reject untrusted client','acks=all delivery receipts'],
 'capacity':['12000-device input manifest','arrival-rate schedule and concurrency','CPU/RAM/disk/network metrics','latency histogram and errors','published/consumed unique ID reconciliation'],
 'chaos-single-broker':['baseline offsets','one broker outage timestamp','ISR transitions','consumer progress and ID reconciliation','recovery duration'],
 'chaos-below-minisr':['two broker outage timestamps','write rejection evidence','outbox retained records','recovery and replay reconciliation'],
 'chaos-dependencies':['isolated target list','timeout and retry evidence','rollback evidence','recovery readiness']}.items():
    checks.append({'id':name,'status':'not_run','required_evidence':evidence})
(out/'acceptance_matrix.json').write_text(json.dumps({'synthetic_inputs':True,'acceptance_passed':False,'checks':checks},indent=2),encoding='utf-8')
(out/'environment.json').write_text(json.dumps({'platform':platform.platform(),'docker_cli':shutil.which('docker'),'kubectl_cli':shutil.which('kubectl'),'note':'CLI availability is not cluster readiness'},indent=2),encoding='utf-8')
files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()}
(out/'manifest.json').write_text(json.dumps({'seed':20261118,'rows':12000,'synthetic':True,'acceptance_eligible':False,'sha256':files},indent=2),encoding='utf-8')
print(out)
