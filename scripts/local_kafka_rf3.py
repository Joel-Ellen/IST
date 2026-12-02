"""Owned loopback Kafka RF3 experiment; no cross-host HA claim."""
import base64,json,os,secrets,shutil,socket,subprocess,time
from pathlib import Path
from confluent_kafka import Producer,Consumer
from confluent_kafka.admin import AdminClient,NewTopic
root=Path(__file__).resolve().parents[1]
run=root/'var/local-lab'/('rf3-'+secrets.token_hex(5));run.mkdir(parents=True)
runtime=root/'var/tmp/verify/kafka_2.13-3.9.1/libs/*'
j=shutil.which('java')
p=subprocess.run([j,'-XshowSettings:properties','-version'],capture_output=True,text=True,timeout=15)
home=next(x.split('=',1)[1].strip() for x in p.stderr.splitlines() if x.strip().startswith('java.home ='))
j=str(Path(home)/'bin/java.exe')
def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
ports=[port() for _ in range(6)]
assert len(set(ports))==6
voters=','.join(f'{i+1}@127.0.0.1:{ports[i+3]}' for i in range(3))
cluster=base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip('=')
cmd=[j,'-Xms128m','-Xmx512m','-cp',str(runtime)]
processes=[];logs=[];report={'scope':'single-host RF3 plaintext lab','passed':False}
try:
 for i in range(3):
  node=run/str(i+1);node.mkdir();cfg=node/'server.properties'
  cfg.write_text('\n'.join(['process.roles=broker,controller',f'node.id={i+1}',f'controller.quorum.voters={voters}',f'listeners=PLAINTEXT://127.0.0.1:{ports[i]},CONTROLLER://127.0.0.1:{ports[i+3]}',f'advertised.listeners=PLAINTEXT://127.0.0.1:{ports[i]}','controller.listener.names=CONTROLLER','inter.broker.listener.name=PLAINTEXT','listener.security.protocol.map=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT',f'log.dirs={(node/"data").as_posix()}','num.partitions=24','log.index.size.max.bytes=1048576','default.replication.factor=3','min.insync.replicas=2','offsets.topic.replication.factor=3','transaction.state.log.replication.factor=3','transaction.state.log.min.isr=2','group.initial.rebalance.delay.ms=0']))
  log=(node/'broker.log').open('wb');logs.append(log)
  subprocess.run(cmd+['kafka.tools.StorageTool','format','-t',cluster,'-c',str(cfg)],stdout=log,stderr=log,check=True,timeout=60)
  processes.append(subprocess.Popen(cmd+['kafka.Kafka',str(cfg)],stdout=log,stderr=log,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)))
 bootstrap=','.join(f'127.0.0.1:{p}' for p in ports[:3]);a=AdminClient({'bootstrap.servers':bootstrap})
 deadline=time.monotonic()+90
 while True:
  try:
   if len(a.list_topics(timeout=3).brokers)==3:break
  except Exception:pass
  if time.monotonic()>deadline:raise RuntimeError('3 broker readiness timeout')
  time.sleep(1)
 topic='lab.rf3.'+secrets.token_hex(4)
 a.create_topics([NewTopic(topic,24,3,config={'min.insync.replicas':'2'})])[topic].result(30)
 time.sleep(5)
 metadata=a.list_topics(topic,timeout=10).topics[topic]
 assert all(len(p.replicas)==3 and len(p.isrs)==3 for p in metadata.partitions.values())
 report['partitions']={str(k):{'replicas':p.replicas,'isr':p.isrs} for k,p in metadata.partitions.items()}
 producer=Producer({'bootstrap.servers':bootstrap,'acks':'all','enable.idempotence':True,'delivery.timeout.ms':30000})
 errors=[]
 def delivered(err,msg):
  if err:errors.append(str(err))
 for batch in range(2):
  if batch==1:
   processes[0].terminate();processes[0].wait(20);time.sleep(8)
  for i in range(batch*100,(batch+1)*100):producer.produce(topic,key=str(i),value=str(i),on_delivery=delivered)
  assert producer.flush(40)==0 and not errors,errors
 consumer=Consumer({'bootstrap.servers':bootstrap,'group.id':'lab-'+secrets.token_hex(6),'auto.offset.reset':'earliest','enable.auto.commit':False})
 try:
  consumer.subscribe([topic]);seen=set();deadline=time.monotonic()+60
  while len(seen)<200 and time.monotonic()<deadline:
   msg=consumer.poll(1)
   if msg and not msg.error():seen.add(int(msg.value()))
  assert seen==set(range(200)),len(seen)
 finally:consumer.close()
 report.update(passed=True,unique_received=len(seen),single_broker_outage=True,tls_tested=False)
finally:
 for p in processes:
  if p.poll() is None:
   p.terminate()
   try:p.wait(20)
   except subprocess.TimeoutExpired:p.kill();p.wait(10)
 for log in logs:log.close()
 (run/'result.json').write_text(json.dumps(report,indent=2))
 print(run);print(json.dumps({k:v for k,v in report.items() if k!='partitions'}))
