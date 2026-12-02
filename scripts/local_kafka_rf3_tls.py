"""Owned loopback Kafka RF3 experiment; no cross-host HA claim."""
import base64,json,os,secrets,shutil,socket,subprocess,time,ssl
from pathlib import Path
from local_kafka_pki import create_pki, verify_controllers, remove_private_keys
from confluent_kafka import Producer,Consumer,KafkaException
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
openssl=shutil.which('openssl')
acl_enabled=os.getenv('IST_VERIFY_KAFKA_ACL') == '1'
cert=create_pki(run,openssl,('writer','reader','outsider') if acl_enabled else ())
security={'security.protocol':'SSL','ssl.ca.location':str(cert),'ssl.endpoint.identification.algorithm':'https'}
if acl_enabled:
 security.update({'ssl.certificate.location':str(run/'1/node.pem'),'ssl.key.location':str(run/'1/node.key')})
cmd=[j,'-Xms128m','-Xmx512m','-cp',str(runtime)]
processes=[];logs=[];report={'scope':'single-host RF3 TLS lab','passed':False}
try:
 for i in range(3):
  node=run/str(i+1);node.mkdir(exist_ok=True);cfg=node/'server.properties'
  cfg.write_text('\n'.join(['process.roles=broker,controller',f'node.id={i+1}',f'controller.quorum.voters={voters}',f'listeners=SSL://127.0.0.1:{ports[i]},CONTROLLER://127.0.0.1:{ports[i+3]}',f'advertised.listeners=SSL://127.0.0.1:{ports[i]}','controller.listener.names=CONTROLLER','listener.name.controller.ssl.client.auth=required','inter.broker.listener.name=SSL','listener.security.protocol.map=CONTROLLER:SSL,SSL:SSL',f'log.dirs={(node/"data").as_posix()}','ssl.keystore.type=PEM',f'ssl.keystore.certificate.chain={(node/"node.pem").read_text().strip().replace(chr(10), chr(92)+"n")}',f'ssl.keystore.key={(node/"node.key").read_text().strip().replace(chr(10), chr(92)+"n")}','ssl.truststore.type=PEM',f'ssl.truststore.certificates={cert.read_text().strip().replace(chr(10), chr(92)+"n")}', 'num.partitions=24','log.index.size.max.bytes=1048576','default.replication.factor=3','min.insync.replicas=2','offsets.topic.replication.factor=3','transaction.state.log.replication.factor=3','transaction.state.log.min.isr=2','group.initial.rebalance.delay.ms=0']))
  if acl_enabled:
   with cfg.open('a') as auth_cfg:
    auth_cfg.write('\nssl.client.auth=required\nauthorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer\nallow.everyone.if.no.acl.found=false\nsuper.users='+';'.join(f'User:CN=ist-kafka-node-{n}' for n in range(1,4))+'\n')
  log=(node/'broker.log').open('wb');logs.append(log)
  subprocess.run(cmd+['kafka.tools.StorageTool','format','-t',cluster,'-c',str(cfg)],stdout=log,stderr=log,check=True,timeout=60)
  processes.append(subprocess.Popen(cmd+['kafka.Kafka',str(cfg)],stdout=log,stderr=log,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)))
 bootstrap=','.join(f'127.0.0.1:{p}' for p in ports[:3]);a=AdminClient({**security,'bootstrap.servers':bootstrap})
 deadline=time.monotonic()+90
 while True:
  try:
   if len(a.list_topics(timeout=3).brokers)==3:break
  except Exception:pass
  if time.monotonic()>deadline:raise RuntimeError('3 broker readiness timeout')
  time.sleep(1)
 report['controller_tls']=verify_controllers(run,ports[3:])
 if acl_enabled:
  from local_kafka_acl import run_acl
  report['business_tls']=verify_controllers(run,ports[:3],listener_label='brokers')
  authorization=run_acl({**security,'bootstrap.servers':bootstrap},run)
  report.update(scope='single-host Kafka RF3 mTLS and ACL',authorization=authorization,passed=authorization['passed'])
  if os.getenv('IST_VERIFY_KAFKA_ACL_CHAOS') == '1':
   from local_kafka_acl import run_acl_outbox_recovery
   report['passed']=False
   recovery=run_acl_outbox_recovery({**security,'bootstrap.servers':bootstrap},run,processes,cmd,logs)
   report.update(scope='single-host Kafka RF3 mTLS ACL and application outbox recovery',outbox_recovery=recovery,passed=recovery['passed'])
  raise SystemExit(0 if report['passed'] else 1)
 if os.getenv('IST_VERIFY_KAFKA_INGESTION') == '1':
  from local_kafka_ingestion import run_ingestion

  ingestion=run_ingestion({**security,'bootstrap.servers':bootstrap},run)
  report.update(scope='single-host application ingestion to Kafka TLS',
                ingestion=ingestion,passed=ingestion['passed'])
  raise SystemExit(0 if report['passed'] else 1)
 if os.getenv('IST_VERIFY_APP_KAFKA') == '1':
  from campus_aegis.core.config import load_settings
  from campus_aegis.core.events import EventBusTopic
  from campus_aegis.platform.kafka_admin import manage_topics

  for deployment in sorted((root/'config/deployment').glob('*.yaml')):
   settings=load_settings(mode=deployment.stem)
   settings.app.runtime_profile='production'
   settings.bus.kafka_bootstrap_servers=bootstrap
   settings.bus.kafka_security_protocol='SSL'
   settings.bus.kafka_ssl_ca_location=str(cert)
   topics=[topic.value for topic in EventBusTopic if topic != EventBusTopic.COMMAND_LOW_LATENCY]
   for attempt in range(5):
    try:
     preflight=manage_topics(settings,topics,provision=True)
     break
    except Exception as exc:
     cause=exc.__cause__
     if attempt==4 or cause is None or 'UNKNOWN_TOPIC_OR_PART' not in str(cause):
      raise
     time.sleep(2)
   report.setdefault('application_kafka_preflight',{})[deployment.stem]=preflight
  report.update(scope='application Kafka topic preflight over TLS',passed=True)
  raise SystemExit(0)
 ctx=ssl.create_default_context(cafile=str(cert))
 with ctx.wrap_socket(socket.socket(),server_hostname='127.0.0.1') as sock:sock.settimeout(5);sock.connect(('127.0.0.1',ports[0]))
 try:
  with ssl.create_default_context().wrap_socket(socket.socket(),server_hostname='127.0.0.1') as sock:sock.settimeout(5);sock.connect(('127.0.0.1',ports[0]))
 except ssl.SSLCertVerificationError:report['untrusted_ca_rejected']=True
 else:raise AssertionError('Untrusted CA accepted')
 topic='lab.rf3.'+secrets.token_hex(4)
 for attempt in range(5):
  try:
   a.create_topics([NewTopic(topic,24,3,config={'min.insync.replicas':'2'})])[topic].result(30)
   break
  except KafkaException as exc:
   if exc.args[0].name() == 'TOPIC_ALREADY_EXISTS':
    break
   if attempt==4 or exc.args[0].name() not in {'_DESTROY_BROKER','NOT_CONTROLLER'}:
    raise
   time.sleep(2)
   a=AdminClient({**security,'bootstrap.servers':bootstrap})
 time.sleep(5)
 metadata=a.list_topics(topic,timeout=10).topics[topic]
 assert all(len(p.replicas)==3 and len(p.isrs)==3 for p in metadata.partitions.values())
 report['partitions']={str(k):{'replicas':p.replicas,'isr':p.isrs} for k,p in metadata.partitions.items()}
 if os.getenv('IST_VERIFY_KAFKA_OUTBOX') == '1':
  from local_kafka_outbox_recovery import run_outbox_recovery

  def stop_brokers():
   for process in processes:
    process.terminate()
   for process in processes:
    process.wait(20)

  def restart_brokers():
   for index in range(3):
    config=run/str(index+1)/'server.properties'
    processes[index]=subprocess.Popen(cmd+['kafka.Kafka',str(config)],stdout=logs[index],
                                      stderr=logs[index],creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
   deadline=time.monotonic()+90
   while time.monotonic()<deadline:
    try:
     partitions=a.list_topics(topic,timeout=3).topics[topic].partitions
     if len(partitions)==24 and all(len(p.isrs)==3 for p in partitions.values()):
      return
    except Exception:
     pass
    time.sleep(1)
   raise RuntimeError('Kafka restart did not recover full ISR')

  outbox=run_outbox_recovery({**security,'bootstrap.servers':bootstrap},topic,run,
                             stop_brokers,restart_brokers)
  report.update(scope='application outbox recovery over Kafka TLS',outbox=outbox,passed=True)
  raise SystemExit(0)
 if os.getenv('IST_VERIFY_KAFKA_CAPACITY') == '1':
  from local_kafka_capacity import run_capacity

  capacity=run_capacity({**security,'bootstrap.servers':bootstrap},topic)
  report.update(scope='single-host Kafka RF3 TLS capacity baseline',
                capacity=capacity,passed=capacity['passed'])
  raise SystemExit(0 if report['passed'] else 1)
 producer=Producer({**security,'bootstrap.servers':bootstrap,'acks':'all','enable.idempotence':True,'delivery.timeout.ms':30000})
 errors=[]
 def delivered(err,msg):
  if err:errors.append(str(err))
 for batch in range(2):
  if batch==1:
   processes[0].terminate();processes[0].wait(20);time.sleep(8)
  for i in range(batch*100,(batch+1)*100):producer.produce(topic,key=str(i),value=str(i),on_delivery=delivered)
  assert producer.flush(40)==0 and not errors,errors
 # A second failure also removes controller quorum in this combined-node topology.
 processes[1].terminate()
 processes[1].wait(20)
 outage=Producer({**security,'bootstrap.servers':bootstrap,'acks':'all',
                  'message.timeout.ms':8000})
 rejected=[]
 outage.produce(topic,key='outage-probe',value='-1',
                on_delivery=lambda error,_: rejected.append(str(error) if error else None))
 assert outage.flush(12)==0 and len(rejected)==1 and rejected[0],rejected
 report['two_node_failed_delivery']=rejected[0]
 for index in (0,1):
  config=run/str(index+1)/'server.properties'
  processes[index]=subprocess.Popen(cmd+['kafka.Kafka',str(config)],stdout=logs[index],
                                    stderr=logs[index],creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
 deadline=time.monotonic()+90
 while True:
  try:
   partitions=a.list_topics(topic,timeout=3).topics[topic].partitions
   if len(partitions)==24 and all(len(p.isrs)==3 for p in partitions.values()):
    break
  except Exception:
   pass
  if time.monotonic()>deadline:
   raise RuntimeError('ISR recovery timeout')
  time.sleep(1)
 report['recovered_isr_per_partition']={str(k):p.isrs for k,p in partitions.items()}
 for i in range(200,300):
  producer.produce(topic,key=str(i),value=str(i),on_delivery=delivered)
 assert producer.flush(40)==0 and not errors,errors
 consumer=Consumer({**security,'bootstrap.servers':bootstrap,'group.id':'lab-'+secrets.token_hex(6),'auto.offset.reset':'earliest','enable.auto.commit':False})
 try:
  consumer.subscribe([topic]);seen=set();deadline=time.monotonic()+60
  while len(seen)<300 and time.monotonic()<deadline:
   msg=consumer.poll(1)
   if msg and not msg.error():seen.add(int(msg.value()))
  assert seen==set(range(300)),len(seen)
 finally:consumer.close()
 report.update(passed=True,unique_received=len(seen),single_broker_outage=True,tls_tested=True)
finally:
 for p in processes:
  if p.poll() is None:
   p.terminate()
   try:p.wait(20)
   except subprocess.TimeoutExpired:p.kill();p.wait(10)
 for log in logs:log.close()
 remove_private_keys(run)
 (run/'result.json').write_text(json.dumps(report,indent=2))
 print(run);print(json.dumps({k:v for k,v in report.items() if k!='partitions'}))
