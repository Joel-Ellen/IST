import json,time,uuid,urllib.request
from pathlib import Path
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def milvus(action, data):
    req=urllib.request.Request("http://127.0.0.1:19530/v2/vectordb/"+action,json.dumps(data).encode(),{"Content-Type":"application/json"})
    with http.open(req,timeout=15) as reply:
        result=json.load(reply)
    assert result["code"]==0,result
    return result
name="ist_smoke_"+uuid.uuid4().hex[:12]
milvus("collections/create",{"collectionName":name,"dimension":3,"metricType":"L2"})
try:
    milvus("entities/insert",{"collectionName":name,"data":[{"id":1,"vector":[1,0,0]},{"id":2,"vector":[0,1,0]}]})
    for _ in range(20):
        result=milvus("entities/search",{"collectionName":name,"data":[[1,0,0]],"limit":1,"consistencyLevel":"Strong"})
        if result["data"]:
            assert result["data"][0]["id"]==1,result
            break
        time.sleep(1)
    else:
        raise RuntimeError("Inserted vector not returned")
finally:
    milvus("collections/drop",{"collectionName":name})
issuer="http://127.0.0.1:18080/realms/master"
for _ in range(30):
    try:
        with http.open(issuer+"/.well-known/openid-configuration",timeout=4) as r:
            oidc=json.load(r)
        break
    except OSError:
        time.sleep(2)
else:
    raise RuntimeError("OIDC discovery unavailable")
assert oidc["issuer"]==issuer
with http.open(oidc["jwks_uri"],timeout=5) as r:
    keys=json.load(r)["keys"]
assert any(key["use"]=="sig" for key in keys)
proof={"milvus":{"nearest_id":1,"inserted":2,"collection_cleaned_up":True},"keycloak":{"issuer":issuer,"jwks_keys":len(keys)}}
print(json.dumps(proof))
