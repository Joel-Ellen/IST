"""Asset onboarding, query contracts, detail and invalid-input regressions."""
import pytest


def test_asset_search_pagination_and_detail(api_client):
    ids=[]
    for index in range(4):
        response=api_client.post("/api/v1/assets",json={"mac":f"02:00:00:12:34:{index:02x}","name":f"managed-{index}","ip":f"10.1.2.{index+1}","asset_type":"dc_server"})
        assert response.status_code==200,response.text
        ids.append(response.json()["device_uuid"])
    first=api_client.get("/api/v1/assets",params={"q":"managed-","limit":2,"offset":0}).json()
    second=api_client.get("/api/v1/assets",params={"q":"managed-","limit":2,"offset":2}).json()
    assert first["count"]==second["count"]==4
    assert {n["node_id"] for n in first["assets"]}.isdisjoint({n["node_id"] for n in second["assets"]})
    assert api_client.get("/api/v1/assets",params={"q":"10.1.2.1"}).json()["count"]==1
    assert api_client.get("/api/v1/assets",params={"asset_type":"dc_server"}).json()["count"]==4
    detail=api_client.get(f"/api/v1/assets/{ids[0]}").json()
    assert detail["asset"]["props"]["type"]=="dc_server"
    assert detail["ip_history"][0]["ip"]=="10.1.2.1"
    assert api_client.get("/api/v1/assets/missing").status_code==404


@pytest.mark.parametrize("body",[
    {},{"ip":"10.1.2.1"},{"mac":"invalid"},{"account_8021x":"  "},
    {"mac":"02:00:00:12:34:56","ip":"invalid"},
    {"mac":"02:00:00:12:34:56","asset_type":"fabricated-type"},
    {"mac":"02:00:00:12:34:56","criticality":6},
])
def test_invalid_asset_inputs_are_rejected(api_client,body):
    assert api_client.post("/api/v1/assets",json=body).status_code==422
    assert api_client.get("/api/v1/assets").json()["count"]==0


def test_repeated_onboarding_preserves_unspecified_metadata(api_client):
    body={"mac":"02:00:00:12:34:56","name":"Registered asset","asset_type":"dc_server","criticality":5,"ip":"10.1.2.3"}
    first=api_client.post("/api/v1/assets",json=body).json()
    second=api_client.post("/api/v1/assets",json={"mac":body["mac"]}).json()
    assert first["device_uuid"]==second["device_uuid"]
    props=api_client.get(f"/api/v1/assets/{first['device_uuid']}").json()["asset"]["props"]
    assert props["name"]==body["name"] and props["type"]==body["asset_type"]
    assert props["criticality"]==5 and props["last_seen_src_ip"]==body["ip"]
