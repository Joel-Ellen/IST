"""Verify Keycloak client credentials in the local IST realm."""
import json
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

base = "http://127.0.0.1:18080"
realm = base + "/realms/ist-lab"
admin = base + "/admin/realms/ist-lab"
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def request(url, *, method=None, form=None, body=None, bearer=None):
    headers = {}
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(form).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    with http.open(urllib.request.Request(url, data, headers, method=method), timeout=15) as response:
        payload = response.read()
        return json.loads(payload) if payload else response.headers.get("Location")

password = Path("/root/.config/ist-lab/keycloak.env").read_text().strip().split("=", 1)[1]
admin_token = request(base + "/realms/master/protocol/openid-connect/token", form={
    "grant_type": "password", "client_id": "admin-cli",
    "username": "ist-admin", "password": password,
})["access_token"]
client = "ist-smoke-" + uuid.uuid4().hex[:12]
location = request(admin + "/clients", bearer=admin_token, body={
    "clientId": client, "enabled": True, "publicClient": False,
    "serviceAccountsEnabled": True, "standardFlowEnabled": False,
    "directAccessGrantsEnabled": False,
})
client_url = admin + "/clients/" + location.rsplit("/", 1)[1]
try:
    request(client_url + "/protocol-mappers/models", bearer=admin_token, body={
        "name": "local-client-audience", "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {"included.client.audience": client, "access.token.claim": "true"},
    })
    secret = request(client_url + "/client-secret", bearer=admin_token)["value"]
    credentials = {"client_id": client, "client_secret": secret}
    oidc = request(realm + "/.well-known/openid-configuration")
    assert oidc["issuer"] == realm
    token = request(oidc["token_endpoint"], form={**credentials, "grant_type": "client_credentials"})
    result = request(oidc["introspection_endpoint"], form={**credentials, "token": token["access_token"]})
    assert result.get("active") is True and result.get("client_id") == client and result.get("iss") == realm, {key: result.get(key) for key in ("active", "client_id", "iss")}
    bad = request(oidc["introspection_endpoint"], form={**credentials, "token": "invalid"})
    assert bad["active"] is False
finally:
    request(client_url, method="DELETE", bearer=admin_token)
print(json.dumps({"issuer": realm, "grant_type": "client_credentials", "issued_token_active": True,
                  "invalid_token_active": False, "temporary_client_removed": True}))
