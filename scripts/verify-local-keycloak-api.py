"""Verify Keycloak client credentials in the local IST realm."""
from http.cookiejar import CookieJar
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from html.parser import HTMLParser
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

base = os.environ.get("IST_KEYCLOAK_TEST_URL", "http://127.0.0.1:8080")
ca_file = os.environ.get("IST_KEYCLOAK_TEST_CA")
realm = base + "/realms/ist-lab"
admin = base + "/admin/realms/ist-lab"
http = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)),
)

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

for attempt in range(40):
    try:
        request(base + "/realms/master/.well-known/openid-configuration")
        break
    except OSError:
        if attempt == 39:
            raise
        time.sleep(1)
password = os.environ["IST_KEYCLOAK_TEST_ADMIN_PASSWORD"]
admin_token = request(base + "/realms/master/protocol/openid-connect/token", form={
    "grant_type": "password", "client_id": "admin-cli",
    "username": "ist-admin", "password": password,
})["access_token"]
if os.environ.get("IST_KEYCLOAK_CREATE_REALM") == "1":
    request(base + "/admin/realms", bearer=admin_token, body={"realm": "ist-lab", "enabled": True})
browser_mode = os.environ.get("IST_KEYCLOAK_TEST_BROWSER") == "1"
workbench = os.environ.get("IST_KEYCLOAK_TEST_WORKBENCH")
assert not workbench or browser_mode
secure_workbench = bool(workbench and urllib.parse.urlsplit(workbench).scheme == "https")
callback = (workbench or "http://127.0.0.1:18089") + "/api/v1/auth/oidc/callback"
client = "ist-smoke-" + uuid.uuid4().hex[:12]
location = request(admin + "/clients", bearer=admin_token, body={
    "clientId": client, "enabled": True, "publicClient": False,
    "serviceAccountsEnabled": True, "standardFlowEnabled": browser_mode,
    "redirectUris": [callback] if browser_mode else [],
    "directAccessGrantsEnabled": False,
})
client_url = admin + "/clients/" + location.rsplit("/", 1)[1]
role = "ist-role-" + uuid.uuid4().hex[:12]
role_created = False
process = None
user_url = None
browser_session = False
try:
    request(client_url + "/protocol-mappers/models", bearer=admin_token, body={
        "name": "local-client-audience", "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {"included.client.audience": client, "access.token.claim": "true"},
    })
    request(admin + "/roles", bearer=admin_token, body={"name": role})
    role_created = True
    role_data = request(admin + "/roles/" + role, bearer=admin_token)
    account = request(client_url + "/service-account-user", bearer=admin_token)
    request(admin + "/users/" + account["id"] + "/role-mappings/realm", bearer=admin_token, body=[role_data])
    secret = request(client_url + "/client-secret", bearer=admin_token)["value"]
    token = request(realm + "/protocol/openid-connect/token", form={
        "client_id": client, "client_secret": secret, "grant_type": "client_credentials",
    })["access_token"]
    env = {**os.environ, "AEGIS__API__AUTH_MODE": "token", "AEGIS__API__OIDC_ISSUER": realm,
           "AEGIS__API__OIDC_CLIENT_ID": client, "AEGIS__API__OIDC_CLIENT_SECRET": secret,
           "AEGIS__API__OIDC_ROLE_MAP": json.dumps({role: "scout"})}
    if ca_file:
        env["AEGIS__API__OIDC_CA_FILE"] = ca_file
    if browser_mode:
        env.update(AEGIS__API__OIDC_REDIRECT_URI=callback,
                   AEGIS__API__SESSION_COOKIE_SECURE=str(secure_workbench).lower())
        username = "ist-browser-" + uuid.uuid4().hex
        user_password = uuid.uuid4().hex
        location = request(admin + "/users", bearer=admin_token, body={
            "username": username, "enabled": True, "emailVerified": True,
            "firstName": "Lab", "lastName": "User", "email": username + "@example.org",
            "credentials": [{"type": "password", "value": user_password, "temporary": False}],
        })
        user_url = admin + "/users/" + location.rsplit("/", 1)[-1]
        request(user_url + "/role-mappings/realm", bearer=admin_token, body=[role_data])

    api = "http://127.0.0.1:18089"
    with open("/tmp/ist-oidc-api.log", "w") as log:
        process = subprocess.Popen([sys.executable, "-m", "campus_aegis.cli", "serve", "--host", "127.0.0.1",
                                    "--port", "18089"], env=env, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(20):
            if process.poll() is not None:
                raise RuntimeError(Path("/tmp/ist-oidc-api.log").read_text())
            try:
                request(api + "/ready")
                break
            except OSError:
                time.sleep(1)
        request(api + "/api/v1/assets", bearer=token)
        for path, bearer, expected in (("/api/v1/assets", "invalid", 401), ("/api/v1/audit", token, 403)):
            try:
                request(api + path, bearer=bearer)
            except HTTPError as error:
                assert error.code == expected, error.code
            else:
                raise AssertionError("An unauthorized request was accepted")
        if workbench:
            session_name = "ist-sso-" + uuid.uuid4().hex[:8]
            cli = ["npx.cmd", "--yes", "--package", "@playwright/cli", "playwright-cli", "-s=" + session_name]
            with tempfile.TemporaryDirectory() as scratch:
                directory = Path(scratch)
                (directory / "browser.json").write_text(json.dumps({
                    "browser": {"contextOptions": {"ignoreHTTPSErrors": True}}
                }))
                (directory / "login.js").write_text(
                    """async page => {
                        await page.getByRole('link', {name: '使用单点登录'}).click();
                        await page.locator('#username').fill(USERNAME);
                        await page.locator('#password').fill(PASSWORD);
                        await page.locator('#kc-login').click();
                        await page.getByRole('button', {name: '退出登录'}).waitFor();
                        const cookies = await page.context().cookies(new URL('/api/v1/assets', page.url()).href);
                        const sessionCookie = cookies.find(cookie => cookie.name === 'aegis_session');
                        if (!sessionCookie?.httpOnly || sessionCookie.sameSite !== 'Strict' ||
                            sessionCookie.secure !== SECURE_WORKBENCH) throw Error('Unexpected session cookie attributes');
                        const assets = await page.request.get(new URL('/api/v1/assets', page.url()).href);
                        if (assets.status() !== 200) throw Error('Assets request failed');
                        await page.getByRole('button', {name: '退出登录'}).click();
                        await page.getByRole('link', {name: '使用单点登录'}).waitFor();
                        const session = await page.request.get(new URL('/api/v1/auth/session', page.url()).href);
                        if (session.status() !== 401) throw Error('Session survived logout');
                        return 'IST_WORKBENCH_OK';
                    }""".replace("USERNAME", json.dumps(username)).replace("PASSWORD", json.dumps(user_password))
                    .replace("SECURE_WORKBENCH", json.dumps(secure_workbench)),
                    encoding="utf-8",
                )
                try:
                    subprocess.run(cli + ["open", workbench, "--browser=msedge", "--config=browser.json"],
                                   cwd=directory, check=True, timeout=60)
                    result = subprocess.run(cli + ["run-code", "--filename=login.js"], cwd=directory,
                                            check=True, timeout=60, capture_output=True, text=True,
                                            encoding="utf-8", errors="replace")
                    if 'IST_WORKBENCH_OK' not in result.stdout.partition("### Ran Playwright code")[0]:
                        raise RuntimeError("Workbench login or logout verification failed")
                finally:
                    subprocess.run(cli + ["close"], cwd=directory, timeout=30)
            browser_session = True
        elif browser_mode:
            class LoginForm(HTMLParser):
                action = None

                def handle_starttag(self, tag, attrs):
                    fields = dict(attrs)
                    if tag == "form" and fields.get("id") == "kc-form-login":
                        self.action = fields["action"]

            browser = urllib.request.build_opener(
                urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()),
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)),
            )
            with browser.open(api + "/api/v1/auth/oidc/start", timeout=15) as page:
                parser = LoginForm()
                parser.feed(page.read().decode())
            assert parser.action and parser.action.startswith(realm + "/")
            login = urllib.parse.urlencode({"username": username, "password": user_password}).encode()
            try:
                browser.open(urllib.request.Request(parser.action, login), timeout=20)
            except HTTPError as error:
                assert error.code in {401, 404} and error.url == api + "/", error.code
            with browser.open(api + "/api/v1/auth/session", timeout=10) as page:
                session = json.load(page)
            assert session["role"] == "scout" and session["username"].startswith("oidc:")
            with browser.open(api + "/api/v1/assets", timeout=10) as page:
                assert page.status == 200
            logout = urllib.request.Request(api + "/api/v1/auth/logout", data=b"", headers={"x-csrf-token": session["csrf"]})
            with browser.open(logout, timeout=10) as page:
                assert json.load(page)["logged_out"]
            try:
                browser.open(api + "/api/v1/auth/session", timeout=10)
            except HTTPError as error:
                assert error.code == 401
            else:
                raise AssertionError("Logged out SSO session remained valid")
            browser_session = True

finally:
    if process is not None and process.poll() is None:
        process.terminate()
        process.wait(timeout=10)
    if user_url:
        request(user_url, method="DELETE", bearer=admin_token)
    request(client_url, method="DELETE", bearer=admin_token)
    if role_created:
        request(admin + "/roles/" + role, method="DELETE", bearer=admin_token)
print(json.dumps({"valid_token_assets": 200, "invalid_token_assets": 401,
                  "mapped_role_audit": 403, "keycloak_https": base.startswith("https://"),
                  "browser_session_verified": browser_session, "workbench_edge_verified": bool(workbench and browser_session),
                  "workbench_https_secure_cookie_verified": secure_workbench and browser_session,
                  "temporary_identity_removed": True}))


