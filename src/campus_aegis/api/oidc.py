"""Optional Keycloak access-token validation for the existing API PDP."""
from __future__ import annotations

import ssl
import time
from urllib.parse import urlsplit

import httpx

from campus_aegis.core.errors import ConfigurationError


def validate_oidc_settings(settings) -> None:
    api = settings.api
    if not any((api.oidc_issuer, api.oidc_client_id, api.oidc_client_secret, api.oidc_role_map, api.oidc_ca_file, api.oidc_redirect_uri)):
        return
    issuer = urlsplit(api.oidc_issuer or "")
    if (api.auth_mode != "token" or issuer.scheme not in {"http", "https"} or not issuer.hostname
            or issuer.username or issuer.password or issuer.query or issuer.fragment
            or (settings.app.runtime_profile == "production" and issuer.scheme != "https")
            or not api.oidc_client_id or not api.oidc_client_secret or not api.oidc_role_map
            or (api.oidc_ca_file is not None and issuer.scheme != "https")):
        raise ConfigurationError("OIDC requires token mode, an issuer, confidential client credentials, and a role map")
    if api.oidc_ca_file:
        try:
            ssl.create_default_context(cafile=str(api.oidc_ca_file))
        except (OSError, ValueError) as exc:
            raise ConfigurationError("OIDC CA file could not be loaded") from exc
    if api.oidc_redirect_uri:
        callback = urlsplit(api.oidc_redirect_uri)
        if (callback.scheme not in {"https", "http"} or not callback.hostname
                or callback.path != api.prefix + "/auth/oidc/callback"
                or callback.query or callback.fragment or callback.username or callback.password
                or (settings.app.runtime_profile == "production" and callback.scheme != "https")):
            raise ConfigurationError("Invalid OIDC browser callback URI")


async def introspect_principal(api, token: str) -> tuple[str, str, int] | None:
    """Accept only an active access token for this API and a single mapped role."""
    if not api.oidc_issuer or not token or len(token) > 16384:
        return None
    issuer = api.oidc_issuer.rstrip("/")
    try:
        verify = ssl.create_default_context(cafile=str(api.oidc_ca_file)) if api.oidc_ca_file else True
        async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False, verify=verify) as client:
            response = await client.post(
                issuer + "/protocol/openid-connect/token/introspect",
                auth=(api.oidc_client_id, api.oidc_client_secret.get_secret_value()),
                data={"token": token, "token_type_hint": "access_token"},
            )
            response.raise_for_status()
            if len(response.content) > 65536:
                return None
            claims = response.json()
    except (httpx.HTTPError, OSError, ValueError):
        return None
    if not isinstance(claims, dict) or claims.get("active") is not True or claims.get("iss") != issuer:
        return None
    audience = claims.get("aud")
    audience = [audience] if isinstance(audience, str) else audience
    subject = claims.get("sub")
    expires = claims.get("exp")
    if (not isinstance(audience, list) or api.oidc_client_id not in audience
            or claims.get("typ") != "Bearer" or type(expires) is not int or expires <= time.time()
            or not isinstance(subject, str) or not 1 <= len(subject) <= 128 or not subject.isprintable()):
        return None
    realm = claims.get("realm_access")
    roles = realm.get("roles") if isinstance(realm, dict) else None
    if not isinstance(roles, list):
        return None
    mapped = {api.oidc_role_map[role] for role in roles if isinstance(role, str) and role in api.oidc_role_map}
    if len(mapped) != 1:
        return None
    return "oidc:" + subject, mapped.pop(), expires


async def exchange_authorization_code(api, code: str, verifier: str) -> str | None:
    try:
        verify = ssl.create_default_context(cafile=str(api.oidc_ca_file)) if api.oidc_ca_file else True
        async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False, verify=verify) as client:
            response = await client.post(
                api.oidc_issuer.rstrip("/") + "/protocol/openid-connect/token",
                auth=(api.oidc_client_id, api.oidc_client_secret.get_secret_value()),
                data={"grant_type": "authorization_code", "code": code,
                      "redirect_uri": api.oidc_redirect_uri, "code_verifier": verifier},
            )
            response.raise_for_status()
            if len(response.content) > 65536:
                return None
            token = response.json().get("access_token")
            return token if isinstance(token, str) else None
    except (httpx.HTTPError, OSError, ValueError, AttributeError):
        return None
