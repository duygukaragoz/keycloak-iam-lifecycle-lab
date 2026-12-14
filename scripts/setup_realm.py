#!/usr/bin/env python3
"""Idempotent setup of the lab realm in Keycloak (stdlib only).

Creates realm `acme-lab` with:
  - password policy + brute-force protection
  - realm roles (helpdesk, finance, it-admin) and groups mapped to them
  - OTP (TOTP) enrolment as a default required action
  - an OIDC client `demo-app`
  - three starter users, one per group

Admin credentials come from ../.env. Starter-user passwords are generated at
run time and written to ../.lab-users.local (gitignored); they are never printed.
"""
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("KC_URL", "http://localhost:8080")
REALM = "acme-lab"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def load_env():
    env = {}
    with open(os.path.join(ROOT, ".env")) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    return env


def call(method, path, token=None, body=None, form=None):
    url = BASE + path
    data, headers = None, {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw else None, e.headers
        except ValueError:
            return e.code, raw.decode()[:200], e.headers


def main():
    env = load_env()
    _, tok, _ = call("POST", "/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli",
        "username": env["KC_ADMIN_USER"], "password": env["KC_ADMIN_PASSWORD"]})
    token = tok["access_token"]

    def step(label, status):
        mark = "created" if status in (200, 201, 204) else "exists" if status == 409 else f"HTTP {status}"
        print(f"  {label}: {mark}")

    # 1. Realm
    s, _, _ = call("POST", "/admin/realms", token, {
        "realm": REALM, "enabled": True, "registrationAllowed": False,
        "bruteForceProtected": True, "failureFactor": 5,
        "passwordPolicy": "length(12) and notUsername(undefined)",
        "sslRequired": "none"})  # lab only: plain HTTP on localhost
    step(f"realm {REALM}", s)

    # 2. Roles and groups (group -> role mapping = RBAC)
    mapping = {"Helpdesk": "helpdesk", "Finance": "finance", "IT": "it-admin"}
    group_ids = {}
    for group, role in mapping.items():
        step(f"role {role}", call("POST", f"/admin/realms/{REALM}/roles", token, {"name": role})[0])
        s, _, h = call("POST", f"/admin/realms/{REALM}/groups", token, {"name": group})
        step(f"group {group}", s)
        _, groups, _ = call("GET", f"/admin/realms/{REALM}/groups?search={group}&exact=true", token)
        group_ids[group] = groups[0]["id"]
        _, rrep, _ = call("GET", f"/admin/realms/{REALM}/roles/{role}", token)
        call("POST", f"/admin/realms/{REALM}/groups/{group_ids[group]}/role-mappings/realm", token, [rrep])

    # 3. TOTP as default required action
    _, ra, _ = call("GET", f"/admin/realms/{REALM}/authentication/required-actions/CONFIGURE_TOTP", token)
    ra["enabled"], ra["defaultAction"] = True, True
    step("required action CONFIGURE_TOTP (default)",
         call("PUT", f"/admin/realms/{REALM}/authentication/required-actions/CONFIGURE_TOTP", token, ra)[0])

    # 4. OIDC client (confidential; secret stays inside Keycloak and is not printed)
    step("OIDC client demo-app", call("POST", f"/admin/realms/{REALM}/clients", token, {
        "clientId": "demo-app", "protocol": "openid-connect", "publicClient": False,
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "redirectUris": ["http://localhost:3000/*"], "webOrigins": ["http://localhost:3000"]})[0])

    # 5. Starter users, one per group; passwords written to a gitignored file
    users = [("alice", "Alice", "Finance"), ("bob", "Bob", "Helpdesk"), ("carol", "Carol", "IT")]
    creds = {}
    for username, first, group in users:
        s, _, _ = call("POST", f"/admin/realms/{REALM}/users", token, {
            "username": username, "email": f"{username}@acme-lab.test", "firstName": first,
            "lastName": "Lab", "enabled": True, "emailVerified": True,
            "requiredActions": ["CONFIGURE_TOTP"]})
        step(f"user {username}", s)
        _, found, _ = call("GET", f"/admin/realms/{REALM}/users?username={username}&exact=true", token)
        uid = found[0]["id"]
        if s in (200, 201):
            pw = secrets.token_urlsafe(16)
            call("PUT", f"/admin/realms/{REALM}/users/{uid}/reset-password", token,
                 {"type": "password", "value": pw, "temporary": False})
            creds[username] = pw
        call("PUT", f"/admin/realms/{REALM}/users/{uid}/groups/{group_ids[group]}", token)
    if creds:
        path = os.path.join(ROOT, ".lab-users.local")
        with open(path, "w") as f:
            for u, p in creds.items():
                f.write(f"{u}:{p}\n")
        os.chmod(path, 0o600)
        print(f"  passwords written to {os.path.basename(path)} (gitignored, not shown)")
    print("done")


if __name__ == "__main__":
    main()
