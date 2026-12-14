#!/usr/bin/env python3
"""Joiner / Mover / Leaver reconciliation: HR CSV (source of truth) -> Keycloak.

Usage:
  python3 scripts/jml.py data/hr_day2.csv            # dry-run (default): shows the plan, changes nothing
  python3 scripts/jml.py data/hr_day2.csv --apply    # executes the plan

CSV columns: username,first_name,last_name,department,status   (status: active | terminated)

Rules
  Joiner : active in HR, missing in Keycloak       -> create user, department group, temp password,
                                                     forced password change + TOTP enrolment
  Mover  : department differs from Keycloak group  -> remove old managed group, add new one
  Leaver : terminated in HR, enabled in Keycloak   -> disable, remove managed groups, kill sessions
  Rehire : active in HR, disabled in Keycloak      -> re-enable
  Orphan : in Keycloak, absent from HR             -> REPORT ONLY, never changed automatically

Safety
  - dry-run by default; unknown departments are rejected (fail closed)
  - refuses to run if the HR file is empty or would terminate more than half of its rows
    (guards against a truncated or wrong export)
  - every planned/applied action is appended to audit/jml-audit.jsonl
  - temporary passwords go to .lab-users.local (gitignored) and are never printed
"""
import argparse
import csv
import datetime
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from setup_realm import REALM, ROOT, call, load_env  # noqa: E402

DEPARTMENT_GROUPS = {"Finance": "Finance", "Helpdesk": "Helpdesk", "IT": "IT"}
MANAGED_GROUPS = set(DEPARTMENT_GROUPS.values())
AUDIT = os.path.join(ROOT, "audit", "jml-audit.jsonl")


def admin_token(env):
    _, tok, _ = call("POST", "/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli",
        "username": env["KC_ADMIN_USER"], "password": env["KC_ADMIN_PASSWORD"]})
    return tok["access_token"]


def read_hr(path):
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit("ABORT: HR file is empty.")
    for r in rows:
        r["status"] = r["status"].strip().lower()
        if r["status"] not in ("active", "terminated"):
            sys.exit(f"ABORT: unknown status {r['status']!r} for {r['username']}")
        if r["department"] not in DEPARTMENT_GROUPS:
            sys.exit(f"ABORT: unknown department {r['department']!r} for {r['username']} (fail closed)")
    leavers = sum(1 for r in rows if r["status"] == "terminated")
    if leavers > 2 and leavers * 2 > len(rows):
        sys.exit(f"ABORT: {leavers} of {len(rows)} rows are terminations; looks like a bad export.")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hr_csv")
    ap.add_argument("--apply", action="store_true", help="execute changes (default: dry-run)")
    args = ap.parse_args()
    mode = "apply" if args.apply else "dry-run"

    env = load_env()
    token = admin_token(env)
    kc = lambda m, p, b=None: call(m, f"/admin/realms/{REALM}{p}", token, b)  # noqa: E731

    _, groups, _ = kc("GET", "/groups")
    gid = {g["name"]: g["id"] for g in groups}
    rows = read_hr(args.hr_csv)
    hr_users = {r["username"] for r in rows}

    os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
    plan = []

    def record(action, user, detail):
        entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                 "mode": mode, "action": action, "user": user, "detail": detail}
        plan.append(entry)
        with open(AUDIT, "a") as f:
            f.write(json.dumps(entry) + "\n")
        print(f"  [{mode}] {action:<8} {user:<8} {detail}")

    new_creds = {}
    for r in rows:
        u, dept_group = r["username"], DEPARTMENT_GROUPS[r["department"]]
        _, found, _ = kc("GET", f"/users?username={u}&exact=true")
        kuser = found[0] if found else None

        if kuser is None:
            if r["status"] == "terminated":
                continue  # never existed, nothing to do
            record("JOINER", u, f"create, group={dept_group}, temp password + password change + TOTP")
            if args.apply:
                s, _, _ = kc("POST", "/users", {
                    "username": u, "email": f"{u}@acme-lab.test", "firstName": r["first_name"],
                    "lastName": r["last_name"], "enabled": True, "emailVerified": True,
                    "requiredActions": ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]})
                if s not in (200, 201):
                    sys.exit(f"ABORT: could not create {u} (HTTP {s})")
                _, f2, _ = kc("GET", f"/users?username={u}&exact=true")
                uid = f2[0]["id"]
                pw = secrets.token_urlsafe(16)
                kc("PUT", f"/users/{uid}/reset-password", {"type": "password", "value": pw, "temporary": True})
                kc("PUT", f"/users/{uid}/groups/{gid[dept_group]}")
                new_creds[u] = pw
            continue

        uid = kuser["id"]
        _, cur, _ = kc("GET", f"/users/{uid}/groups")
        cur_managed = {g["name"] for g in cur} & MANAGED_GROUPS

        if r["status"] == "terminated":
            if kuser["enabled"] or cur_managed:
                record("LEAVER", u, f"disable, remove groups {sorted(cur_managed)}, revoke sessions")
                if args.apply:
                    kc("PUT", f"/users/{uid}", {**kuser, "enabled": False})
                    for g in cur_managed:
                        kc("DELETE", f"/users/{uid}/groups/{gid[g]}")
                    kc("POST", f"/users/{uid}/logout")
            continue

        if not kuser["enabled"]:
            record("REHIRE", u, "re-enable account")
            if args.apply:
                kc("PUT", f"/users/{uid}", {**kuser, "enabled": True})
        if cur_managed != {dept_group}:
            record("MOVER", u, f"{sorted(cur_managed)} -> {dept_group}")
            if args.apply:
                for g in cur_managed:
                    kc("DELETE", f"/users/{uid}/groups/{gid[g]}")
                kc("PUT", f"/users/{uid}/groups/{gid[dept_group]}")

    _, all_users, _ = kc("GET", "/users?max=500")
    for ku in all_users:
        if ku["username"] not in hr_users:
            record("ORPHAN", ku["username"], "in Keycloak but not in HR source: report only, not changed")

    if new_creds:
        path = os.path.join(ROOT, ".lab-users.local")
        with open(path, "a") as f:
            for u, p in new_creds.items():
                f.write(f"{u}:{p}\n")
        os.chmod(path, 0o600)
        print(f"  temp passwords for {sorted(new_creds)} appended to .lab-users.local (not shown)")
    if not plan:
        print("  no changes: Keycloak already matches the HR source")
    print(f"{mode}: {len(plan)} action(s)")


if __name__ == "__main__":
    main()
