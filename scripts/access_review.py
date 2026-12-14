#!/usr/bin/env python3
"""Periodic access review (user access certification, simplified).

Read-only. Lists every user in the realm with their groups, effective realm roles and
MFA enrolment, then flags findings a reviewer would need to act on:

  DISABLED_WITH_ACCESS  disabled account that still has group membership or roles
  NO_MFA                enabled account without an enrolled OTP credential
  PRIVILEGED            holds the it-admin role (needs periodic recertification)
  NOT_IN_HR             account missing from the HR source (optional: pass the HR CSV)

Usage: python3 scripts/access_review.py [data/hr_day2.csv] [--out reports/access-review.md]
"""
import argparse
import csv
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from setup_realm import REALM, ROOT, call, load_env  # noqa: E402

BUILTIN_ROLES = {"offline_access", "uma_authorization", f"default-roles-{REALM}"}
PRIVILEGED_ROLES = {"it-admin"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hr_csv", nargs="?")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    env = load_env()
    _, tok, _ = call("POST", "/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli",
        "username": env["KC_ADMIN_USER"], "password": env["KC_ADMIN_PASSWORD"]})
    kc = lambda p: call("GET", f"/admin/realms/{REALM}{p}", tok["access_token"])[1]  # noqa: E731

    hr_users = None
    if args.hr_csv:
        with open(args.hr_csv, newline="") as f:
            hr_users = {r["username"] for r in csv.DictReader(f)}

    rows, findings = [], []
    for u in sorted(kc("/users?max=500"), key=lambda x: x["username"]):
        groups = sorted(g["name"] for g in kc(f"/users/{u['id']}/groups"))
        roles = sorted(r["name"] for r in kc(f"/users/{u['id']}/role-mappings/realm/composite")
                       if r["name"] not in BUILTIN_ROLES)
        has_otp = any(c["type"] == "otp" for c in kc(f"/users/{u['id']}/credentials"))
        rows.append((u["username"], "yes" if u["enabled"] else "NO", ", ".join(groups) or "-",
                     ", ".join(roles) or "-", "yes" if has_otp else "no"))
        name = u["username"]
        if not u["enabled"] and (groups or roles):
            findings.append(("HIGH", "DISABLED_WITH_ACCESS", name, f"disabled but still has groups {groups} / roles {roles}"))
        if PRIVILEGED_ROLES & set(roles):
            findings.append(("MEDIUM", "PRIVILEGED", name, f"holds {sorted(PRIVILEGED_ROLES & set(roles))}: recertify"))
        if u["enabled"] and not has_otp:
            findings.append(("LOW", "NO_MFA", name, "enabled account has no OTP enrolled yet"))
        if hr_users is not None and name not in hr_users:
            findings.append(("MEDIUM", "NOT_IN_HR", name, "account is not in the HR source"))

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (order[f[0]], f[2]))
    today = datetime.date.today().isoformat()
    out = [f"# Access review: realm `{REALM}` ({today})", "",
           "| User | Enabled | Groups | Effective roles | MFA (OTP) |", "|---|---|---|---|---|"]
    out += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows]
    out += ["", "## Findings", ""]
    out += ([f"- **{sev}** `{code}` {who}: {why}" for sev, code, who, why in findings]
            or ["- none"])
    text = "\n".join(out) + "\n"
    print(text)
    if args.out:
        path = os.path.join(ROOT, args.out)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        print(f"written to {args.out}")


if __name__ == "__main__":
    main()
