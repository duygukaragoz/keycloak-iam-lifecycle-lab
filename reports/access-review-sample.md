# Access review: realm `acme-lab` (2026-12-14)

| User | Enabled | Groups | Effective roles | MFA (OTP) |
|---|---|---|---|---|
| alice | NO | - | - | no |
| bob | yes | Finance | finance | no |
| carol | yes | IT | it-admin | no |
| dave | yes | Helpdesk | helpdesk | no |

## Findings

- **MEDIUM** `PRIVILEGED` carol: holds ['it-admin']: recertify
- **LOW** `NO_MFA` bob: enabled account has no OTP enrolled yet
- **LOW** `NO_MFA` carol: enabled account has no OTP enrolled yet
- **LOW** `NO_MFA` dave: enabled account has no OTP enrolled yet
