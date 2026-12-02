# password-policy-nist

Password verifier checks after NIST SP 800-63B-4: length by code points after NFKC, blocklist and context words, and a k-anonymity breach lookup through a port.

## Problem

Many sign-up forms enforce composition rules and short maximum lengths that NIST no longer recommends, while skipping the checks it does require, such as comparing new passwords against breached and context-specific values. Calling a breach API naively sends the full password hash. This library implements the verifier side of the current NIST guidance with a k-anonymity range lookup that sends only a 5-character hash prefix.

## Installation

```bash
pip install "git+https://github.com/Trysac/u159-password-policy-nist"
```

## Usage

```python
from password_policy_nist import PasswordPolicy, check_password

policy = PasswordPolicy(min_length=15, max_length=128)
verdict = check_password("correct horse battery staple", policy)
assert verdict.ok is True

short_res = check_password("a1b2c3d4e5f6g7", policy)
assert "too_short" in short_res.violations
```

## Public API Summary

- **PasswordPolicy**: Frozen dataclass validating policy configuration. Raises `PolicyError` if invalid. 
- **check_password**: Validates passwords against a `PasswordPolicy` with optional context and breach source.
- **Verdict**: Result dataclass (`ok`, `violations`, `warnings`, `length`, `breach_count`).
- **sha1_parts**: Returns a 5-character hex prefix and 35-character suffix for range queries.
- **RangeSource**: Protocol port for breach lookup.

### Why not an existing alternative?

Unlike heuristic password strength meters (e.g., zxcvbn) that calculate a probabilistic score, this library implements the specific verifier rules and breach lookup mechanisms defined by NIST SP 800-63B-4.

[See Security details](docs/SECURITY.md)
