# Thorn verifier

`thorn_verify.py` checks the public [Thorn log](https://jacknrose.co.uk/thorn) (called Shield until 13 December 2026) without trusting the server:

```bash
pip install "cryptography>=47"
python3 thorn_verify.py check LIC-XXXXX-XXXXX-XXXXX-XXXXX   # is this licence revoked? (proof checked)
python3 thorn_verify.py audit                             # rebuild the whole tree, check the signed head
python3 thorn_verify.py watch state.json                  # prove the log only grew since last time
```

Every signed tree head must carry a valid Ed25519 **and** ML-DSA-65 (FIPS 204) signature. Entries are leaves of a
Merkle tree hashed as in RFC 9162. Pin the log key id shown on the Thorn page. The API address (`/api/shield/v1`), log id and signing domain keep their original names, so
proofs made before the rename still verify. Licence: Apache-2.0.
