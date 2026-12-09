# Shield verifier

`shield_verify.py` checks the public [Shield log](https://jacknrose.co.uk/shield) without trusting the server:

```bash
pip install "cryptography>=47"
python3 shield_verify.py check LIC-XXXXX-XXXXX-XXXXX-XXXXX   # is this licence revoked? (proof checked)
python3 shield_verify.py audit                             # rebuild the whole tree, check the signed head
python3 shield_verify.py watch state.json                  # prove the log only grew since last time
```

Every signed tree head must carry a valid Ed25519 **and** ML-DSA-65 (FIPS 204) signature. Entries are leaves of a
Merkle tree hashed as in RFC 9162. Pin the log key id shown on the Shield page. Licence: Apache-2.0.
