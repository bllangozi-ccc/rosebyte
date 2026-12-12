# Chain fixtures for ChloHen-PQ Sign v2

These are real Zcash blocks, used by the v2 test vectors so that anchor checks run offline against real
data. No placeholder hashes are used.

| File | Network | Heights |
|---|---|---|
| `zcash-testnet.json` | Testnet, `zcash:05a60a92d99d85997cce3b87616c089f` | 0 to 10; 279999 to 280001; 583999 to 584001; 1115999 to 1116001 |
| `zcash-mainnet.json` | Mainnet, `zcash:00040fe8ec8471911baa1db1266ea15d` | 0 to 5 |

**Source.** The Zebra repository's own test vectors (ZcashFoundation/zebra, commit
`26e295c296f0f1723ab59af40839b07d6d866b38`, `zebra-test/src/vectors/block-{test,main}-*.txt`). Only the
1487-byte block headers are kept.

**Check them yourself:**

```
python3 check_chain.py                                        # recompute every hash and link from the headers
python3 check_chain.py --rpc http://127.0.0.1:18232 --fixture zcash-testnet.json   # compare with your own node
```

A block's hash is SHA-256d of its header, byte-reversed (display order, as `getblockhash` returns it).
`prev` is read from header bytes 4 to 36. Consecutive heights must link, and the genesis hash must be the
network's well-known genesis.
