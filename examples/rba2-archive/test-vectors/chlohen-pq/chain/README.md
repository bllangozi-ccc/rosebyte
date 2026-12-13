# Chain fixtures for ChloHen-PQ Sign v2

These are real Zcash blocks, used by the v2 test vectors so that anchor checks run offline against real
data. No placeholder hashes are used.

| File | Network | Heights |
|---|---|---|
| `zcash-testnet.json` | Testnet, `zcash:05a60a92d99d85997cce3b87616c089f` | 0 to 10; 279999 to 280001; 583999 to 584001; 1115999 to 1116001; NU8 era: 4725999 to 4726001 (activation at 4726000), 4727360 to 4727362 (where Zebra 8.0.0-rc.0 left public Testnet), 4741180 to 4741191 |
| `zcash-mainnet.json` | Mainnet, `zcash:00040fe8ec8471911baa1db1266ea15d` | 0 to 5 |

**Source.** Heights up to 1116001 and the Mainnet blocks come from the Zebra repository's own test vectors
(ZcashFoundation/zebra, commit `26e295c296f0f1723ab59af40839b07d6d866b38`, `zebra-test/src/vectors/block-{test,main}-*.txt`).
The NU8-era Testnet blocks were recorded on 13 December 2026 with `record_chain.py` from a Zebra 8.0.0-rc.1 node (commit
`9c29ee3`) synced past NU8. Only the 1487-byte block headers are kept. Every block in both files has been compared with a
live node: Mainnet with Zebra 7.2.0, Testnet with Zebra 8.0.0-rc.1. On the canonical chain, block 4,727,361 starts
`000007071846`; a node still on 8.0.0-rc.0 follows a different block at that height.

**Check them yourself:**

```
python3 check_chain.py                                        # recompute every hash and link from the headers
python3 check_chain.py --rpc http://127.0.0.1:18232 --fixture zcash-testnet.json   # compare with your own node
```

A block's hash is SHA-256d of its header, byte-reversed (display order, as `getblockhash` returns it).
`prev` is read from header bytes 4 to 36. Consecutive heights must link, and the genesis hash must be the
network's well-known genesis.
