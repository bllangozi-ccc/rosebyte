#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Record real block headers from your own Zebra (or zcashd) node into a chain fixture. Standard library only.

  python3 record_chain.py --rpc http://127.0.0.1:18232 --rpc-cookie ~/.cache/zebra/.cookie \
      --heights 4725999-4726001,4727360-4727362 --into zcash-testnet.json

For each height it fetches the raw block (getblock, verbosity 0), keeps the 1487-byte header, recomputes the
block hash from it and refuses to record anything that differs from the node's own getblockhash answer.
It never overwrites a block already in the fixture with a different one. Check the result with check_chain.py.
"""
import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

NETWORKS = {'main': 'Zcash Mainnet', 'test': 'Zcash Testnet'}


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def rpc(url, auth, method, params):
    req = urllib.request.Request(url, data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(),
                                 headers={'Content-Type': 'application/json'})
    if auth:
        req.add_header('Authorization', 'Basic ' + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.loads(r.read())
    if out.get('error'):
        raise RuntimeError('%s: %s' % (method, out['error']))
    return out['result']


def heights(spec):
    out = []
    for part in spec.split(','):
        a, _, b = part.strip().partition('-')
        out += list(range(int(a), int(b or a) + 1))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--rpc', required=True)
    ap.add_argument('--rpc-cookie', help="path to the node's .cookie file; read, never printed")
    ap.add_argument('--rpc-auth', help='user:password')
    ap.add_argument('--heights', required=True, help='e.g. 4726000 or 4725999-4726001,4727361')
    ap.add_argument('--into', required=True, help='fixture file to create or extend')
    ap.add_argument('--note', default='', help='added to the fixture source, e.g. the node version')
    a = ap.parse_args()
    auth = Path(a.rpc_cookie).expanduser().read_text().strip() if a.rpc_cookie else a.rpc_auth
    info = rpc(a.rpc, auth, 'getblockchaininfo', [])
    label = NETWORKS.get(info['chain'])
    if not label:
        sys.exit('unsupported chain %r' % info['chain'])
    path = Path(a.into)
    doc = json.loads(path.read_text()) if path.exists() else None
    gen = rpc(a.rpc, auth, 'getblockhash', [0])
    if doc is None:
        doc = {'format': 'chlohen-chain-fixture-1', 'network': label, 'network_id': 'zcash:' + gen[:32], 'genesis_hash': gen,
               'source': 'Recorded from a live node with record_chain.py.', 'blocks': {}}
    if doc['network'] != label or doc['genesis_hash'] != gen:
        sys.exit('this node is on %s (genesis %s), but the fixture is for %s' % (label, gen[:16], doc['network']))
    added = 0
    for h in heights(a.heights):
        if h > info['blocks']:
            sys.exit('height %d is above the node tip %d' % (h, info['blocks']))
        raw = bytes.fromhex(rpc(a.rpc, auth, 'getblock', [str(h), 0]))
        if raw[140:143] != b'\xfd\x40\x05':
            sys.exit('height %d: unexpected header layout' % h)
        hdr = raw[:1487]
        hsh = sha256d(hdr)[::-1].hex()
        live = rpc(a.rpc, auth, 'getblockhash', [h])
        if hsh != live:
            sys.exit('height %d: header hashes to %s but the node says %s; nothing recorded' % (h, hsh, live))
        rec = {'hash': hsh, 'prev': hdr[4:36][::-1].hex(), 'time': int.from_bytes(hdr[100:104], 'little'), 'header': hdr.hex()}
        old = doc['blocks'].get(str(h))
        if old and old['hash'] != hsh:
            sys.exit('height %d: the fixture already holds a different block (%s); nothing recorded' % (h, old['hash'][:16]))
        if not old:
            doc['blocks'][str(h)] = rec
            added += 1
    doc['blocks'] = dict(sorted(doc['blocks'].items(), key=lambda kv: int(kv[0])))
    if a.note and a.note not in doc['source']:
        doc['source'] += ' ' + a.note
    path.write_text(json.dumps(doc, indent=1) + '\n')
    print('%s: %d new block(s) recorded from %s at tip %d; %d in total' % (path.name, added, label, info['blocks'], len(doc['blocks'])))


if __name__ == '__main__':
    main()
