#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the chain fixtures used by the ChloHen-PQ Sign v2 test vectors. Standard library only.

  python3 check_chain.py                       # recompute every block hash and link from the raw headers
  python3 check_chain.py --rpc http://127.0.0.1:18232 --rpc-cookie ~/.cache/zebra/.cookie --fixture zcash-testnet.json
                                               # also compare each recorded hash with your own Zebra node

The fixtures are real Zcash blocks taken from the Zebra repository's test vectors. Nothing here is trusted
on our word: each hash is SHA-256d of the stored 1487-byte header (byte-reversed, as block explorers show
it), each prev field is read from the header itself, consecutive heights must link, and the genesis hash
must match the network's well-known genesis block.
"""
import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS = {
    'Zcash Mainnet': '00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08',
    'Zcash Testnet': '05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38',
}


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def check(doc):
    problems = []
    blocks = doc['blocks']
    if doc['genesis_hash'] != GENESIS.get(doc['network']):
        problems.append('genesis hash is not the well-known %s genesis' % doc['network'])
    if doc['network_id'] != 'zcash:' + doc['genesis_hash'][:32]:
        problems.append('network_id must be "zcash:" + the first 32 hex characters of the genesis hash')
    for h, b in blocks.items():
        hdr = bytes.fromhex(b['header'])
        if len(hdr) != 1487 or hdr[140:143] != b'\xfd\x40\x05':
            problems.append('height %s: not a 1487-byte Zcash header' % h)
            continue
        if sha256d(hdr)[::-1].hex() != b['hash']:
            problems.append('height %s: hash does not match its header' % h)
        if hdr[4:36][::-1].hex() != b['prev']:
            problems.append('height %s: prev does not match its header' % h)
        if int.from_bytes(hdr[100:104], 'little') != b['time']:
            problems.append('height %s: time does not match its header' % h)
        below = blocks.get(str(int(h) - 1))
        if below and below['hash'] != b['prev']:
            problems.append('height %s does not link to height %d' % (h, int(h) - 1))
    if blocks.get('0') and blocks['0']['hash'] != doc['genesis_hash']:
        problems.append('block 0 is not the genesis block')
    return problems


def rpc(url, method, params, auth=None):
    req = urllib.request.Request(url, data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(),
                                 headers={'Content-Type': 'application/json'})
    if auth:
        req.add_header('Authorization', 'Basic ' + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=20) as r:
        out = json.loads(r.read())
    if out.get('error'):
        raise RuntimeError(out['error'])
    return out['result']


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--fixture', action='append', help='fixture file(s); default: all *.json here')
    ap.add_argument('--rpc', help='your own Zebra (or zcashd) JSON-RPC URL, to compare recorded hashes')
    ap.add_argument('--rpc-auth', help='user:password, if your node needs it')
    ap.add_argument('--rpc-cookie', help="path to the node's .cookie file (Zebra: <state dir>/.cookie); read, never printed")
    a = ap.parse_args()
    if a.rpc_cookie:
        a.rpc_auth = Path(a.rpc_cookie).read_text().strip()
    files = [Path(f) for f in a.fixture] if a.fixture else sorted(HERE.glob('zcash-*.json'))
    bad = 0
    for f in files:
        doc = json.loads(Path(f).read_text())
        problems = check(doc)
        links = sum(1 for h in doc['blocks'] if str(int(h) - 1) in doc['blocks'])
        if a.rpc:
            for h, b in doc['blocks'].items():
                live = rpc(a.rpc, 'getblockhash', [int(h)], a.rpc_auth)
                if live != b['hash']:
                    problems.append('height %s: your node says %s' % (h, live))
        print('%s %s: %d blocks, %d links%s' % ('FAIL' if problems else 'OK  ', Path(f).name, len(doc['blocks']), links,
                                                 ', matches your node' if a.rpc and not problems else ''))
        for p in problems:
            print('   ', p)
        bad += len(problems)
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
