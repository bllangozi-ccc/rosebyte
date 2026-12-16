#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pack the WebAssembly into the page template, with its Content-Security-Policy inside the page (a meta tag, so a
downloaded copy, a copy opened from disk or one served by another host is locked the same way) and in OUT.csp for the
server header (which also carries frame-ancestors, which browsers ignore in a meta tag).

Usage: build.py TEMPLATE WASM OUT [--mainnet]   (writes OUT and OUT.csp, prints the page's SHA-256)

The released build makes Testnet keys only: <!--MN-->…<!--/MN--> parts are removed. With --mainnet (the Mainnet
preview, for testing) the <!--TN-->…<!--/TN--> parts are removed instead and MAINNET_BUILD is true; its WebAssembly
must be built with the "mainnet" feature.
"""
import base64
import hashlib
import re
import sys


def sha(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def main(tpl, wasm, out, *flags):
    mainnet = "--mainnet" in flags
    with open(tpl, encoding="utf-8") as f:
        page = f.read()
    drop, keep = ("TN", "MN") if mainnet else ("MN", "TN")
    assert page.count("<!--MN-->") == page.count("<!--/MN-->") and page.count("<!--TN-->") == page.count("<!--/TN-->")
    page = re.sub(r"<!--%s-->.*?<!--/%s-->" % (drop, drop), "", page, flags=re.S)
    page = page.replace("<!--%s-->" % keep, "").replace("<!--/%s-->" % keep, "")
    assert page.count("/*MAINNET_BUILD*/false") == 1
    page = page.replace("/*MAINNET_BUILD*/false", "true" if mainnet else "false")
    with open(wasm, "rb") as f:
        page = page.replace("/*WASM_B64*/", base64.b64encode(f.read()).decode())
    styles = re.findall(r"<style>(.*?)</style>", page, re.S)
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    assert len(styles) == 1 and len(scripts) == 1, "the page must have exactly one style and one script block"
    inpage = (
        f"default-src 'none'; script-src {sha(scripts[0])} 'wasm-unsafe-eval'; style-src {sha(styles[0])}; "
        "img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    )
    assert page.count("<!--CSP-->") == 1, "the template needs one <!--CSP--> marker, right after <meta charset>"
    page = page.replace("<!--CSP-->", f'<meta http-equiv="Content-Security-Policy" content="{inpage}">')
    with open(out, "w", encoding="utf-8") as f:
        f.write(page)
    csp = inpage + "; frame-ancestors 'none'"
    with open(out + ".csp", "w", encoding="utf-8") as f:
        f.write(csp)
    print(len(page), "bytes;", hashlib.sha256(page.encode()).hexdigest())
    print(csp)


if __name__ == "__main__":
    main(*sys.argv[1:])
