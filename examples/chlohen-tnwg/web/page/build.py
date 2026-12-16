#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pack the WebAssembly into the page template, with its Content-Security-Policy inside the page (a meta tag, so a
downloaded copy, a copy opened from disk or one served by another host is locked the same way) and in OUT.csp for the
server header (which also carries frame-ancestors, which browsers ignore in a meta tag).

Usage: build.py TEMPLATE WASM OUT   (writes OUT and OUT.csp, prints the page's SHA-256)
"""
import base64
import hashlib
import re
import sys


def sha(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def main(tpl, wasm, out):
    with open(tpl, encoding="utf-8") as f:
        page = f.read()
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
    main(*sys.argv[1:4])
