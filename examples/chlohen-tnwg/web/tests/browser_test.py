#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Drive the offline page in Chromium under its real CSP: roll, make a wallet, save files, rebuild, and
check the saved files with tnwg.py. Records every network request (AiA)."""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright

PAGE, TN = sys.argv[1], sys.argv[2]
CSP = open(PAGE + ".csp").read()
HTML = open(PAGE, "rb").read()
NATIVE = os.path.join(TN, "target", "release", "chlohen-tnwg")


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(HTML)

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8765), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
ok = bad = 0


def check(name, cond):
    global ok, bad
    print(("PASS " if cond else "FAIL ") + name)
    ok += bool(cond)
    bad += not cond


with sync_playwright() as p, tempfile.TemporaryDirectory() as d:
    b = p.chromium.launch()
    pg = b.new_page(accept_downloads=True, viewport={"width": 900, "height": 1000})
    reqs, errors = [], []
    pg.on("request", lambda r: reqs.append(r.url))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto("http://127.0.0.1:8765/tnwg/offline")
    pg.wait_for_function("document.getElementById('status').textContent.includes('offline')", timeout=20000)
    check("wallet maker starts under the strict policy", "nothing" in pg.inner_text("#status"))
    check("make is disabled until every die is thrown", pg.is_disabled("#b-make"))
    pg.click("#b-roll")
    pg.wait_for_timeout(1000)
    vals = pg.eval_on_selector_all(".die", "ds => ds.map(d => +d.dataset.v)")
    check("four dice rolled to 1..6", len(vals) == 4 and all(1 <= v <= 6 for v in vals))
    check("dice record shown", pg.inner_text("#rec") == "d6:" + ",".join(map(str, vals)))
    pg.screenshot(path=os.path.join(os.path.dirname(PAGE), "shot-dice.png"), full_page=False)
    before = pg.eval_on_selector_all("#t-mix span", "s => s.map(x => x.style.background).join()")
    pg.click(".die >> nth=0")
    after = pg.eval_on_selector_all("#t-mix span", "s => s.map(x => x.style.background).join()")
    check("changing one die changes the mixed seed", before != after)
    pg.select_option("#total", "3")
    pg.select_option("#need", "2")
    pg.fill("#holders label:nth-child(1) input", "Alice")
    pg.click("#b-make")
    pg.wait_for_selector("#out:not([hidden])")
    addrs = pg.inner_text("#addrs")
    check("a Testnet unified and transparent address are shown", "utest1" in addrs and "\ntm" in addrs)
    saved = {}
    for a in pg.query_selector_all("#files a"):
        with pg.expect_download() as dl:
            a.click()
        f = os.path.join(d, dl.value.suggested_filename)
        dl.value.save_as(f)
        saved[dl.value.suggested_filename] = f
    check(
        "public file and 3 section files saved",
        sorted(saved) == ["tnwg.public.json", "tnwg.section-1.json", "tnwg.section-2.json", "tnwg.section-3.json"],
    )
    pub = json.load(open(saved["tnwg.public.json"]))
    check("holder name recorded", pub["holders"].get("1") == "Alice")
    env = dict(os.environ, TNWG_BIN=NATIVE)
    r = subprocess.run(
        [
            sys.executable,
            os.path.join(TN, "tnwg.py"),
            "derive",
            saved["tnwg.public.json"],
            saved["tnwg.section-2.json"],
            saved["tnwg.section-3.json"],
            "--count",
            "2",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    check(
        "tnwg.py rebuilds the browser wallet from sections 2+3",
        r.returncode == 0 and json.loads(r.stdout)["addresses"] == pub["addresses"],
    )
    pg.click("#phrase-box summary")
    pg.click("#b-phrase")
    words = pg.eval_on_selector_all("#words span", "s => s.map(x => x.textContent)")
    r = subprocess.run(
        [
            sys.executable,
            os.path.join(TN, "tnwg.py"),
            "phrase",
            saved["tnwg.public.json"],
            saved["tnwg.section-1.json"],
            saved["tnwg.section-3.json"],
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    check("the 24 words match tnwg.py", len(words) == 24 and " ".join(words) == r.stdout.strip().splitlines()[0])
    pg.click("#b-hide")
    check("hiding the words removes them from the page", pg.eval_on_selector_all("#words span", "s => s.length") == 0)
    pg.set_input_files(
        "#rb-files", [saved["tnwg.public.json"], saved["tnwg.section-1.json"], saved["tnwg.section-2.json"]]
    )
    pg.click("#b-rb")
    for _ in range(100):
        if pg.inner_text("#rb-msg").strip():
            break
        pg.wait_for_timeout(100)
    print("   rebuild message:", pg.inner_text("#rb-msg"))
    check("rebuild in the page succeeds", "rebuild this wallet" in pg.inner_text("#rb-msg"))
    pg.set_input_files("#rb-files", [saved["tnwg.public.json"], saved["tnwg.section-1.json"]])
    pg.eval_on_selector("#rb-msg", "e => { e.textContent = '' }")
    pg.click("#b-rb")
    for _ in range(100):
        if pg.inner_text("#rb-msg").strip():
            break
        pg.wait_for_timeout(100)
    check("one section is refused with a clear message", "Need 2 different sections" in pg.inner_text("#rb-msg"))
    pg.click("details:not(#phrase-box) summary")
    pg.fill("#many", " ".join(["3"] * 99 + ["7"]))
    pg.click("#many ~ .row button")
    check("a 7 among typed throws is refused", "1 to 6" in pg.inner_text("#rec"))
    pg.fill("#many", " ".join(str((i * 7) % 6 + 1) for i in range(100)))
    pg.click("#many ~ .row button")
    check("100 typed throws are accepted", pg.inner_text("#rec").startswith("d6:") and not pg.is_disabled("#b-make"))
    pg.screenshot(path=os.path.join(os.path.dirname(PAGE), "shot-full.png"), full_page=True)
    m = b.new_page(viewport={"width": 380, "height": 800})
    m.goto("http://127.0.0.1:8765/tnwg/offline")
    m.wait_for_function("document.getElementById('status').textContent.includes('offline')", timeout=20000)
    m.click("#b-roll")
    m.wait_for_timeout(1000)
    m.screenshot(path=os.path.join(os.path.dirname(PAGE), "shot-mobile.png"), full_page=False)
    check("no horizontal scrolling on a phone", m.evaluate("document.documentElement.scrollWidth <= 381"))
    others = [u for u in reqs if not u.startswith("http://127.0.0.1:8765/tnwg/offline") and not u.startswith("blob:")]
    check("no network request except loading the page itself", not others)
    check("no errors in the page", not errors)
    if errors or others:
        print(errors[:5], others[:5])
    b.close()
print(f"{ok} passed, {bad} failed")
