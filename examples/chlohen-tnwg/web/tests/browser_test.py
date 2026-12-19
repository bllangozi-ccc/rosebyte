#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Drive the offline page (0.2.1) in Chromium under its real CSP, as a person would and as an AI agent would:
roll dice, flip coins, type throws, check the mix by hand, make a wallet, save the files, show the words,
split an existing phrase, rebuild from files, and check every result against tnwg.py.
Records every network request and every page error (AiA)."""

import hashlib
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

PAGE, TN = sys.argv[1], sys.argv[2]
CSP = open(PAGE + ".csp").read()
HTML = open(PAGE, "rb").read()
NATIVE = os.environ.get("TNWG_NATIVE") or os.path.join(TN, "target", "release", "chlohen-tnwg")
ENV = dict(os.environ, TNWG_BIN=NATIVE)
OUT = os.path.dirname(os.path.abspath(PAGE))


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


def tnwg(*args, stdin=None):
    return subprocess.run([sys.executable, os.path.join(TN, "tnwg.py")] + list(args), input=stdin,
                          capture_output=True, text=True, env=ENV)


def wait(pg, js, timeout=20.0):
    """Poll a condition. (wait_for_function would use eval, which this page's policy forbids.)"""
    import time
    end = time.time() + timeout
    while time.time() < end:
        if pg.evaluate(js):
            return True
        pg.wait_for_timeout(100)
    raise TimeoutError(js)


def ready(pg, grid=True):
    pg.goto("http://127.0.0.1:8765/tnwg/offline")
    wait(pg, "document.body.dataset.state === 'ready'")
    pg.click("#m-dice")   # 0.4.7: the page opens on spinners; most checks start from dice
    if grid:   # 0.4.2: the grid shows a few rows; most checks tap cells anywhere in it, so show them all
        pg.click("#b-grid")


def settle(pg):
    pg.wait_for_timeout(60)
    wait(pg, "!document.body.classList.contains('busy')", 10)


with sync_playwright() as p, tempfile.TemporaryDirectory() as d:
    b = p.chromium.launch()
    ctx = b.new_context(accept_downloads=True, viewport={"width": 1300, "height": 1000},
                        permissions=["clipboard-read", "clipboard-write"])
    pg = ctx.new_page()
    reqs, errors = [], []
    pg.on("request", lambda r: reqs.append(r.url))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: errors.append(str(e)))
    ready(pg)
    MN = pg.evaluate("TNWG.mainnetBuild")
    print("build:", "MAINNET PREVIEW" if MN else "released (Testnet only)")
    check("wallet maker starts under the strict policy", "nothing on this page can send" in pg.inner_text("#status"))
    check("make is disabled until a die is set or rolled", pg.is_disabled("#b-make"))

    # dice, as a person: roll, then change one die to match a real throw
    pg.click("#b-roll")
    settle(pg)
    st = pg.evaluate("TNWG.state()")
    check("all 100 dice rolled to 1..6", len(st["throws"]) == 100 and all(1 <= v <= 6 for v in st["throws"]))
    check("the tray shows the count and the bits: 100 dice · 258 bits, formula on hover",
          pg.inner_text("#tally") == "100 dice · 258 bits" and "100 × log₂ 6 = 258.5 bits" in pg.get_attribute("#tally", "title"))
    check("dice record shown and in the state", st["record"] == "d6:" + ",".join(map(str, st["throws"]))
          and pg.inner_text("#rec").rstrip("…") == st["record"][:len(pg.inner_text("#rec").rstrip("…"))] and len(pg.inner_text("#rec")) <= 90)
    chips = pg.eval_on_selector_all("#chips .chip", "c => c.map(x => +x.textContent)")
    check("the chips show the same throws", chips == st["throws"])
    pg.screenshot(path=os.path.join(OUT, "shot-dice.png"), full_page=False)
    pg.click("#chips .chip >> nth=0")
    st2 = pg.evaluate("TNWG.state()")
    check("changing one die changes the seed", st2["throws"][0] == st["throws"][0] % 6 + 1 and st2["fingerprint"] != st["fingerprint"])
    pg.focus("#stage")
    pg.keyboard.press("Enter")
    settle(pg)
    check("Enter on the tray rolls again", pg.evaluate("TNWG.state().ready"))
    pg.click("#b-roll")
    pg.wait_for_timeout(250)
    check("the hex and the AI-Rose mark work while a button's action runs",
          pg.evaluate("document.body.classList.contains('working') && document.getElementById('flagwrap').classList.contains('live')"))
    settle(pg)

    # check the mix by hand
    pg.click("#b-reveal")
    a, bb, x = (pg.inner_text(i).strip() for i in ("#h-a", "#h-b", "#h-x"))
    rec = pg.evaluate("TNWG.state().record")
    check("throws hash = SHA-256(label|record)", bb == hashlib.sha256(b"chlohen-tnwg-mix-1|dice|" + rec.encode()).hexdigest())
    check("the XOR shown is the XOR of the two hashes",
          x == bytes(i ^ j for i, j in zip(bytes.fromhex(a), bytes.fromhex(bb))).hex())
    howto = pg.inner_text("#howto")
    dev = howto.split("echo ")[1].split(" ")[0]
    check("device hash = SHA-256(label|device bytes)", a == hashlib.sha256(b"chlohen-tnwg-mix-1|system|" + bytes.fromhex(dev)).hexdigest())
    pg.click("#b-reveal")
    check("hiding the mix clears the secret values", pg.inner_text("#h-x") == "" and pg.is_hidden("#reveal"))

    # coins
    pg.click("#m-coins")
    pg.click("#b-roll")
    settle(pg)
    st = pg.evaluate("TNWG.state()")
    check("256 coins flipped, recorded as a two-sided die", len(st["throws"]) == 256 and st["record"].startswith("d2:")
          and st["record"] == "d2:" + ",".join(map(str, st["throws"])))
    pg.screenshot(path=os.path.join(OUT, "shot-coins.png"), full_page=False)
    pg.click("#manybox summary")
    pg.fill("#many", "H T X")
    pg.click("#b-many")
    check("a letter other than H/T is refused", "not a flip" in pg.inner_text("#many-msg"))
    pg.fill("#many", " ".join("1" if i % 3 else "0" for i in range(256)))
    pg.click("#b-many")
    st = pg.evaluate("TNWG.state()")
    check("256 typed bits are accepted (a full 256 bits from you)", len(st["throws"]) == 256 and pg.inner_text("#t-bits").startswith("256"))

    # dice typed in
    pg.click("#m-dice")
    if not pg.evaluate("document.getElementById('manybox').open"):
        pg.click("#manybox summary")
    pg.fill("#many", " ".join(["3"] * 99 + ["7"]))
    pg.click("#b-many")
    check("a 7 among typed throws is refused", "1 to 6" in pg.inner_text("#many-msg"))
    pg.fill("#many", " ".join(str((i * 7) % 6 + 1) for i in range(100)))
    pg.click("#b-many")
    st = pg.evaluate("TNWG.state()")
    check("100 typed throws are accepted", len(st["throws"]) == 100 and st["record"].startswith("d6:") and not pg.is_disabled("#b-make"))

    # make a wallet, as a person
    pg.click("#totals button:has-text('3')")
    pg.click("#needs button:has-text('2')")
    pg.fill("#holders label:nth-child(1) input", "Alice")
    pg.click("#b-make")
    wait(pg, "!document.getElementById('out').hidden")
    check("the fingerprint tile shows the wallet just made",
          pg.evaluate("TNWG.state().fingerprint") == pg.evaluate("document.getElementById('out-msg').textContent").split("fingerprint ")[1][:16]
          or pg.evaluate("TNWG.state().fingerprint").startswith(pg.inner_text("#out-msg").split("fingerprint ")[1][:16]))
    addrs = pg.inner_text("#addrs")
    check("a Testnet unified and transparent address are shown", "utest1" in addrs and "\ntm" in addrs)
    saved = {}
    for el in pg.query_selector_all("#files a"):
        with pg.expect_download() as dl:
            el.click()
        f = os.path.join(d, dl.value.suggested_filename)
        dl.value.save_as(f)
        saved[dl.value.suggested_filename] = f
    check("public file and 3 section files saved",
          sorted(saved) == ["tnwg.public.json", "tnwg.section-1.json", "tnwg.section-2.json", "tnwg.section-3.json"])
    pub = json.load(open(saved["tnwg.public.json"]))
    check("holder name and randomness recorded", pub["holders"].get("1") == "Alice" and pub["randomness"]["dice"] == "d6"
          and pub["tool"].startswith("chlohen-tnwg-web 0.4.7"))
    r = tnwg("derive", saved["tnwg.public.json"], saved["tnwg.section-2.json"], saved["tnwg.section-3.json"], "--count", "2")
    check("tnwg.py rebuilds the browser wallet from sections 2+3",
          r.returncode == 0 and json.loads(r.stdout)["addresses"] == pub["addresses"])
    pg.click("#b-phrase")
    words = pg.eval_on_selector_all("#words span", "s => s.map(x => x.textContent)")
    r = tnwg("phrase", saved["tnwg.public.json"], saved["tnwg.section-1.json"], saved["tnwg.section-3.json"])
    phrase = r.stdout.strip().splitlines()[0]
    check("the 24 words match tnwg.py", len(words) == 24 and " ".join(words) == phrase)
    pg.click("#b-copywords")
    check("copy the words copies exactly the 24 words", pg.evaluate("navigator.clipboard.readText()") == phrase)
    pg.click("#b-phrase")
    check("hiding the words removes them from the page", pg.eval_on_selector_all("#words span", "s => s.length") == 0)
    pg.screenshot(path=os.path.join(OUT, "shot-made.png"), full_page=True)

    # copy and share: share links carry the address only, never a section or the words
    ua = pub["addresses"][0]["unified"]
    hrefs = pg.eval_on_selector_all("#share-addr a", "a => a.map(x => [x.dataset.share, x.href])")
    names = [n for n, _ in hrefs]
    check("WhatsApp, Telegram and email share links for the address", names == ["WhatsApp", "Telegram", "Email"])
    secrets = [json.load(open(saved[f]))["y"] for f in saved if "section" in f] + phrase.split()
    from urllib.parse import unquote
    flat = " ".join(unquote(h) for _, h in hrefs)
    check("every share link holds the address", all(ua in unquote(h) for _, h in hrefs))
    check("no share link holds a section or any of the 24 words",
          not any(sec in flat for sec in secrets[:3]) and not any(f" {w} " in f" {flat} " for w in phrase.split() if len(w) > 5))
    check("share links open in a new tab without referrer", pg.eval_on_selector_all(
        "#share-addr a", "a => a.every(x => x.target === '_blank' && x.rel.includes('noreferrer'))"))
    pg.click("#share-addr [data-share=Discord]")
    clip = pg.evaluate("navigator.clipboard.readText()")
    check("Discord copies the address message to paste", ua in clip and "Testnet" in clip and "Paste it into Discord" in pg.inner_text("#toast"))
    pg.click("#send-sec .secpick button >> nth=1")
    pg.click("#send-sec [data-share=Copy]")
    msg2 = pg.evaluate("navigator.clipboard.readText()")
    check("send section 2 copies a message holding exactly section 2", json.loads(msg2[msg2.index("{"):]) == json.load(open(saved["tnwg.section-2.json"]))
          and "section 2 of" in msg2)
    check("section sender has no web links, only app buttons", pg.eval_on_selector_all("#send-sec a", "a => a.length") == 0
          and all(n in pg.eval_on_selector_all("#send-sec [data-share]", "a => a.map(x => x.dataset.share)") for n in ["Copy", "Email", "WhatsApp", "Signal", "Discord", "Slack"]))
    pg.click("#send-sec [data-share=Signal]")
    check("Signal copies the section message to paste privately", pg.evaluate("navigator.clipboard.readText()") == msg2 and "private message" in pg.inner_text("#toast"))
    check("the header has a share tool button", pg.is_visible("#b-hdshare"))
    check("the header Help button opens the forum guide in a new tab", pg.get_attribute("#b-help", "href") == "https://jacknrose.co.uk/community/p/25"
          and pg.get_attribute("#b-help", "target") == "_blank")
    pg.click("#files button:has-text('Copy public file')")
    check("copy public file copies the public file", json.loads(pg.evaluate("navigator.clipboard.readText()")) == pub)
    tool = pg.eval_on_selector_all("#share-tool [data-share]", "a => a.map(x => x.dataset.share)")
    check("the tool can be shared to WhatsApp, Telegram, Signal, Discord, Slack and email",
          all(n in tool for n in ["Copy", "WhatsApp", "Telegram", "Signal", "Discord", "Slack", "Email"]))

    # the seed-phrase box: an unknown word, then the real phrase, split 3-of-5
    pg.click("#m-phrase")
    pg.fill("#phrase", " ".join(phrase.split()[:23] + ["qwerty"]))
    check("an unknown word is marked", pg.eval_on_selector_all("#pwords span.bad", "s => s.map(x => x.textContent)") == ["qwerty"]
          and "not on the BIP 39 list" in pg.inner_text("#pmsg") and pg.is_disabled("#b-make"))
    last = phrase.split()[23]
    if len(last) > 4:   # BIP 39 words are unique in their first 4 letters
        pg.fill("#phrase", " ".join(phrase.split()[:23]) + " " + last[:4])
        sugg = pg.eval_on_selector_all("#sugg button", "s => s.map(x => x.textContent)")
        check("4 letters suggest exactly the last word", sugg == [last])
        pg.click(f"#sugg button:text-is('{last}')")
    else:
        pg.fill("#phrase", " ".join(phrase.split()[:23]) + " " + last[:2])
        sugg = pg.eval_on_selector_all("#sugg button", "s => s.map(x => x.textContent)")
        check("2 letters suggest words starting with them", sugg and all(w.startswith(last[:2]) for w in sugg))
        pg.fill("#phrase", phrase)
    check("the completed phrase is valid", "valid 24-word phrase" in pg.inner_text("#pmsg") and not pg.is_disabled("#b-make"))
    pg.click("#totals button:has-text('5')")
    pg.click("#needs button:has-text('3')")
    pg.click("#b-make")
    wait(pg, "document.getElementById('make-msg').textContent.startsWith('Made')")
    sp = {}
    for el in pg.query_selector_all("#files a"):
        with pg.expect_download() as dl:
            el.click()
        f = os.path.join(d, "p-" + dl.value.suggested_filename)
        dl.value.save_as(f)
        sp[dl.value.suggested_filename] = f
    ppub = json.load(open(sp["tnwg.public.json"]))
    check("an existing phrase becomes a 3-of-5 with the same keys",
          len(sp) == 6 and ppub["ufvk"] == pub["ufvk"] and ppub["randomness"] == {"source": "existing-phrase"} and ppub["need"] == 3)
    r = tnwg("derive", sp["tnwg.public.json"], sp["tnwg.section-1.json"], sp["tnwg.section-4.json"], sp["tnwg.section-5.json"])
    check("tnwg.py rebuilds it from sections 1, 4 and 5", r.returncode == 0 and json.loads(r.stdout)["ufvk"] == pub["ufvk"])

    # rebuild from files
    pg.set_input_files("#rb-files", [saved["tnwg.public.json"], saved["tnwg.section-1.json"], saved["tnwg.section-2.json"]])
    pg.click("#b-rb")
    wait(pg, "document.getElementById('rb-msg').textContent.trim() !== ''")
    check("rebuild in the page succeeds", "rebuild this wallet" in pg.inner_text("#rb-msg"))
    pg.set_input_files("#rb-files", [saved["tnwg.public.json"], saved["tnwg.section-1.json"]])
    pg.eval_on_selector("#rb-msg", "e => { e.textContent = '' }")
    pg.click("#b-rb")
    wait(pg, "document.getElementById('rb-msg').textContent.trim() !== ''")
    check("one section is refused with a clear message", "Need 2 different sections" in pg.inner_text("#rb-msg"))

    # as an AI agent would: only the TNWG calls
    ag = pg.evaluate("""() => {
      TNWG.setMode('coins'); const t = TNWG.setThrows('H T H T H H T T');
      TNWG.setSections(4, 3); const m = TNWG.make({holders: {'2': 'Bob'}});
      return {t, m, s: TNWG.state(), body: document.body.dataset.state};
    }""")
    fp1 = ag["m"]["public"]["seed_fingerprint"]
    fp2 = pg.evaluate("TNWG.make().public.seed_fingerprint")
    check("making again with the same throws gives a new wallet (fresh device bytes)", fp1 != fp2)
    check("an agent can make a wallet with calls alone", ag["t"]["record"] == "d2:1,2,1,2,1,1,2,2" and len(ag["m"]["sections"]) == 4
          and ag["m"]["public"]["need"] == 3 and ag["m"]["public"]["holders"] == {"2": "Bob"} and ag["body"] == "made")
    check("an agent gets clear errors", pg.evaluate("TNWG.setThrows('H Q').error") == "bad-coins"
          and pg.evaluate("(() => { try { TNWG.setMode('mainnet'); return 'no' } catch (e) { return 'refused' } })()") == "refused")
    check("the API cannot be replaced by page code", pg.evaluate("Object.isFrozen(TNWG)"))

    # 0.3.0: the randomness check, as a person sees it
    pg.click("#m-dice")
    if not pg.evaluate("document.getElementById('manybox').open"):
        pg.click("#manybox summary")
    pg.fill("#many", " ".join(str(i % 6 + 1) for i in range(60)))
    pg.click("#b-many")
    check("typed 1 2 3 4 5 6 … is flagged as made up", "look made up" in pg.inner_text("#rcheck") and "counting up" in pg.inner_text("#rcheck"))
    import random as _r
    pg.fill("#many", " ".join(str(_r.SystemRandom().randint(1, 6)) for _ in range(100)))
    pg.click("#b-many")
    check("100 real random throws pass the check", pg.inner_text("#rcheck").startswith("✓"))
    check("the warning never blocks or changes anything (make still allowed)", not pg.is_disabled("#b-make"))

    # 0.3.0: a group ceremony across three separate browsers (three people), as people do it
    people = []
    for i, (name, kind) in enumerate((("Alice", "dice"), ("Bob", "coins"), ("Carol", "dice"))):
        q = b.new_context(viewport={"width": 1300, "height": 1000}, permissions=["clipboard-read", "clipboard-write"]).new_page()
        q.on("pageerror", lambda e: errors.append(str(e)))
        ready(q)
        q.click("#m-group")
        q.click("#g-" + kind)
        q.click("#b-roll")
        settle(q)
        q.fill("#g-name", name)
        q.click("#b-part")
        commit = q.inner_text("#g-commit")
        check(f"{name} gets a commit code and no reveal code on screen", commit.startswith("TNWG-C1:") and commit.endswith(":" + name)
              and q.inner_text("#g-reveal") == "")
        q.click("#b-greveal")
        people.append((q, commit, q.inner_text("#g-reveal")))
    check("Bob's roll button says flip", people[1][0].inner_text("#b-roll") == "Flip")
    share = people[0][0].eval_on_selector_all("#share-commit a", "a => a.map(x => decodeURIComponent(x.href))")
    check("the reveal code sender has no web links", people[0][0].eval_on_selector_all("#share-reveal a", "a => a.length") == 0
          and people[0][0].eval_on_selector_all("#share-reveal [data-share]", "a => a.length") >= 5)
    check("sharing a commit code never carries the reveal code", share and all(people[0][1] in h and people[0][2].split(":")[1] not in h for h in share))
    co = people[0][0]
    co.fill("#g-commits", "\n".join(c for _, c, _ in people))
    co.click("#b-gcheck")
    check("commits only: the coordinator waits for reveals", "0 of 3" in co.inner_text("#g-msg") and co.is_disabled("#b-make"))
    co.fill("#g-reveals", "\n".join(r for _, _, r in people[:2]))
    co.click("#b-gcheck")
    check("2 of 3 reveals: still waiting, Carol marked", "2 of 3" in co.inner_text("#g-msg") and "… Carol" in co.inner_text("#g-list"))
    tampered = people[2][2][:12] + ("0" if people[2][2][12] != "0" else "1") + people[2][2][13:]
    co.fill("#g-reveals", "\n".join([r for _, _, r in people[:2]] + [tampered]))
    co.click("#b-gcheck")
    check("a changed reveal code is caught", "no commit code" in co.inner_text("#g-msg") and co.is_disabled("#b-make"))
    co.fill("#g-reveals", "\n".join(r for _, _, r in people))
    co.click("#b-gcheck")
    check("all three check out", "All 3 people" in co.inner_text("#g-msg") and not co.is_disabled("#b-make"))
    with co.expect_download() as dl:
        co.click("#b-make")
        wait(co, "!document.getElementById('out').hidden")
        co.click("#files a >> nth=0")
    gp = json.load(open(dl.value.path()))
    sys.path.insert(0, TN)
    import tnwg as T
    pairs = [(bytes.fromhex(c.split(":")[1]), bytes.fromhex(r.split(":")[1])) for _, c, r in people]
    ent = T.ceremony_seed(pairs)
    nat = json.loads(subprocess.run([NATIVE, "derive", "--count", "1"], input="entropy:" + ent.hex(), capture_output=True, text=True).stdout)
    check("the group wallet = the seed from everyone's codes (Python + native tool)", gp["ufvk"] == nat["ufvk"] and gp["randomness"]["source"] == "ceremony")
    check("the public file has the 3 commit codes and no reveal code",
          len(gp["randomness"]["commits"]) == 3 and not any(r.split(":")[1] in json.dumps(gp) for _, _, r in people))
    with tempfile.TemporaryDirectory() as cd:
        (Path(cd) / "codes.txt").write_text("\n".join(c + "\n" + r for _, c, r in people))
        r = tnwg("ceremony", "new", "--out", cd + "/w", "--codes", cd + "/codes.txt")
        check("tnwg.py makes the same wallet from the same codes", r.returncode == 0 and json.load(open(cd + "/w/tnwg.public.json"))["ufvk"] == gp["ufvk"])
    ag = people[1][0].evaluate("""() => { const s = TNWG.group.codes(%s, %s); return s; }""" % (json.dumps([c for _, c, _ in people]), json.dumps([r for _, _, r in people])))
    check("an agent can check the group's codes with one call", ag["ok"] and ag["people"] == 3)


    # ---------- 0.3.3: full counts, quick counts, stale results, addresses (zeckzodel, forum post 28) ----------
    z = b.new_context(accept_downloads=True, viewport={"width": 1300, "height": 1000}).new_page()
    z.on("pageerror", lambda e: errors.append(str(e)))
    ready(z)
    st = z.evaluate("TNWG.state()")
    check("dice start at 100, unthrown, make disabled", len(st["throws"]) == 100 and set(st["throws"]) == {0} and z.is_disabled("#b-make"))
    z.click("#m-coins")
    st = z.evaluate("TNWG.state()")
    check("coins start as 256 unflipped (?) in a 16 x 16 grid (0.4.7)", len(st["throws"]) == 256 and set(st["throws"]) == {0}
          and z.evaluate("getComputedStyle(document.getElementById('chips')).gridTemplateColumns.split(' ').length") == 16)
    check("unflipped: the tray says 0 bits, 256 to flip", z.inner_text("#tally") == "0 H · 0 T · 256 to flip · 0 bits")
    check("unflipped: no bits claimed, make is off", z.inner_text("#t-bits").startswith("0") and z.is_disabled("#b-make"))
    z.click("#chips .chip >> nth=5")
    st = z.evaluate("TNWG.state()")
    check("tapping a coin turns it to heads (1 bit, make is on)", st["throws"][5] == 1 and st["throws"].count(1) == 1 and z.inner_text("#t-bits").startswith("1") and not z.is_disabled("#b-make"))
    check("0.4.7: no All / half / third buttons", z.locator("#b-all, #b-half, #b-third").count() == 0)
    z.evaluate("TNWG.setCount(128)"); n_half = len(z.evaluate("TNWG.state()")["throws"])
    z.evaluate("TNWG.setCount(85)"); n_third = len(z.evaluate("TNWG.state()")["throws"])
    z.click("#b-remove"); n_less = len(z.evaluate("TNWG.state()")["throws"])
    z.evaluate("TNWG.setCount(256)"); st = z.evaluate("TNWG.state()")
    check("coins: half 128, third 85, minus one 84, All back to 256 keeping the heads",
          (n_half, n_third, n_less, len(st["throws"])) == (128, 85, 84, 256) and st["throws"][5] == 1)
    z.click("#b-add")
    check("plus stops at the maximum", len(z.evaluate("TNWG.state()")["throws"]) == 256)
    z.click("#m-dice"); z.evaluate("TNWG.setCount(50)"); a = len(z.evaluate("TNWG.state()")["throws"])
    z.evaluate("TNWG.setCount(33)"); b3 = len(z.evaluate("TNWG.state()")["throws"])
    check("dice: setCount 50 and 33 (API)", (a, b3) == (50, 33))
    z.evaluate("TNWG.setCount(100)")
    z.click("#b-roll"); settle(z)
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    check("a wallet is shown", not z.is_hidden("#out") and "utest1" in z.inner_text("#addrs"))
    z.click("#chips .chip >> nth=0")
    check("changing one die clears the wallet shown at once", z.is_hidden("#out") and z.inner_text("#addrs") == ""
          and "cleared" in z.inner_text("#make-msg") and z.evaluate("TNWG.state().made") is False)
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    z.click("#b-roll"); settle(z)
    check("rolling again clears it", z.is_hidden("#out"))
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    z.click("#m-coins")
    check("switching to coins clears it", z.is_hidden("#out"))
    z.click("#m-dice"); z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    z.click("#totals button:has-text('4')")
    check("changing the sections clears the files", z.is_hidden("#out") and z.inner_text("#files") == "")
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    z.fill("#holders label:nth-child(2) input", "Bob")
    check("changing a holder's name clears the files", z.is_hidden("#out"))
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    z.click("#manybox summary"); z.fill("#many", " ".join(str((i * 5) % 6 + 1) for i in range(120))); z.click("#b-many")
    check("typing other throws clears it", z.is_hidden("#out"))

    # zeckzodel's seed phrase: both t-address conventions, checked against an independent BIP 44 derivation (bip_utils)
    ZP = "busy bleak couch dolphin pause brand another arrange craft actor judge core found issue skin zoo puzzle science employ say flag pond connect kidney"
    z.evaluate("(p) => TNWG.setPhrase(p)", ZP)
    z.click("#b-make"); wait(z, "!document.getElementById('out').hidden")
    ad = z.inner_text("#addrs")
    check("index 5 transparent address (same index as the unified address) matches BIP 44 m/44'/1'/0'/0/5",
          "tmY4moPU2ZpdHWywzH6goneUX5wrqxxTFqB" in ad and "index 5 (the same index as the unified address)" in ad)
    check("index 0 transparent address is shown and matches BIP 44 m/44'/1'/0'/0/0",
          "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY" in ad and "index 0 (some wallets show this one first)" in ad)
    check("labels say Ironwood, explain Orchard, coin type and Mainnet", "Ironwood, Sapling and transparent" in ad and "coin type 133" in ad
          and "ZIP 229" in ad and "Orchard, Sapling" not in ad)
    zs = {}
    for el in z.query_selector_all("#files a"):
        with z.expect_download() as dl:
            el.click()
        f = os.path.join(d, "z-" + dl.value.suggested_filename); dl.value.save_as(f); zs[dl.value.suggested_filename] = f
    zp = json.load(open(zs["tnwg.public.json"]))
    check("the public file records the index 0 address", zp.get("transparent_index0") == "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY")
    z.set_input_files("#rb-files", [zs["tnwg.public.json"], zs["tnwg.section-1.json"], zs["tnwg.section-2.json"]])
    z.click("#b-rb"); wait(z, "document.getElementById('rb-msg').classList.contains('ok')")
    check("rebuilding from files shows the index 0 address too", "tmEpsg3thXKGocKbNP2TWSGqgCmDfwkr5bY" in z.inner_text("#rb-addrs"))
    z.fill("#phrase", ZP.replace("kidney", "kid"))
    check("editing the phrase clears the wallet shown", z.is_hidden("#out"))
    check("the footer warns against Save page as", "Save page as" in z.inner_text("footer") and "Save link as" in z.inner_text("footer"))
    z.close()

    # ---------- 0.3.4: hold, reset, save each address ----------
    h = b.new_context(accept_downloads=True, viewport={"width": 1300, "height": 1000}).new_page()
    h.on("pageerror", lambda e: errors.append(str(e)))
    ready(h)
    for _ in range(3):
        h.click("#chips .chip >> nth=40")          # a die set by hand, from a real throw: ? -> 1 -> 2 -> 3
    st = h.evaluate("TNWG.state()")
    check("a die set by hand shows its value and is held", st["throws"][40] == 3 and st["held"] == [40]
          and "held" in h.get_attribute("#chips .cell >> nth=40", "class"))
    h.hover("#chips .cell >> nth=40")
    check("hovering a held die shows its lock", h.is_visible("#chips .cell >> nth=40 >> .hold"))
    h.click("#b-roll"); settle(h)
    st = h.evaluate("TNWG.state()")
    check("rolling keeps the held die and rolls every other one", st["throws"][40] == 3 and all(1 <= v <= 6 for v in st["throws"]) and st["held"] == [40])
    h.hover("#chips .cell >> nth=7")
    check("hovering an unheld die shows a lock to hold it", h.is_visible("#chips .cell >> nth=7 >> .hold")
          and h.get_attribute("#chips .cell >> nth=7 >> .hold", "aria-pressed") == "false")
    v7 = st["throws"][7]
    h.click("#chips .cell >> nth=7 >> .hold")
    st = h.evaluate("TNWG.state()")
    check("clicking the lock holds it without changing its value", st["throws"][7] == v7 and st["held"] == [7, 40])
    h.click("#b-roll"); settle(h)
    st = h.evaluate("TNWG.state()")
    check("both held dice survive the next roll", st["throws"][7] == v7 and st["throws"][40] == 3)
    h.hover("#chips .cell >> nth=40"); h.click("#chips .cell >> nth=40 >> .hold")
    check("clicking the lock again releases it", h.evaluate("TNWG.state()")["held"] == [7])
    h.evaluate("TNWG.setCount(50)")
    check("fewer dice drop holds past the end", h.evaluate("TNWG.state()")["held"] == [7])
    h.click("#b-reset")
    st = h.evaluate("TNWG.state()")
    check("Reset (0.4.2): every die unthrown, nothing held, the count back to All (100), make disabled", set(st["throws"]) == {0} and st["held"] == []
          and len(st["throws"]) == 100 and h.is_disabled("#b-make"))
    h.click("#m-coins"); h.click("#chips .chip >> nth=3"); h.click("#b-roll"); settle(h)
    st = h.evaluate("TNWG.state()")
    check("coins: a coin tapped to heads is held through a flip", st["throws"][3] == 1 and st["held"] == [3])
    h.click("#b-reset")
    st = h.evaluate("TNWG.state()")
    check("Reset coins: all unflipped, nothing held", set(st["throws"]) == {0} and st["held"] == [])
    h.click("#manybox summary"); h.fill("#many", "3 " * 30); h.click("#m-dice"); h.click("#chips .chip >> nth=0")
    h.fill("#many", " ".join(str(i % 6 + 1) for i in range(60))); h.click("#b-many")
    check("typed throws replace everything, holds included", h.evaluate("TNWG.state()")["held"] == [])
    # save each address as a text file
    h.click("#b-roll"); settle(h); h.click("#b-make"); wait(h, "!document.getElementById('out').hidden")
    fp = h.evaluate("TNWG.state().fingerprint")
    groups = h.query_selector_all("#addrs .agroup")
    got = {}
    for g in groups:
        addrs_in = [x.inner_text() for x in g.query_selector_all(".addr .mono")]
        with h.expect_download() as dl:
            g.query_selector(".ahead button").click()
        f = os.path.join(d, "h-" + dl.value.suggested_filename); dl.value.save_as(f)
        got[dl.value.suggested_filename] = (addrs_in, open(f, encoding="utf-8").read())
    names = sorted(got)
    check("one Save per address block, one file each, named by block", len(groups) >= 2 and len(names) == len(groups)
          and any("address-1-index-" in n for n in names) and all(n.startswith("tnwg-" + fp[:8]) and n.endswith(".txt") for n in names))
    check("each block's file holds every address in that block (unified and transparent together), the fingerprint, the Testnet warning, no secret",
          all(len(a) >= 1 and all(x in body for x in a) and fp in body and "Testnet only" in body and "TNWG-R1" not in body and "uview" not in body
              for a, body in got.values()) and any(len(a) == 2 for a, _ in got.values()))
    check("address rows have Copy only; Save is one per block", h.locator("#addrs .addr button:has-text('Save')").count() == 0
          and h.locator("#addrs .addr button:has-text('Copy')").count() == h.locator("#addrs .addr").count())
    check("the passphrase switch is the first thing in the wallet section",
          h.evaluate("(() => { const o = document.getElementById('out'), t = o.querySelector('.toggle'), a = document.getElementById('addrs'); return !!(t.compareDocumentPosition(a) & Node.DOCUMENT_POSITION_FOLLOWING) && t.contains(document.getElementById('b-phrase')); })()"))
    cols = h.eval_on_selector_all("#addrs .agroup", "gs => gs.map(g => getComputedStyle(g).borderLeftColor)")
    check("each address block has its own colour", len(set(cols)) == len(cols) and len(cols) >= 2)
    check("headings say it is one wallet", "Receiving address 1" in h.inner_text("#addrs") and "another address of the same wallet" in h.inner_text("#addrs")
          and "One wallet: every address above reaches the same funds" in h.inner_text("#addrs"))
    h.click("#b-phrase")
    w24 = h.eval_on_selector_all("#words span", "s => s.map(x => x.textContent)")
    with h.expect_download() as dl:
        h.click("#b-savewords")
    f = os.path.join(d, "h-" + dl.value.suggested_filename); dl.value.save_as(f); body = open(f, encoding="utf-8").read()
    check("Save the 24-word passphrase: one SECRET file with exactly these words, beside Copy",
          dl.value.suggested_filename == f"tnwg-{fp[:8]}-passphrase-24-words-SECRET.txt" and " ".join(w24) in body and len(w24) == 24
          and "No extra BIP 39 passphrase" in body and h.is_visible("#b-copywords") and h.is_visible("#b-savewords"))
    h.click("#chips .chip >> nth=1")
    check("changing the input hides the words and both their buttons", h.is_hidden("#b-savewords") and h.locator("#words span").count() == 0)
    h.close()

    if not MN:
        # ---------- released build: no Mainnet anywhere ----------
        tq = b.new_page(); tq.on("pageerror", lambda e: errors.append(str(e))); ready(tq)
        check("released build: no Mainnet switch, band or dialog", tq.locator("#n-main, #mainband, #netdlg").count() == 0
              and "Zcash Testnet" in tq.inner_text("header"))
        r = tq.evaluate("(() => { try { TNWG.setNetwork('mainnet', {acceptUnaudited: true}); return 'switched'; } catch (e) { return e.message; } })()")
        check("released build: the API cannot switch to Mainnet, even with the acknowledgement", "Testnet keys only" in r and tq.evaluate("TNWG.state().network") == "testnet")
        r = tq.evaluate("TNWG.call({op: 'new', network: 'mainnet', accept_unaudited: true, phrase: '%s', coef: '11'.repeat(32), need: 2, total: 3})" % ZP)
        check("released build: the core refuses Mainnet keys (testnet-only)", r.get("error") == "testnet-only")
        r = tq.evaluate("TNWG.call({op: 'phrase_check', network: 'mainnet', phrase: '%s'})" % ZP)
        check("released build: no Mainnet address preview either", r.get("valid") is False and "Testnet keys only" in r.get("message", ""))
        check("released build: the page says Testnet only", "Testnet only" in tq.inner_text("footer") and "(Testnet)" in tq.title()
              and "Mainnet preview" not in tq.content() and "MAINNET PREVIEW" not in tq.content())
        tq.close()
    else:
        # ---------- 0.3.5: Mainnet switch ----------
        mn = b.new_context(accept_downloads=True, viewport={"width": 1300, "height": 1000}).new_page()
        mn.on("pageerror", lambda e: errors.append(str(e)))
        ready(mn)
        check("the page opens on Testnet, no red band", mn.evaluate("TNWG.state().network") == "testnet" and mn.is_hidden("#mainband"))
        mn.click("#n-main")
        check("Mainnet asks first: dialog open, switch button disabled until ticked", mn.evaluate("document.getElementById('netdlg').open")
              and mn.is_disabled("#netdlg-yes") and mn.evaluate("TNWG.state().network") == "testnet")
        mn.click("#netdlg-no")
        check("Stay on Testnet keeps Testnet", mn.evaluate("TNWG.state().network") == "testnet" and not mn.evaluate("document.getElementById('netdlg').open"))
        mn.click("#n-main"); mn.keyboard.press("Escape")
        check("Escape keeps Testnet", mn.evaluate("TNWG.state().network") == "testnet")
        st = mn.evaluate("TNWG.setNetwork('mainnet')")
        check("the API cannot skip the question: it opens the dialog", st["network"] == "testnet" and mn.evaluate("document.getElementById('netdlg').open"))
        mn.click("#netdlg-no")
        r = mn.evaluate("TNWG.call({op: 'new', network: 'mainnet', system: '00'.repeat(32), coef: '11'.repeat(32), dice: '1 2 3', sides: 6, need: 2, total: 3})")
        check("the core refuses Mainnet keys without accept_unaudited", r.get("error") == "mainnet-needs-ack")
        r = mn.evaluate("TNWG.call({op: 'new', network: 'main', system: '00'.repeat(32), coef: '11'.repeat(32), dice: '1 2 3', sides: 6, need: 2, total: 3})")
        check("a misspelt network is refused", r.get("error") == "bad-network")
        # a Testnet wallet first, then switch: it must clear
        mn.evaluate("(p) => TNWG.setPhrase(p)", ZP); mn.click("#b-make"); wait(mn, "!document.getElementById('out').hidden")
        tpub_ufvk = mn.evaluate("TNWG.make().public.ufvk")
        mn.click("#n-main"); mn.check("#netdlg-ok"); mn.click("#netdlg-yes")
        check("ticked and confirmed: Mainnet, red band, switch marked", mn.evaluate("TNWG.state().network") == "mainnet"
              and mn.is_visible("#mainband") and mn.get_attribute("#n-main", "aria-pressed") == "true")
        check("switching clears the Testnet wallet shown", mn.is_hidden("#out") and "switched to Mainnet" in mn.inner_text("#make-msg"))
        check("every network label says Mainnet", all(x == "Mainnet" for x in mn.eval_on_selector_all(".netname", "e => e.map(x => x.textContent)"))
              and "MAINNET" in mn.inner_text("#warnbox"))
        mn.click("#b-make"); wait(mn, "!document.getElementById('out').hidden")
        ad = mn.inner_text("#addrs")
        check("Mainnet: u1 and t1 addresses; index 0 and index 3 match BIP 44 m/44'/133'/0'/0/i",
              "\nu1" in "\n" + ad.replace("index 3\n", "index 3\n") and "t1NsgQNrmE6CoJGcqKoXspYdLGze8PA4hp9" in ad
              and "t1VYaUd1xTEk2zXqF7yoqacEWh1njz388Fa" in ad and "utest" not in ad and "tm" not in ad.split("Transparent")[1][:80]
              and "real ZEC" in ad)
        ms = {}
        for el in mn.query_selector_all("#files a"):
            with mn.expect_download() as dl:
                el.click()
            f = os.path.join(d, "m-" + dl.value.suggested_filename); dl.value.save_as(f); ms[dl.value.suggested_filename] = f
        mp = json.load(open(ms["tnwg-MAINNET.public.json"]))
        check("Mainnet files are named tnwg-MAINNET.*", sorted(ms) == ["tnwg-MAINNET.public.json", "tnwg-MAINNET.section-1.json", "tnwg-MAINNET.section-2.json", "tnwg-MAINNET.section-3.json"])
        check("public and section files say mainnet, coin type 133, keys differ from Testnet",
              mp["network"] == "mainnet" and mp["coin_type"] == 133 and mp["ufvk"].startswith("uview1") and mp["ufvk"] != tpub_ufvk
              and all(json.load(open(f))["network"] == "mainnet" for n, f in ms.items() if "section" in n))
        with mn.expect_download() as dl:
            mn.query_selector("#addrs .agroup .ahead button").click()
        check("saved address files are marked MAINNET", dl.value.suggested_filename.startswith("tnwg-MAINNET-"))
        r = tnwg("derive", ms["tnwg-MAINNET.public.json"], ms["tnwg-MAINNET.section-1.json"], ms["tnwg-MAINNET.section-3.json"])
        check("tnwg.py rebuilds the browser's Mainnet wallet", r.returncode == 0 and json.loads(r.stdout)["ufvk"] == mp["ufvk"])
        mn.click("#b-totest")
        check("Back to Testnet: no band, no dialog needed", mn.evaluate("TNWG.state().network") == "testnet" and mn.is_hidden("#mainband"))
        mn.set_input_files("#rb-files", [ms["tnwg-MAINNET.public.json"], ms["tnwg-MAINNET.section-1.json"], ms["tnwg-MAINNET.section-2.json"]])
        mn.click("#b-rb"); wait(mn, "document.getElementById('rb-msg').textContent.length > 0")
        check("a Mainnet wallet is not checked while on Testnet: it says to switch", "switch to Mainnet" in mn.inner_text("#rb-msg"))
        mn.reload(); wait(mn, "document.body.dataset.state === 'ready'")
        check("reloading opens on Testnet again", mn.evaluate("TNWG.state().network") == "testnet" and mn.is_hidden("#mainband"))
        mn.close()

    # ---------- 0.4.0 / 0.4.1: backup safety, 1 of 1 (no split), printable cards with QR codes ----------
    import numpy as np, zxingcpp
    from PIL import Image
    import io
    cq = b.new_page(); cq.on("pageerror", lambda e: errors.append(str(e))); cq_reqs = []; cq.on("request", lambda r: cq_reqs.append(r.url)); ready(cq)
    cq.click("#totals button:has-text('2') >> nth=0"); cq.click("#needs button:has-text('2')")
    s22 = cq.inner_text("#kofn-safety"); cq.click("#totals button:has-text('3')")
    s23 = cq.inner_text("#kofn-safety")
    check("backup safety: 2 of 2 is fair (no spare), 2 of 3 is good (one spare)", s22.startswith("Backup safety: fair") and s23.startswith("Backup safety: good") and "1 section" in s23)
    cq.click("#totals button:has-text('1 · no split')")
    st1 = cq.inner_text("#kofn-safety")
    check("1 · no split: 1 of 1, marked low and not recommended, needs offers only 1",
          cq.inner_text("#kofn-big") == "1 of 1" and "low (not recommended)" in st1 and cq.locator("#needs button").count() == 1
          and "low" in cq.get_attribute("#kofn-safety", "class"))
    cq.click("#b-roll"); settle(cq); cq.click("#b-make"); wait(cq, "document.querySelectorAll('#files a').length > 0")
    one = {}
    for el in cq.query_selector_all("#files a"):
        with cq.expect_download() as dl:
            el.click()
        f = os.path.join(d, "one-" + dl.value.suggested_filename); dl.value.save_as(f); one[dl.value.suggested_filename] = f
    pub1 = json.load(open(one["tnwg.public.json"]))
    check("1 of 1 makes a public file and one section; the page says it is as powerful as the 24 words",
          sorted(one) == ["tnwg.public.json", "tnwg.section-1.json"] and pub1["need"] == 1 and pub1["total"] == 1
          and "No split" in cq.inner_text("#out-msg") and "alone controls this wallet" in cq.inner_text("#sec-hint"))
    r1 = tnwg("derive", one["tnwg.public.json"], one["tnwg.section-1.json"])
    check("tnwg.py rebuilds a 1-of-1 wallet from its public file and its one section", r1.returncode == 0 and json.loads(r1.stdout)["ufvk"] == pub1["ufvk"])
    cq.click("#b-phrase"); w1 = " ".join(cq.evaluate("[...document.querySelectorAll('#words span')].map(s => s.textContent)"))
    # cards: stub the print dialog, then check what would print
    cq.evaluate("window.print = () => { window.__printed = (window.__printed || 0) + 1; }; 0")   # returns 0: an evaluated function would be called
    cq.click("#b-cards")
    info = cq.evaluate("""() => ({ printed: window.__printed, cls: document.body.className, n: document.querySelectorAll('#cards .pcard').length,
        pre: [...document.querySelectorAll('#cards .pcard pre')].map(p => p.textContent), words: [...document.querySelectorAll('#cards .w24 span')].map(s => s.textContent).join(' '),
        secret: document.querySelector('#cards .pcard .secret').textContent })""")
    sec1 = json.load(open(one["tnwg.section-1.json"]))
    check("cards (1 of 1): print asked once; one section card + one public card; texts are exactly the files; the 24 words match",
          info["printed"] == 1 and "cards-print" in info["cls"] and info["n"] == 2 and json.loads(info["pre"][0]) == sec1
          and json.loads(info["pre"][1]) == pub1 and info["words"].split() == w1.split() and len(w1.split()) == 24)
    check("cards (1 of 1): the card says it alone controls the wallet", "alone controls the wallet" in info["secret"])
    steps1 = cq.evaluate("document.querySelector('#cards .pcard ol').textContent")
    check("0.4.1 cards (1 of 1, Testnet): import into 'a wallet app that supports Zcash Testnet', with the birthday height; never 'any Zcash wallet'",
          "supports Zcash Testnet" in steps1 and "birthday height" in steps1 and "Any Zcash wallet" not in steps1 and "different addresses" in steps1)
    def decode_card(page, i):
        page.evaluate("document.body.classList.add('cards-print')"); page.emulate_media(media="print")
        png = page.locator("#cards .pcard >> nth=%d" % i).locator("svg.qr").screenshot()
        page.emulate_media(media="screen"); page.evaluate("document.body.classList.remove('cards-print')")
        img = np.array(Image.open(io.BytesIO(png)).convert("L"))
        res = zxingcpp.read_barcodes(img, formats=zxingcpp.BarcodeFormat.QRCode)
        return res[0].text if res else None
    q0 = decode_card(cq, 0); qp = decode_card(cq, 1)
    check("cards: the section QR code decodes to exactly the section file", q0 is not None and json.loads(q0) == sec1)
    check("cards: the public QR code decodes to exactly the public file", qp is not None and json.loads(qp) == pub1)
    cq.evaluate("window.dispatchEvent(new Event('afterprint'))")
    check("cards: removed from the page when printing ends", cq.evaluate("document.querySelectorAll('#cards *').length === 0 && !document.body.classList.contains('cards-print')"))
    # 2 of 3 cards with holders, plus the screen view is untouched
    cq.click("#totals button:has-text('3')"); cq.fill("#holders input >> nth=0", "Alice"); cq.fill("#holders input >> nth=2", "Carol")
    cq.click("#b-roll"); settle(cq); cq.click("#b-make"); wait(cq, "document.querySelectorAll('#files a').length > 0")
    made3 = cq.evaluate("TNWG.cards()")
    secs = cq.evaluate("[...document.querySelectorAll('#cards .pcard pre')].map(p => JSON.parse(p.textContent))")
    pub3 = secs[-1]
    check("cards (2 of 3): three section cards and a public card, holders named, each says 'any 2 rebuild'",
          made3["cards"] == 4 and [s["x"] for s in secs[:3]] == [1, 2, 3] and secs[0]["holder"] == "Alice" and secs[2]["holder"] == "Carol"
          and cq.evaluate("[...document.querySelectorAll('#cards .pcard .secret')].slice(0,3).every(e => e.textContent.includes('Any 2 sections rebuild'))"))
    dq = [decode_card(cq, i) for i in range(4)]
    # 0.4.1: birthday height (release height, a typed height, refusals, existing phrases) and the public QR code's level
    cardtxt = cq.inner_text("#cards"); publen = len(json.dumps(pub3, separators=(",", ":")).encode())
    check("0.4.1 cards: every card prints the birthday height (the Testnet release height 4,750,000)",
          made3["birthday"] == 4750000 and made3["birthdaySource"] == "release" and cardtxt.count("Birthday height 4,750,000") == 4)
    check("0.4.1 cards: the public QR uses level M when the file fits (2,331 bytes), else L with a line saying why",
          (made3["publicEcl"] == "M" and "too large for one QR" not in cardtxt) if publen <= 2331 else (made3["publicEcl"] == "L" and "too large for a stronger level" in cardtxt))
    cq.fill("#bday", "4812345"); t3 = cq.evaluate("TNWG.cards()")
    check("0.4.1 birthday: a typed current height is printed 100 blocks lower", t3["birthday"] == 4812245 and t3["birthdaySource"] == "typed" and "Birthday height 4,812,245" in cq.inner_text("#cards"))
    cq.fill("#bday", "48e5"); bad1 = cq.evaluate("TNWG.cards()"); cq.fill("#bday", "999999999"); bad2 = cq.evaluate("TNWG.cards()")
    check("0.4.1 birthday: not a whole number, or far beyond the chain, is refused with a message", bad1.get("error") == "bad-birthday" and bad2.get("error") == "bad-birthday")
    cq.fill("#bday", "")
    check("cards (2 of 3): every QR code decodes to exactly its card's text", all(q is not None and json.loads(q) == s for q, s in zip(dq, secs)))
    check("cards: hidden on screen; nothing left the computer", cq.is_hidden("#cards") and all(u.startswith("http://127.0.0.1:8765/") or u.startswith("blob:") or u.startswith("data:") for u in cq_reqs))
    # a wallet split from an existing phrase may be older than this page: no height is guessed for it
    cq.click("#m-phrase"); cq.evaluate("TNWG.setPhrase(%s)" % json.dumps(w1)); cq.click("#b-make"); wait(cq, "document.querySelectorAll('#files a').length > 0")
    ph = cq.evaluate("TNWG.cards()")
    check("0.4.1 birthday: a wallet from an existing phrase gets no guessed height; the cards say so",
          ph.get("birthday") is None and ph.get("birthdaySource") == "unknown" and "Birthday height: unknown" in cq.inner_text("#cards")
          and "first used" in cq.inner_text("#files"))
    cq.fill("#bday", "3000000"); ph2 = cq.evaluate("TNWG.cards()")
    check("0.4.1 birthday: for an existing phrase, a height the user knows is printed as typed", ph2["birthday"] == 3000000 and ph2["birthdaySource"] == "typed")
    cq.fill("#bday", ""); cq.click("#m-dice")
    if MN:
        cq.evaluate("TNWG.setNetwork('mainnet', {acceptUnaudited: true})"); cq.click("#b-roll"); settle(cq); cq.click("#b-make"); wait(cq, "document.querySelectorAll('#files a').length > 0")
        mnc = cq.evaluate("TNWG.cards()")
        check("Mainnet preview: the cards print the Mainnet release height", mnc["birthday"] == 3428143 and "Birthday height 3,428,143" in cq.inner_text("#cards"))
        check("Mainnet preview: cards say MAINNET, real ZEC, and name the MAINNET files",
              cq.evaluate("[...document.querySelectorAll('#cards .pcard .net')].every(e => e.textContent.includes('MAINNET'))") and "tnwg-MAINNET.public.json" in cq.inner_text("#cards"))
    cq.close()

    # ---------- 0.4.2: the grid shows a few rows at the start; a handle drags it taller; the TAZ button sits after Group ----------
    gq = b.new_page(); gq.on("pageerror", lambda e: errors.append(str(e))); ready(gq, grid=False)
    gh = lambda: gq.evaluate("document.getElementById('chips').getBoundingClientRect().height")
    gs = lambda: gq.evaluate("document.getElementById('chips').scrollHeight")
    h0 = gh()
    check("grid (0.4.7): dice not thrown yet show ?, marked as not thrown", set(gq.eval_on_selector_all("#chips .chip", "c => c.map(x => x.textContent)")) == {"?"}
          and gq.locator("#chips .chip.unset").count() == 100)
    check("grid: visible at the start, a few rows tall, named, with a Show all rows button and a drag handle",
          gq.is_visible("#chips") and gq.locator("#chips .chip").count() == 100 and 40 < h0 < gs() - 20
          and gq.inner_text("#gridlab") == "All 100 dice in a grid" and gq.inner_text("#b-grid") == "Show all rows"
          and gq.get_attribute("#b-grid", "aria-expanded") == "false" and gq.is_visible("#gridgrip") and "in the grid below" in gq.inner_text("#more"))
    bb = gq.locator("#gridgrip").bounding_box(); gq.mouse.move(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2); gq.mouse.down()
    gq.mouse.move(bb["x"] + bb["width"] / 2, bb["y"] + bb["height"] / 2 + 60, steps=5); gq.mouse.up()
    check("grid: dragging the handle down makes it taller", gh() > h0 + 40)
    gq.mouse.move(bb["x"] + bb["width"] / 2, bb["y"] + 70); gq.mouse.down(); gq.mouse.move(bb["x"] + bb["width"] / 2, bb["y"] + 2000, steps=5); gq.mouse.up()
    check("grid: dragged past the last row it shows every row and says so", abs(gh() - gs()) <= 2 and gq.get_attribute("#b-grid", "aria-expanded") == "true"
          and gq.inner_text("#b-grid") == "Show fewer rows")
    gq.click("#b-grid")
    check("grid: Show fewer rows goes back to a few rows", abs(gh() - h0) <= 2 and gq.get_attribute("#b-grid", "aria-expanded") == "false")
    gq.focus("#gridgrip"); gq.keyboard.press("ArrowDown"); gq.keyboard.press("ArrowDown")
    check("grid: the handle works from the keyboard (arrow keys)", gh() > h0 + 40)
    gq.click("#b-grid")
    check("grid: Show all rows shows every row", abs(gh() - gs()) <= 2)
    gq.click("#m-coins")
    check("grid: the label follows the mode", gq.inner_text("#gridlab") == "All 256 coins in a grid" and gq.is_visible("#chips"))
    # ---------- 0.4.7: one die is enough, first tap moves on, roll pulses while held, hex spinners, mix check, check-file link ----------
    op = b.new_page(); op.goto("http://127.0.0.1:8765/tnwg/offline"); wait(op, "document.body.dataset.state === 'ready'")
    check("0.4.7: the page opens on the 16-sided spinners, all ?", op.get_attribute("#m-spin", "aria-pressed") == "true" and op.evaluate("TNWG.state().throws.every(v => v === 0)")
          and op.inner_text("#b-roll") == "Spin")
    op.close()
    f5 = b.new_page(); f5.on("pageerror", lambda e: errors.append(str(e))); ready(f5, grid=False)
    check("0.4.7: make is off before any die is set", f5.is_disabled("#b-make") and "pulse" not in (f5.get_attribute("#b-roll", "class") or ""))
    f5.click("#chips .chip >> nth=0")
    st = f5.evaluate("TNWG.state()")
    check("0.4.7: the first tap on a ? die sets it to 1 and holds it", st["throws"][0] == 1 and st["held"] == [0] and f5.inner_text("#chips .chip >> nth=0") == "1")
    check("0.4.7: one die set is enough to make a wallet (device bytes always mixed in)", not f5.is_disabled("#b-make") and st["record"] == "d6:1")
    check("0.4.7: the roll button pulses while a die is held", "pulse" in (f5.get_attribute("#b-roll", "class") or ""))
    f5.click("#b-reveal")
    wait(f5, "document.getElementById('h-twice').textContent.length > 0")
    check("0.4.7: check by hand works in dice mode: device hex, the exact record, both hashes, and a second SHA-256 from the browser",
          len(f5.inner_text("#h-sys")) == 64 and f5.inner_text("#h-rec") == "d6:1" and len(f5.inner_text("#h-b")) == 64
          and "Checked twice" in f5.inner_text("#h-twice") and "heads 1, tails 2" in f5.inner_text("#h-what"))
    f5.click("#b-reveal")
    f5.click("#b-make"); wait(f5, "!document.getElementById('out').hidden")
    check("0.4.7: a wallet from one set die", "utest1" in f5.inner_text("#addrs"))
    f5.click("#m-spin")
    check("0.4.7: spinner grid shows ? for not spun yet, 64 tops", f5.inner_text("#chips .chip >> nth=0") == "?" and len(f5.evaluate("TNWG.state()")["throws"]) == 64)
    f5.click("#chips .chip >> nth=0")
    check("0.4.7: first tap on a top goes to face 0", f5.inner_text("#chips .chip >> nth=0") == "0" and f5.evaluate("TNWG.state()")["throws"][0] == 1)
    f5.click("#manybox summary"); f5.fill("#many", "3 B 0 F"); f5.click("#b-many")
    check("0.4.7: spins typed as hex digits 3 B 0 F become faces 4 12 1 16", f5.evaluate("TNWG.state()")["throws"] == [4, 12, 1, 16])
    check("0.4.7: Check this file links to the signed checksum list", f5.get_attribute("#b-checkfile", "href") == "https://jacknrose.co.uk/downloads#check")
    f5.close()
    check("dropdown sections show an Open label (0.4.2)", gq.evaluate("getComputedStyle(document.querySelector('#manybox summary'), '::after').content") == '"Open"')
    gq.click("#manybox summary")
    check("an open section says Close", gq.evaluate("getComputedStyle(document.querySelector('#manybox summary'), '::after').content") == '"Close"')
    gq.click("#manybox summary")
    gq.click("#m-phrase")
    check("grid: no toggle in seed-phrase mode", gq.is_hidden("#b-grid"))
    gq.click("#m-dice"); gq.click("#b-grid")
    check("grid: back to a few rows (still visible)", gq.is_visible("#chips") and gq.get_attribute("#b-grid", "aria-expanded") == "false")
    pos = gq.evaluate("""(() => { const g = document.getElementById('m-group').getBoundingClientRect(), t = document.querySelector('#tazbox summary').getBoundingClientRect();
        return [Math.round(t.left - g.right), Math.round(Math.abs((t.top + t.bottom) / 2 - (g.top + g.bottom) / 2)), document.getElementById('tazbox').previousElementSibling.className] })()""")
    check("TAZ button: right after Group, on the same line", pos[0] > 0 and pos[0] < 20 and pos[1] <= 2 and pos[2] == "seg")
    gq.close()

    # ---------- 0.3.7: the TAZ box (a link out; the page itself sends nothing) ----------
    tz = b.new_page(); tz.on("pageerror", lambda e: errors.append(str(e))); tz_reqs = []
    tz.on("request", lambda r: tz_reqs.append(r.url)); ready(tz)
    tz.click("#tazbox summary")
    check("TAZ box: opens beside the tabs with the faucet link (new tab) and our return address",
          tz.is_visible(".tazpanel") and tz.get_attribute("#taz-go", "href") == "https://jacknrose.co.uk/faucet-taz"
          and tz.get_attribute("#taz-go", "target") == "_blank" and tz.inner_text("#taz-ret") == "utest1es0elnnnmte6es3w0w9xxufp043cfjmrkxaulj2n5yr9zk58kv4ujx7fu58q5ws99twfladdt22uk63pwhzx4usky03k68m228exvpw7nqg7krq74jf5eq6e9q8w0lngdv7gerr4qg6us3kw3splhh0wgsldn55zwy4etszdrk206xus4fxs0t3znhg7kumwefm5cz25g5e0slx8sx3")
    check("TAZ box: opening it makes no network request", all(u.startswith("http://127.0.0.1:8765/") or u.startswith("blob:") or u.startswith("data:") for u in tz_reqs))
    if MN:
        tz.evaluate("TNWG.setNetwork('mainnet', {acceptUnaudited: true})")
        check("Mainnet preview: the TAZ box hides on Mainnet", tz.is_hidden("#tazbox"))
    tz.close()
    # ---------- the policy travels inside the file ----------
    fpg = b.new_page()
    fpg.on("pageerror", lambda e: errors.append(str(e)))
    fpg.goto("file://" + os.path.abspath(PAGE)); wait(fpg, "document.body.dataset.state === 'ready'")
    seen = fpg.evaluate("""() => new Promise((res) => { const s = []; document.addEventListener('securitypolicyviolation', (e) => s.push(e.violatedDirective));
        const i = new Image(); i.src = 'https://example.com/p.png'; fetch('https://example.com/x').catch(() => {}); setTimeout(() => res(s), 1500); })""")
    check("a copy opened from disk works, and its own policy blocks the network (connect-src and img-src violations)",
          "connect-src" in seen and "img-src" in seen)
    fpg.close()

    # ---------- 0.3.5: spinners ----------
    sp = b.new_context(accept_downloads=True, viewport={"width": 1300, "height": 1000}).new_page()
    sp.on("pageerror", lambda e: errors.append(str(e)))
    ready(sp)
    sp.click("#m-spin")
    st = sp.evaluate("TNWG.state()")
    check("spinners: 64 unspun 16-sided tops (256 bits), no sides menu (0.4.7), 8 per row",
          len(st["throws"]) == 64 and set(st["throws"]) == {0} and st["sides"] == 16 and sp.is_hidden("#sidesel")
          and sp.evaluate("getComputedStyle(document.getElementById('chips')).gridTemplateColumns.split(' ').length") == 8)
    sp.click("#b-roll"); settle(sp)
    st = sp.evaluate("TNWG.state()")
    check("spinning fills every spinner with 1..16, record d16, 256 bits",
          all(1 <= v <= 16 for v in st["throws"]) and st["record"] == "d16:" + ",".join(map(str, st["throws"])) and sp.inner_text("#t-bits").startswith("256")
          and not sp.is_disabled("#b-make"))
    for _ in range(3):
        sp.click("#chips .chip >> nth=9")
    v9 = sp.evaluate("TNWG.state().throws[9]")
    sp.click("#b-roll"); settle(sp)
    check("a spinner set by hand is held through a spin", sp.evaluate("TNWG.state().throws[9]") == v9 and sp.evaluate("TNWG.state().held") == [9])
    check("0.4.7: the sides menu is hidden (16-sided top, faces 0-F)", sp.is_hidden("#spin-sides"))
    sp.evaluate("TNWG.setSides(10)")
    st = sp.evaluate("TNWG.state()")
    check("10 sides: 78 spinners (78 x log2 10 = 259 bits), all unspun, holds cleared", len(st["throws"]) == 78 and set(st["throws"]) == {0}
          and st["sides"] == 10 and st["held"] == [] and "10-sided" in sp.inner_text("#tip"))
    sp.evaluate("TNWG.setCount(39)"); n = len(sp.evaluate("TNWG.state()")["throws"]); sp.evaluate("TNWG.setCount(78)")
    check("½ of 78 is 39", n == 39)
    sp.click("#manybox summary"); sp.fill("#many", "3 11 2"); sp.click("#b-many")
    check("11 on a 10-sided spinner is refused", "1 to 10" in sp.inner_text("#many-msg"))
    sp.fill("#many", " ".join(str(i % 10 + 1) for i in range(78))); sp.click("#b-many")
    st = sp.evaluate("TNWG.state()")
    check("78 typed spins go on the grid, record d10", len(st["throws"]) == 78 and st["record"].startswith("d10:"))
    r = sp.evaluate("(() => { try { TNWG.setSides(17); return 'ok'; } catch (e) { return String(e.message); } })()")
    check("the API refuses 17 sides", "3 to 16" in r)
    sp.evaluate("TNWG.setSides(16)")
    spins = " ".join(str((i * 7) % 16 + 1) for i in range(64))
    sys_hex = "ab" * 32
    rr = sp.evaluate("(a) => TNWG.call({op: 'new', system: a[0], coef: '22'.repeat(32), dice: a[1], sides: 16, need: 2, total: 3})", [sys_hex, spins])
    check("the page's core takes 16-sided spins: d16 record in the wallet", rr.get("dice_record", "").startswith("d16:") and rr["public"]["randomness"]["dice"] == "d16")
    # group: spinners
    sp.click("#m-group"); sp.click("#g-spin")
    check("group mode can use spinners", sp.evaluate("TNWG.state().sides") == 16 and sp.locator("#chips .chip").count() == 64)
    sp.close()
    m = b.new_page(viewport={"width": 375, "height": 800})
    m.on("pageerror", lambda e: errors.append(str(e)))
    ready(m)
    m.click("#b-roll")
    settle(m)
    m.screenshot(path=os.path.join(OUT, "shot-mobile.png"), full_page=False)
    check("no horizontal scrolling on a phone", m.evaluate("document.documentElement.scrollWidth <= 375"))
    m.click("#m-coins")
    m.screenshot(path=os.path.join(OUT, "shot-mobile-coins.png"), full_page=False)
    check("no horizontal scrolling on a phone with the 256-coin grid", m.evaluate("document.documentElement.scrollWidth <= 375"))
    m.click("#m-spin"); m.click("#b-roll"); settle(m)
    m.screenshot(path=os.path.join(OUT, "shot-mobile-spin.png"), full_page=False)
    check("no horizontal scrolling on a phone with spinners", m.evaluate("document.documentElement.scrollWidth <= 375"))
    if MN:
        m.evaluate("TNWG.setNetwork('mainnet', {acceptUnaudited: true})")
        m.screenshot(path=os.path.join(OUT, "shot-mobile-mainnet.png"), full_page=False)
        check("no horizontal scrolling on a phone on Mainnet, band visible", m.evaluate("document.documentElement.scrollWidth <= 375") and m.is_visible("#mainband"))
    check("phone coin cells are big enough to tap (at least 18 px)", m.evaluate("document.querySelector('#chips .chip').getBoundingClientRect().width >= 18"))
    others = [u for u in reqs if not u.startswith("http://127.0.0.1:8765/tnwg/offline") and not u.startswith("blob:")]
    check("no network request except loading the page itself", not others)
    check("no errors in the page", not errors)
    if errors or others:
        print(errors[:5], others[:5])
    b.close()
print(f"{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
