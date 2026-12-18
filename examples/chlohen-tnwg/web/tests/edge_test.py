#!/usr/bin/env python3
"""Edge cases for TNWG offline 0.3.3, beyond browser_test.py. Prints PASS/FAIL per case."""
import http.server, json, sys, threading
from playwright.sync_api import sync_playwright

PAGE = sys.argv[1]
CSP = open(PAGE + ".csp").read(); HTML = open(PAGE, "rb").read()


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", CSP); self.end_headers(); self.wfile.write(HTML)

    def log_message(self, *a): pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8766), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
ok = bad = 0


def check(n, c, info=""):
    global ok, bad
    print(("PASS " if c else "FAIL ") + n + ("" if c else f"   [{info}]")); ok += bool(c); bad += not c


def wait(pg, js, t=20):
    import time
    end = time.time() + t
    while time.time() < end:
        if pg.evaluate(js): return True
        pg.wait_for_timeout(80)
    raise TimeoutError(js)


errors = []
with sync_playwright() as p:
    b = p.chromium.launch()
    for vp, motion in (((1300, 1000), "no-preference"), ((375, 800), "reduce")):
        ctx = b.new_context(viewport={"width": vp[0], "height": vp[1]}, reduced_motion=motion)
        pg = ctx.new_page(); pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.on("console", lambda m: m.type == "error" and errors.append(m.text))
        pg.goto("http://127.0.0.1:8766/"); wait(pg, "document.body.dataset.state === 'ready'"); pg.click("#m-dice")
        pg.click("#b-grid")   # 0.3.8: the grid starts closed
        tag = f"[{vp[0]}px, motion {motion}] "

        # typed more than the grid holds -> typed mode; quick counts do nothing, tray says how many are typed
        pg.click("#m-coins"); pg.click("#manybox summary")
        pg.fill("#many", " ".join("HT"[(i * 7) % 3 % 2] for i in range(300))); pg.click("#b-many")
        st = pg.evaluate("TNWG.state()")
        check(tag + "300 typed coins: all used, grid hidden, tray says typed in", len(st["throws"]) == 300 and pg.inner_text("#chips") == ""
              and "typed in" in pg.inner_text("#more"), (len(st["throws"]), pg.inner_text("#more")))
        pg.evaluate("TNWG.setCount(128)")
        check(tag + "a count change is ignored while typed throws are in use", len(pg.evaluate("TNWG.state()")["throws"]) == 300)
        pg.click("#b-many-clear")
        st = pg.evaluate("TNWG.state()")
        check(tag + "back to the tray restores the grid", len(st["throws"]) in (256,) and pg.inner_text("#more") != "", len(st["throws"]))

        # exactly 256 typed coins go on the grid
        pg.fill("#many", "1 0 " * 128); pg.click("#b-many")
        st = pg.evaluate("TNWG.state()")
        check(tag + "256 typed coins go on the grid", len(st["throws"]) == 256 and pg.locator("#chips .chip").count() == 256)

        # double roll while busy is ignored, no errors
        pg.click("#b-roll"); pg.click("#b-roll", force=True)
        wait(pg, "!document.body.classList.contains('busy')")
        st = pg.evaluate("TNWG.state()")
        check(tag + "rolling twice quickly is safe", len(st["throws"]) == 256 and all(v in (1, 2) for v in st["throws"]))

        # group mode: coins start tails; quick counts work there too
        pg.click("#m-group"); pg.click("#g-coins")
        st = pg.evaluate("TNWG.state()")
        check(tag + "group coins: grid present, count shown", pg.inner_text("#count") == str(len(st["throws"])))
        pg.evaluate("TNWG.setCount(85)")
        check(tag + "group: a count of 85 works", len(pg.evaluate("TNWG.state()")["throws"]) == 85)
        r = pg.evaluate("TNWG.group.myCodes('Ann')")
        check(tag + "group codes from untouched tails still work (device randomness)", r.get("commit_code", "").startswith("TNWG-C1:"), r)

        # phrase mode: count buttons hidden with the tray; no crash on update
        pg.click("#m-phrase")
        check(tag + "phrase mode hides the throw controls", pg.is_hidden("#b-roll"))

        # API: setCount bounds
        pg.click("#m-dice")
        a = pg.evaluate("[TNWG.setCount(0).throws.length, TNWG.setCount(1000).throws.length, TNWG.setCount(37).throws.length]")
        check(tag + "setCount clamps to 1..100 for dice", a == [1, 100, 37], a)

        # new device bytes clear a made wallet
        pg.evaluate("TNWG.setCount(100)"); pg.click("#b-roll"); wait(pg, "!document.body.classList.contains('busy')")
        pg.click("#b-make"); wait(pg, "!document.getElementById('out').hidden")
        pg.click("#b-new")
        check(tag + "New device bytes clears the wallet shown", pg.is_hidden("#out"))

        # make twice in a row without changes: second make works (fresh device bytes), state made
        pg.click("#b-make"); wait(pg, "!document.getElementById('out').hidden"); fp1 = pg.evaluate("TNWG.state().fingerprint")
        pg.click("#b-make"); wait(pg, "!document.getElementById('out').hidden"); fp2 = pg.evaluate("TNWG.state().fingerprint")
        check(tag + "Make again gives a new wallet and shows it", fp1 != fp2 and not pg.is_hidden("#out")
              and pg.evaluate("document.body.dataset.state") == "made", (fp1, fp2))

        # show words, then change input: words gone
        pg.click("#b-phrase"); has = pg.locator("#words span").count()
        pg.click("#chips .chip >> nth=3")
        check(tag + "shown seed words disappear when the input changes", has == 24 and pg.locator("#words span").count() == 0
              and pg.get_attribute("#b-phrase", "aria-checked") == "false")

        # layout: no horizontal scroll, readout lines do not overlap
        check(tag + "no horizontal scroll", pg.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        ov = pg.evaluate("""() => { const a = document.getElementById('tally').getBoundingClientRect(), s = document.querySelector('.readout .rs').getBoundingClientRect();
            return !(a.right > s.left && a.left < s.right && a.bottom > s.top && a.top < s.bottom); }""")
        check(tag + "tally and tray hint do not overlap", ov)
        pg.screenshot(path=f"/tmp/tnwg-hunt/hunt-{vp[0]}.png", full_page=True)
        ctx.close()
    b.close()
check("no page or console errors", not errors, errors[:5])
print(f"{ok} passed, {bad} failed")
