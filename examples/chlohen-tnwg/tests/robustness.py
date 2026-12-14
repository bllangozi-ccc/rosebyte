#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TNWG bad-input robustness test (jacknrose, AiA). Suggested on the Zcash forum (post #21).
Each malformed seed input must either be REFUSED or give exactly the SAME keys and addresses as the
clean input. A DIFFERENT result from a malformed input is a failure. Uses only public test phrases."""

import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "target", "release", "chlohen-tnwg")
with open(os.path.join(HERE, "bip39-english.txt"), encoding="ascii") as fh:
    WORDS = fh.read().split()  # the BIP 39 English word list
assert len(WORDS) == 2048


def run(stdin_bytes):
    p = subprocess.run([BIN, "derive", "--count", "2"], input=stdin_bytes, capture_output=True, check=False)
    if p.returncode:
        err = p.stderr.decode(errors="replace").strip()
        return "REFUSED", err.split("]")[0].split("[")[-1] if "[" in err else err[:40]
    v = json.loads(p.stdout)
    return "OK", json.dumps(v, sort_keys=True)


def phrase_from(rng):
    p = subprocess.run(
        [BIN, "phrase"], input=f"entropy:{rng.getrandbits(256):064x}".encode(), capture_output=True, check=True
    )
    return p.stdout.decode().split()


results = []


def case(group, name, data, base, expect_same_ok=True):
    st, out = run(data if isinstance(data, bytes) else data.encode("utf-8"))
    if st == "REFUSED":
        verdict = "refused"
    else:
        verdict = "same keys" if out == base else "DIFFERENT KEYS"
    ok = verdict != "DIFFERENT KEYS"
    results.append({"group": group, "case": name, "result": verdict if st == "OK" else f"refused [{out}]", "pass": ok})


def j(ws, sep=" "):
    return sep.join(ws)


def suite(words, tag):
    clean = " ".join(words)
    st, base = run(clean.encode())
    assert st == "OK", base
    w = list(words)
    # 1 misspelled words
    for pos in (0, 11, 23):
        bad = list(w)
        bad[pos] = bad[pos][:-1] + ("x" if bad[pos][-1] != "x" else "y")
        case("misspelled words", f"{tag}: one letter changed in word {pos + 1} ({bad[pos]})", j(bad), base)
    bad = list(w)
    bad[3] = bad[3][1:]
    case("misspelled words", f"{tag}: first letter dropped from word 4", j(bad), base)
    bad = list(w)
    bad[7] = bad[7] + bad[7][-1]
    case("misspelled words", f"{tag}: last letter doubled in word 8", j(bad), base)
    bad = [x[:4] for x in w]
    case("misspelled words", f"{tag}: every word cut to its first 4 letters", j(bad), base)
    # 2 padding
    case("padding", f"{tag}: leading and trailing spaces", "   " + clean + "   ", base)
    case("padding", f"{tag}: double spaces between words", j(w, "  "), base)
    case("padding", f"{tag}: tabs between words", j(w, "\t"), base)
    case("padding", f"{tag}: no-break spaces (U+00A0) between words", j(w, "\u00a0"), base)
    case("padding", f"{tag}: ideographic spaces (U+3000) between words", j(w, "\u3000"), base)
    case(
        "padding", f"{tag}: zero-width space (U+200B) inside a word", j([w[0][:2] + "\u200b" + w[0][2:]] + w[1:]), base
    )
    case("padding", f"{tag}: byte-order mark at the start", "\ufeff" + clean, base)
    # 3 line breaks
    case("line breaks", f"{tag}: one word per line", j(w, "\n"), base)
    case("line breaks", f"{tag}: Windows line endings (CRLF)", j(w, "\r\n"), base)
    case(
        "line breaks",
        f"{tag}: blank lines before, between and after",
        "\n\n" + j(w[:12]) + "\n\n\n" + j(w[12:]) + "\n\n",
        base,
    )
    case("line breaks", f"{tag}: line break in the middle of a word", j([w[0][:2] + "\n" + w[0][2:]] + w[1:]), base)
    # 4 capitalisation
    case("capitalisation", f"{tag}: first word capitalised", j([w[0].capitalize()] + w[1:]), base)
    case("capitalisation", f"{tag}: all capitals", clean.upper(), base)
    case(
        "capitalisation",
        f"{tag}: alternating case",
        "".join(c.upper() if i % 2 else c for i, c in enumerate(clean)),
        base,
    )
    # 5 invalid combinations
    case("invalid combinations", f"{tag}: first two words swapped", j([w[1], w[0]] + w[2:]), base)
    case("invalid combinations", f"{tag}: 23 words (last missing)", j(w[:-1]), base)
    case("invalid combinations", f"{tag}: 25 words (one extra)", j(w + [w[0]]), base)
    case("invalid combinations", f"{tag}: the same word 24 times", j([w[5]] * 24), base)
    case("invalid combinations", f"{tag}: words in reverse order", j(w[::-1]), base)
    case("invalid combinations", f"{tag}: empty input", "", base)
    # 6 extra or missing entropy bits
    # entropy form: recover the hex from the phrase via the word indices
    bits = "".join(format(WORDS.index(x), "011b") for x in w)
    e = f"{int(bits[:256], 2):064x}"
    case("entropy bits", f"{tag}: the same seed given as 64 hex digits", "entropy:" + e, base)
    case("entropy bits", f"{tag}: same hex in capitals", "entropy:" + e.upper(), base)
    case("entropy bits", f"{tag}: one extra byte (33 bytes)", "entropy:" + e + "00", base)
    case("entropy bits", f"{tag}: one byte short (31 bytes)", "entropy:" + e[:-2], base)
    case("entropy bits", f"{tag}: one extra hex digit (odd length)", "entropy:" + e + "0", base)
    case("entropy bits", f"{tag}: '0x' prefix", "entropy:0x" + e, base)
    case(
        "entropy bits",
        f"{tag}: spaces inside the hex",
        "entropy:" + " ".join(e[i : i + 8] for i in range(0, 64, 8)),
        base,
    )
    # 7 invalid characters
    case("invalid characters", f"{tag}: comma after each word", j([x + "," for x in w]), base)
    case(
        "invalid characters",
        f"{tag}: numbered words (1. abandon 2. ...)",
        j([f"{i + 1}. {x}" for i, x in enumerate(w)]),
        base,
    )
    case(
        "invalid characters",
        f"{tag}: Cyrillic '\u0430' in place of Latin 'a'",
        clean.replace("a", "\u0430", 1) if "a" in clean else clean + "\u0430",
        base,
    )
    case(
        "invalid characters",
        f"{tag}: accented letter (\u00e9)",
        clean.replace("e", "\u00e9", 1) if "e" in clean else clean + "\u00e9",
        base,
    )
    case(
        "invalid characters",
        f"{tag}: decomposed accent (e + U+0301)",
        clean.replace("e", "e\u0301", 1) if "e" in clean else clean + "e\u0301",
        base,
    )
    case("invalid characters", f"{tag}: emoji at the end", clean + " \U0001f511", base)
    case("invalid characters", f"{tag}: NUL byte in the middle", clean[:10] + "\x00" + clean[10:], base)
    case(
        "invalid characters",
        f"{tag}: invalid UTF-8 bytes",
        clean.encode()[:10] + b"\xff\xfe" + clean.encode()[10:],
        base,
    )
    case("invalid characters", f"{tag}: quotes around the phrase", '"' + clean + '"', base)


def checksum_scan(words, pos):
    """Swap one word for each of the other 2047 words. BIP 39's 8-bit checksum lets about 1 in 256 through:
    those are different, valid seeds by design. Count them and check each really is a different wallet."""
    clean = " ".join(words)
    _, base = run(clean.encode())
    passed = refused = 0
    for cand in WORDS:
        if cand == words[pos]:
            continue
        ws = list(words)
        ws[pos] = cand
        st, out = run(" ".join(ws).encode())
        if st == "OK":
            passed += 1
            assert out != base
        else:
            refused += 1
    return passed, refused


rng = random.Random(20261214)
suite(["abandon"] * 23 + ["art"], "BIP 39 test phrase")
for k in range(3):
    suite(phrase_from(rng), f"random test phrase {k + 1}")
p, r = checksum_scan(phrase_from(rng), 11)
fails = [x for x in results if not x["pass"]]
groups = {}
for x in results:
    g = groups.setdefault(x["group"], [0, 0, 0])
    g[0] += 1
    g[1] += x["result"].startswith("refused")
    g[2] += x["result"] == "same keys"
with open(os.path.join(HERE, "..", "tnwg-robustness.json"), "w", encoding="utf-8") as fh:
    json.dump(
        {
            "cases": results,
            "checksum_scan": {"word": 12, "swapped_in": 2047, "accepted_as_other_valid_seed": p, "refused": r},
            "groups": groups,
            "failures": len(fails),
        },
        fh,
        indent=1,
    )
print(f"{len(results)} cases, {len(fails)} failures")
for g, (n, rf, same) in groups.items():
    print(f"  {g}: {n} cases, {rf} refused, {same} same keys")
print(
    f"  checksum scan: word 12 replaced by each of 2047 others: {r} refused, {p} accepted"
    " (each a different valid seed, as BIP 39 allows)"
)
for x in fails:
    print("FAIL", x)
