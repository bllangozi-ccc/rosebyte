# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the RoseByte authors. See NOTICE: the licensed RoseByte dictionary is not covered.
"""RBSD v3 shorthand: a strict decoding superset of RBSD v2 and v1.

Forms (every v1 / v2 form keeps its exact meaning):
    ~~       a literal ~                                                         (v1)
    ~07      v1 snippet: '~' + exactly two ASCII digits                          (v1, 00..99)
    ~3k      v2 snippet: '~' + one ASCII digit + one ASCII letter, fixed width   (v2; v3 fills free slots)
    ~Qa      word code: '~' + the MAXIMAL run of ASCII letters/digits, starting with a letter
             (v1 / v2 codes unchanged). v3 adds new word codes AND puts multi-character phrases and
             whole code lines in this space ("phrase" entries, e.g. ~QQa -> 'if err != nil {' in the demo dictionary).
    ~_Ab     NEW v3 snippet: '~' + '_' + exactly two ASCII letters/digits, fixed width (3844 slots)

Decoding, left to right, after a '~':
    next is '~'                        -> literal '~', 2 chars
    next is a digit, then digit/letter -> fixed 3-char snippet code (v1 or v2 table)
    next is '_'                        -> fixed 4-char snippet code '_' + 2 alnum (v3 table)
    otherwise                          -> maximal ASCII-alnum run = word/phrase code
Why this is a superset: v1 and v2 encoders only ever emit '~' followed by '~', a digit, or a letter.
'~_' therefore never occurs in a v1/v2 stream (a literal '~_' is written '~~_', and '~~' is read
first). Every v1/v2 code keeps its value, and v3 only ADDS codes that v1/v2 never emitted, so every
v1/v2 text is parsed into exactly the same tokens and expands identically. A v1/v2 decoder given
v3 text raises "Unknown shorthand code" (for '~_' the word-code run is empty), never decodes wrongly.
Why fixed width is safe: '~_' + 2 chars is fixed, so whatever follows (letters, digits, '_', '~')
is read as ordinary text / the next token. A word-form code is safe only when the next character is
NOT an ASCII letter/digit, so the encoder emits a phrase code only in that case (words always end at
a non-word character, so word codes are always safe, exactly as in v1/v2).

Encoder: at each position, a literal '~' is escaped; otherwise all snippets and phrases (v1+v2+v3)
are tried longest first; a candidate needs (a) whole-word boundaries where it starts/ends with a word
character, and (b) for phrase codes, a non-alnum next character; the first that passes is used.
Otherwise a whole identifier is replaced by its shortest code if that saves bytes.
NEW in v3 (encoder only, no new decoding rule): an identifier without a code of its own is coded in
parts where the decoder can see where each code ends:
  * snake_case: split at '_'; each part (starting with a letter) is coded on its own, because the
    '_' after it is not alnum and ends the word code: element_id -> ~Qf_id (demo dictionary)
  * camelCase: only the LAST segment (a capital + lowercase letters) after a lowercase letter/digit
    is coded, because only it is followed by a non-alnum: getWidget -> get~Qi with a code for 'Widget'
    (a code in the middle would be read as one longer code, so the encoder never does that)
  The literal text before a code needs no marker: the decoder copies text until the next '~'.
"""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORDCH = re.compile(r'[A-Za-z0-9_]')
WORD_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
CAMEL = re.compile(r'([A-Za-z0-9_]*[a-z0-9])([A-Z][a-z]+)\Z')
_D = {}


def _is_digit(c):
    return '0' <= c <= '9'


def _is_alpha(c):
    return 'a' <= c <= 'z' or 'A' <= c <= 'Z'


def _is_alnum(c):
    return _is_digit(c) or _is_alpha(c)


def _is_word(c):
    return _is_alnum(c) or c == '_'


def build(raw):
    """Tables from a dictionary object (e.g. test-vectors/rbsd_demo.json)."""
    codes, words = {}, {}
    for e in raw['words']:
        w, c = ((e[0], e[1]) if isinstance(e, list) else (e['w'], e['c']))
        codes[c] = w
        if len(c) + 1 < len(w) and (w not in words or len(c) < len(words[w])):
            words[w] = c
    snip_codes = {}
    cand = {}                       # text -> (code, needs_non_alnum_after)
    for e in raw['snippets']:
        t, c = ((e[0], e[1]) if isinstance(e, list) else (e['s'], e['c']))
        snip_codes[c] = t
        cand.setdefault(t, (c, False))
    for e in raw.get('phrases', []):
        t, c = ((e[0], e[1]) if isinstance(e, list) else (e['p'], e['c']))
        codes[c] = t
        cand.setdefault(t, (c, True))
    order = sorted(cand, key=len, reverse=True)
    b3, b1 = {}, {}
    for s in order:
        if len(s) >= 3:
            b3.setdefault(s[:3], []).append(s)
        else:
            b1.setdefault(s[0], []).append(s)
    return {'raw': raw, 'words': words, 'codes': codes, 'snip_codes': snip_codes, 'cand': cand,
            'b3': b3, 'b1': b1}


def load(path):
    """Load a dictionary file (e.g. test-vectors/rbsd_demo.json, or your licensed one)."""
    path = str(path)
    d = _D.get(path)
    if d is None:
        d = _D[path] = build(json.loads(Path(path).read_text()))
    return d


def _part(p, words):
    """One snake_case part (or a whole identifier without '_'): its code, or its camel tail coded."""
    c = words.get(p)
    if c:
        return '~' + c
    m = CAMEL.match(p)
    if m:
        c = words.get(m.group(2))
        if c:
            return m.group(1) + '~' + c
    return p


def code_ident(w, words):
    """Shorthand for one identifier (maximal [A-Za-z_][A-Za-z0-9_]*). Returns w itself if nothing saves."""
    c = words.get(w)
    if c:
        return '~' + c
    if '_' in w:
        return '_'.join(_part(p, words) if p and _is_alpha(p[0]) else p for p in w.split('_'))
    return _part(w, words)


def shorten(text, d=None, stats=None):
    """stats: optional dict, counts how often each code is emitted."""
    if d is None: raise ValueError('pass a dictionary: rbsd3.load(path)')
    out, i, n = [], 0, len(text)
    b3, b1, cand, words = d['b3'], d['b1'], d['cand'], d['words']
    while i < n:
        ch = text[i]
        if ch == '~':
            out.append('~~'); i += 1; continue
        hit = None
        for lst in (b3.get(text[i:i + 3]), b1.get(ch)):
            if not lst:
                continue
            for s in lst:
                if text.startswith(s, i):
                    end = i + len(s)
                    if _is_word(s[0]) and i > 0 and _is_word(text[i - 1]):
                        continue
                    nxt = text[end] if end < n else ''
                    if _is_word(s[-1]) and nxt and _is_word(nxt):
                        continue
                    code, wf = cand[s]
                    if wf and nxt and _is_alnum(nxt):
                        continue
                    hit = s; break
            if hit is not None:
                break
        if hit is not None:
            code = cand[hit][0]
            out.append('~' + code); i += len(hit)
            if stats is not None:
                stats[code] = stats.get(code, 0) + 1
            continue
        if _is_word(ch) and (i == 0 or not _is_word(text[i - 1])):
            m = WORD_RE.match(text, i)
            if m:
                w = m.group(0)
                code = words.get(w)
                if code:
                    out.append('~' + code)
                    if stats is not None:
                        stats[code] = stats.get(code, 0) + 1
                else:
                    out.append(code_ident(w, words))
                i = m.end(); continue
            j = i
            while j < n and _is_word(text[j]):
                j += 1
            out.append(text[i:j]); i = j; continue
        out.append(ch); i += 1
    return ''.join(out)


def expand(text, d=None):
    if d is None: raise ValueError('pass a dictionary: rbsd3.load(path)')
    out, i, n = [], 0, len(text)
    codes, snip_codes = d['codes'], d['snip_codes']
    while i < n:
        ch = text[i]
        if ch != '~':
            j = text.find('~', i)
            if j < 0:
                j = n
            out.append(text[i:j]); i = j; continue
        if i + 1 < n and text[i + 1] == '~':
            out.append('~'); i += 2; continue
        if i + 2 < n and _is_digit(text[i + 1]) and _is_alnum(text[i + 2]):
            c = text[i + 1:i + 3]
            if c not in snip_codes:
                raise ValueError('Unknown shorthand code ~' + c)
            out.append(snip_codes[c]); i += 3; continue
        if i + 1 < n and text[i + 1] == '_':
            c = text[i + 1:i + 4]
            if len(c) != 3 or not (_is_alnum(c[1]) and _is_alnum(c[2])) or c not in snip_codes:
                raise ValueError('Unknown shorthand code ~' + c)
            out.append(snip_codes[c]); i += 4; continue
        j = i + 1
        while j < n and _is_alnum(text[j]):
            j += 1
        code = text[i + 1:j]
        if code not in codes:
            raise ValueError('Unknown shorthand code ~' + code)
        out.append(codes[code]); i = j
    return ''.join(out)
