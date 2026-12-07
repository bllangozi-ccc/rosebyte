# RBA2 in the browser: Seal & Send

Two dependency-free scripts (Apache-2.0) that run in any current browser and in Node 20+:

- `rba2core.js`: reads RBA2 archives, checks every fingerprint, opens passphrase- and ChloHen-sealed archives.
- `rba2seal.js`: makes ChloHen split keys, packs files and seals them to a public key, plus short text codes.

This is the code behind <https://jacknrose.co.uk/seal> and <https://jacknrose.co.uk/rba2>. Nothing is uploaded: keys, codes and files stay in the page.

```html
<script src="rba2core.js"></script>
<script src="rba2seal.js"></script>
<script>
(async () => {
  // 1. a key split into 3 sections, any 2 open; section 3 locked with an answer
  const { pub, sections } = await RBA2W.newKey(3, 2, { 3: 'a long answer' }, { 3: 'a hint' });
  // 2. pack + seal (anyone holding `pub` can do this)
  const sealed = await RBA2W.pack([{ path: 'note.txt', bytes: new TextEncoder().encode('hello') }], { sealTo: pub });
  // 3. share sections as short codes (CH1.…, about 95 characters) and the public key as CHP1.…
  const codes = sections.map(RBA2W.sectionToCode);
  // 4. open with any 2 codes
  const a = await RBA2.open(sealed.bytes.buffer);
  const key = await RBA2.rebuildKey([await RBA2W.parseSection(codes[0]), await RBA2W.parseSection(codes[2])], { 3: 'a long answer' });
  await RBA2.unlockWithKey(a, key);
  console.log(new TextDecoder().decode(await RBA2.readFile(a, a.header.entries[0])));
})();
</script>
```

Code formats (spec §8c, additive):

| Code | Bytes, then base64url |
|---|---|
| `CH1.` open section | `1, x, need, total, public[32], y[32]` |
| `CH1.` locked section | `2, x, need, total, public[32], salt[16], nonce[12], ct[48], hint (UTF-8)` |
| `CHP1.` public key | `need, total, public[32]` |

The key fingerprint is rebuilt from the public key, so codes carry nothing that a section file does not.
Archives made here open with the Python tools (`rba2 unpack file.rba2 out --key section-1.json section-3.json`) and vice versa;
`node test_browser.mjs` checks both directions when Python and `cryptography` are installed.
