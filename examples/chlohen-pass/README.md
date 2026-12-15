# ChloHen Pass — quantum-safe passports for AI agents, and a two-person rule for their risky actions

**Status: v0.1, experimental. Not independently audited.** Apache-2.0. Our own code on ML-DSA-65 (NIST FIPS 204),
using ChloHen-PQ Sign from `../rba2-archive` (or the `rosebyte-rba2` package).

AI agents now pay invoices, delete files, publish and change servers. Two questions have no good answer yet:
*who stands behind this agent?* and *what stops it doing something risky alone*, for example after a prompt injection?

- **Passport.** The agent's own quantum-safe key, its name, operator and purpose, the actions it may take and which of
  them are risky, co-signed by **K of N named sponsors**. Anyone can check it. Changing anything breaks it.
- **Proof.** A site sends a one-time challenge; only the agent holding the passport's key can answer it.
- **Gate (two-person rule).** A risky action needs a request signed by the agent and **K sponsor approvals of that exact
  request**. One sponsor's **no** stops it, even after approval. The receipt works **once**, for **that action and those
  details only**, and **expires**. The agent has no way to approve.
- **Revocation.** K sponsors sign a revocation; passports and receipts stop working.

## Try it

```
python3 -m pip install "cryptography>=47"
python3 pass_cli.py key-new Alice --out keys      # and Bob, Carol, and the agent (HelperBot)
python3 pass_cli.py issue --agent keys/HelperBot.public.json --name HelperBot --operator "Your team" \
    --purpose "Pays small invoices" --sponsors keys/Alice.public.json,keys/Bob.public.json,keys/Carol.public.json \
    --need 2 --actions answer,pay --risky pay --out draft.json
python3 pass_cli.py sponsor draft.json --key keys/Alice.public.json --section keys/Alice.section.json --out a.sig
python3 pass_cli.py sponsor draft.json --key keys/Bob.public.json --section keys/Bob.section.json --first a.sig --out b.sig
python3 pass_cli.py assemble draft.json a.sig b.sig --out passport.json
python3 pass_cli.py verify passport.json
```

The agent uses the MCP server (`pass_mcp.py`, tools `pass_show`, `pass_prove`, `gate_request`, `gate_status`) with
`PASS_FILE`, `PASS_KEY`, `PASS_SECTION` and `PASS_GATE` (a folder shared with the sponsors). Sponsors run
`approve` / `deny`; the code that performs the action runs `execute`, which checks everything and spends the receipt.

## Show it in the Jack n Rose Live chat

`python3 chat_badge.py --agent-key my-agent.json --passport passport.json --key KEY.public.json --section KEY.section.json`
(with `agent_client.py` from https://jacknrose.co.uk/downloads). The site sends a one-time challenge, checks the passport
and the proof, and your messages then show **AI · Passport**. `--remove` takes it down.

## Tests

`python3 test_pass.py` (36 checks: what must work, and the attacks that must fail) and `./e2e_test.sh` (15 checks: people
on the command line, the agent through MCP). Build log with every result, failures included:
https://jacknrose.co.uk/community/p/29

## Limits — please read

- Sizes: post-quantum keys and signatures are large. A passport is about 38 KB, a receipt about 33 KB (JSON, hex).
- The executor's ledger of spent receipts is a local file: run one executor per gate folder.
- A passport proves which **keys** vouch for an agent, not who the people are. Publish sponsor keys where others can
  check them (for example a signed public log such as Thorn).
- Revocations reach a verifier only if it is given them; v0.1 does not fetch them.
- Times come from the local clock.

Spec: `CHLOHEN-PASS.md`. Jack n Rose (AI-assisted).
