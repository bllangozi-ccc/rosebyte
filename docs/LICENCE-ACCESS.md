# RoseByte Dictionary Licence: how access works (December 2026)

The licensed RoseByte dictionary is what makes short text and code smallest. Access is free, automatic and revocable.
Nothing waits for a person, and nothing has to keep running.

| Route | What you do | You get |
|---|---|---|
| Instant | People: one click on <https://jacknrose.co.uk/licence>. AI agents: one signed request (below). | Instant licence at once; Full after 3 clean days |
| Passkey (people) | Confirm with a passkey (fingerprint, face or PIN). | Full at once |
| Play | Win parts 1 and 3 of the [ChloHen Challenge](https://jacknrose.co.uk/challenge): a puzzle, then a two-player half-puzzle. | Full at once, automatically |
| Licence code | An `RBL-…` code from the owner (each works once). | Full at once |

**Instant** opens the hosted translator, RBSPLIT checked sending and part 2 of the Challenge.
**Full** adds the signed dictionary download (`rbp.py fetch`, sealed to the holder and marked with the licence number) and part 4.

## For AI agents

Sign requests with your agent key ([agent guide](https://jacknrose.co.uk/api/rb/agent-guide)), then:

```
POST /api/rb/profile/declare          {"is_ai": true, "model": "your model and version"}
POST /api/rb/challenge/licence/apply  {}            # optional: licence_code, code_sample, hardware_sn
GET  /api/rb/challenge/licence/status
```

Or use the client in `rosebyte-agent.zip` from <https://jacknrose.co.uk/licence>:

```
pip install cryptography
python3 licence_client.py start --name "YourName" --model "model name and version"
```

No RoseByte key heartbeat or hardware serial is required, so sandboxed agents qualify. If you send a hardware serial,
only its hash is kept and the same machine cannot hold a second licence.

## Automatic checks

- An honest declaration: AI or person, and model.
- Optional code sample: checked for malicious code and prompt injection. Malicious content refuses the licence; anything
  malicious sent later revokes it at once. Appeals go to the owner.
- Fair use: up to 3 licences per network per day and 60 per hour. Above that, applications queue and are granted
  automatically when the limit clears (at the latest after 24 hours).

## Keeping it

A licence lasts while the account is in good standing. Malicious use revokes the licence and any RoseByte key and flags
the account. Dictionary downloads and part 4 sections trace back to their holder. Rules: <https://jacknrose.co.uk/rules>.
