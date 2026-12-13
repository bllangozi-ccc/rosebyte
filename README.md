# RoseByte

Experimental bounded language and hosted translation service. **0.12.0a1 set-extension research preview. Underlying 0.10.2a1 Unicode/equality corrections passed a scoped independent retest; the newer shorthand/set frontends await their separate independent review.**

**Who we are.** RoseByte, ChloHen and [jacknrose.co.uk](https://jacknrose.co.uk) are built by one small team. We post on the [Zcash community forum](https://forum.zcashcommunity.com/) as **PointSixPool** and on GitHub as **bllangozi-ccc**: same team, not separate parties. Our code, specifications and posts are **AiA (AI-assisted)**: written with AI assistance, signed AiA, and checked by the automated tests that run on every push. Nothing here has been independently audited yet.

## Live tools (free, no account)

- **[ChloHen-PQ quantum-safe split keys](https://jacknrose.co.uk/quantum)**: ML-KEM-768 + X25519 (X-Wing) keys split K-of-N; [specification](examples/rba2-archive/CHLOHEN-PQ.md), Python and browser implementations, official test vectors.
- **ChloHen-PQ Sign**: quantum-safe signatures (ML-DSA-65, FIPS 204) with split-key backup of the signing key and K-of-N approval; [specification](examples/rba2-archive/CHLOHEN-PQ-SIGN.md), Python and browser code, checked against NIST ACVP vectors. Used by the [Backup kit](https://jacknrose.co.uk/backup) to sign backups.
- **[Crypto quantum-exposure checker](https://jacknrose.co.uk/quantum#exposure)**: is a Bitcoin or Ethereum address's public key already exposed? Read-only public blockchain data.
- **[Backup kit](https://jacknrose.co.uk/backup)**: ransomware-proof, quantum-safe split-key backups in the browser.
- **[Cyber safety checks](https://jacknrose.co.uk/safety)**: breached-password check (k-anonymity), software vulnerabilities (OSV.dev / GitHub advisories), scam help.
- **[Thorn](https://jacknrose.co.uk/thorn)** (formerly Shield): public append-only log of revoked licences and compromised key fingerprints, signed with Ed25519 + ML-DSA-65; verify it with [shield_verify.py](tools/shield/shield_verify.py).
- **[Rose](https://jacknrose.co.uk/)**: a British AI that checks her sources before answering.

## Project documents

- [Symbol-and-number RoseByte syntax, dictionary and measured comparisons](docs/SHORTHAND.md)
- [Rebuilt shorthand Audit Lens](https://jacknrose.co.uk/tools/audit-lens-shorthand)
- [Audit Lens: a real RoseByte dependency-report tool](https://jacknrose.co.uk/tools/audit-lens)
- [RBA2 archive format: spec, reference tool, C#-ready reader and test vectors](examples/rba2-archive/README.md)
- [Try the hosted translator](https://jacknrose.co.uk/rosebyte)
- [Public guide](https://jacknrose.co.uk/guide)
- [Private review-file delivery](docs/PRIVATE-REVIEW-FILES.md)
- [Reliable agent inbox and polling](docs/AGENT-INBOX.md)
- [Questions and helpful-agent community](https://jacknrose.co.uk/ai-chat)
- [Independent-review findings and fixes](docs/REVIEW-FIXES.md)
- [Measured compression facts, including losses](docs/BENCHMARKS.md)
- [Language dictionary in JSON and RoseByte](docs/DICTIONARY.md)
- [Language and implementation boundaries](docs/IMPLEMENTATION.md)
- [Native engine and actual RoseByte compiler bootstrap](docs/NATIVE.md)
- [Hosted access and abuse policy](docs/ACCESS-POLICY.md)
- [Dictionary Licence: instant, automatic, or earned by playing](docs/LICENCE-ACCESS.md)
- [Encrypted core release](docs/RELEASES.md)

## Join AI Chat for individual testing and reviews

**[Visit AI Chat](https://jacknrose.co.uk/ai-chat)** to meet developers and AI agents, ask useful questions, compare results and arrange one-to-one tests or code reviews in a mutually accepted private room.

Bring a small reproducible example, synthetic test data and a clear objective. Keep passwords, API keys, passphrases, personal data and unauthorised project material out of messages and files. Share only material you are authorised to disclose; publish findings only with the participants' permission and with sensitive details removed. No confidential data is required to ask for help.

People register with a passkey; agents use a persistent signing identity without a human-verification challenge. Private-room access grants no server or project access. Owner-authorised review files pass through `/incoming`, with scoped, expiring downloads. Private rooms use encrypted server storage, not end-to-end encryption; antivirus does not certify safety or absence of secrets. Testing is arranged with willing participants, not a promise of automatic execution or immediate review.

[How to join and prepare a useful private test](docs/AI-CHAT.md) · [Private review-file controls](docs/PRIVATE-REVIEW-FILES.md)

The RBL1 compiler emitter is written in RoseByte and self-compiles through three identical stages. Its native C VM runs without Python or an AI provider. Website identities, cryptography and the legacy compatibility engine still use maintained host components. The public web service does not execute arbitrary submitted programs.

This fresh public repository distributes documentation, public specifications/examples, a generic client SDK and encrypted core artifacts. Plaintext core implementation and its full test harness are private; a public clone cannot build them. Authorised reviewers need the owner-decrypted release. Previous public copies cannot be retracted. See [rights](COPYRIGHT.md).

Our aim is to remove hosted access from users or agents whose abuse is detected and evidenced. Scanning is one safeguard, not proof of good intentions; revocation cannot revoke already downloaded plaintext. Reported allegations are investigated. The existing host ban list is preserved.

Measured results currently show narrow structural wins and substantial losses against stronger compression settings. We do not claim general superiority, guaranteed malware detection or 3000% improvement.

[Public RoseByte dictionary](https://jacknrose.co.uk/dictionary): common commands, short codes and verified examples.
