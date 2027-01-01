# Diana

**The free, open-source app that hunts the scammers who text you, and shows you what she caught.**

Diana is local-first. She warns about a scam text, answers the scammer as an invented person, and keeps what she learns:
links, phone numbers and accounts. That intelligence is the result. The chat is only the evidence behind it.

> **Early days:** this repo holds the data formats, the contracts and a scripted demo. It is not an app yet and does not
> protect anyone.

## 60-second quickstart

You need Python 3.9 or newer, and nothing else: no key, phone, internet or packages. From this folder:

```bash
python3 demo/run_demo.py
```

A made-up parcel scammer writes, Diana answers, and you see what she caught. Both sides of the chat are scripted. Simple
rules, not AI, pull out the links, numbers and names.

- `--fast` skips the pauses, and `--json` prints the incident and report as data.
- Tests: `python3 -m unittest discover demo`

## Where things are

- `core/schemas/`: what Diana records: `IntelArtifact` (the main output), `Incident` and `Report`
- `core/interfaces.md`: contracts for AI providers and decoy chats
- `core/prompts/`: placeholder prompts
- `demo/`: the demo, its tests, and the made-up scam in `scenarios/`

## Safety

- Live messages are off: `ALLOW_LIVE_OUTBOUND = False` is hard-coded in `demo/transport.py`, which refuses to send them.
- Links, domains and email addresses are stored defanged (`hxxps://example[.]test`), so nobody opens one by accident.
- Everything after `?` or `#` in a link is dropped, because it can identify the person who got the message.
- Only a person can confirm a scam, and each thing she caught is confirmed separately. Reports are never sent automatically.
- The number a text came from is not recorded. Numbers written inside the text are.
- Scenarios use invented companies, `.test` sites and fictional phone numbers only.

## Licence

[MIT](LICENSE)
