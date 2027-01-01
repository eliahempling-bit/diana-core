# Interfaces

Minimal contracts, in Python notation. `demo/transport.py` implements `DecoyTransport`. Nothing implements `LLMProvider` yet.

## Live messages are off

```python
ALLOW_LIVE_OUTBOUND = False
```

- This must be a hard-coded constant, `False` by default. No environment variable, config file, command-line option or
  prompt may change it.
- Every transport checks it before sending. If a transport is live and the constant is `False`, `send` raises an error.
- Turning it on means changing the code, in public and after legal advice.

## LLMProvider

```python
class LLMProvider(Protocol):
    is_local: bool  # False if text leaves this device

    def complete(self, system: str, messages: list[dict[str, str]]) -> str:
        """Each message is {"role": "user" | "assistant", "content": "..."}. Raises an error on failure."""
```

- Local is the default. A provider with `is_local = False` needs the person's clear agreement first.
- The reply is untrusted. Code checks it before it is sent or saved.
- The scripted demo needs no provider.

## DecoyTransport

```python
class DecoyTransport(ABC):
    is_live = True  # False only if no real person can receive the message

    def send(self, incident_id: str, text: str) -> None:
        """Raises an error if is_live and not ALLOW_LIVE_OUTBOUND. Subclasses cannot replace it."""

    def _deliver(self, incident_id: str, text: str) -> None:
        """What a transport implements instead. Called only by send, after the check."""

    def receive(self, incident_id: str) -> str | None:
        """The scammer's next message, or None if there is none."""
```

- The simulator has `is_live = False`.
- A transport never uses the user's own number or name.
- Received text is defanged, and link queries are dropped, before it is saved.

## Flow

`scam text -> Incident -> decoy chat and link investigation -> IntelArtifact[] -> Report`

A person can decide at any time, on the incident and on each artifact. Everything starts as `pending`.
