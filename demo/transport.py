"""How the decoy's messages travel. Live messages are blocked here, in code."""

from __future__ import annotations

from abc import ABC, abstractmethod

# Hard-coded on purpose: no environment variable, config file or option changes it. See core/interfaces.md.
ALLOW_LIVE_OUTBOUND = False


class LiveOutboundBlocked(RuntimeError):
    """A message could have reached a real person, so it was not sent."""


class DecoyTransport(ABC):
    # A transport counts as live unless it says otherwise, so forgetting this line blocks it.
    is_live = True

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.send is not DecoyTransport.send:
            raise TypeError("Implement _deliver(), not send(): send() holds the safety check.")

    def send(self, incident_id: str, text: str) -> None:
        if self.is_live is not False and ALLOW_LIVE_OUTBOUND is not True:
            raise LiveOutboundBlocked("Live messages are turned off.")
        self._deliver(incident_id, text)

    @abstractmethod
    def _deliver(self, incident_id: str, text: str) -> None:
        """Hand over the message. Called only by send(), after the check."""

    @abstractmethod
    def receive(self, incident_id: str) -> str | None:
        """The scammer's next message, or None if there is none."""


class ScriptedTransport(DecoyTransport):
    """Plays the scammer from a script. Nothing leaves this process."""

    is_live = False

    def __init__(self, scammer_lines: list[str]):
        self._lines = list(scammer_lines)
        self.sent: list[str] = []

    def _deliver(self, incident_id: str, text: str) -> None:
        self.sent.append(text)

    def receive(self, incident_id: str) -> str | None:
        return self._lines.pop(0) if self._lines else None
