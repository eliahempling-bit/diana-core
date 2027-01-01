"""Defang text, and pull intelligence out of it. Simple rules, no AI."""

from __future__ import annotations

import re

DOT = r"(?:\[\.\]|[.\u3002\uff0e\uff61])"  # [.] or any dot that browsers accept
LABEL = r"[^\W_](?:[\w-]*[^\W_])?"
HOST = rf"(?:{LABEL}{DOT})+(?:xn--[a-z0-9-]+|[^\W\d_]{{2,}})(?![^\W_])"
IPV4 = rf"(?<!\d)\d{{1,3}}(?:{DOT}\d{{1,3}}){{3}}(?!\d)"
END = r"\s<>\"'\[\]()"  # characters that end a link
AUTHORITY = rf"(?:\[\.\]|[^{END}/?#])+"

# Everything from ? or # on, up to a space. Stops at "](" so a second link right behind it is still seen.
QUERY = r"[?#](?:(?!\]\()\S)*"
PATH = rf"/(?:\[\.\]|[^{END}?#])*"

LINK = re.compile(
    rf"(?P<scheme>h(?:tt|xx)ps?://)(?P<authority>{AUTHORITY})(?P<tail>{PATH})?(?P<query>{QUERY})?"
    rf"|(?P<local>[\w.+%-]+)@(?P<mail_host>{HOST}|{IPV4})"
    rf"|(?P<host>{IPV4}|{HOST})(?P<port>:\d+)?(?P<path>{PATH})?(?P<bare_query>{QUERY})?",
    re.IGNORECASE,
)
NESTED = re.compile(rf"(h(?:tt|xx)ps?://)({AUTHORITY})", re.IGNORECASE)
PHONE = re.compile(r"(?<![\w+])(?:(?:\+|\(?0)[\d ()-]{6,}\d|\(?\d{3}\)?[ -]\d{3}-\d{4})(?!\w)")
BRAND = re.compile(r"^([A-Z]\w+(?: [A-Z]\w+){0,3}):")
TRAILING = ".,;:!?*_"

# "hold.Pay" is a missing space, not a site. So a bare two-part name counts as intelligence only with one of these
# endings, a port or a path. Defanging does not use this list: it breaks every possible link.
COMMON_ENDINGS = set(
    "com net org info biz io co app dev xyz top site online shop store click link live vip icu cc "
    "uk ca au de fr eu ng il pl nl test example invalid".split()
)

# What the schema accepts. Something odd like "http://a..com" stays readable in the chat but is not listed as caught.
SAFE_HOST = r"[^\s/?#@:.\[\]]+(?:\[\.\][^\s/?#@:.\[\]]+)+"
SAFE = {
    "url": re.compile(rf"hxxps?://{SAFE_HOST}(?:/[^\s?#]*)?"),
    "domain": re.compile(SAFE_HOST),
    "email": re.compile(rf"[^\s@]+@{SAFE_HOST}"),
}


def _dots(text: str) -> str:
    return re.sub(DOT, "[.]", text)


def _scheme(text: str) -> str:
    return text.lower().replace("http", "hxxp")


def _split_end(text: str) -> tuple[str, str]:
    """Separate a link from the punctuation of the sentence around it."""
    core = text.rstrip(TRAILING)
    return core, text[len(core) :]


def _query_end(query: str) -> str:
    """Drop a query, but keep the punctuation after it: "fake.com/pay?" may just be a question."""
    return query[len(query.rstrip(TRAILING + ")]>\"'")) :]


def _defang_match(m: re.Match) -> str:
    if m["local"]:
        return f"{m['local']}@{_dots(m['mail_host'])}"
    if m["host"]:
        head, tail = _dots(m["host"]) + (m["port"] or ""), m["path"] or ""
    else:
        authority, end = _split_end(m["authority"])
        head, tail = _scheme(m["scheme"]) + _dots(authority) + end, m["tail"] or ""
    tail = NESTED.sub(lambda n: _scheme(n[1]) + _dots(n[2]), tail)
    return head + tail + _query_end(m["query"] or m["bare_query"] or "")


def defang(text: str) -> str:
    """Break every link, bare domain and email address so it cannot be opened. Safe to run twice.

    Also drops everything after ? or # in a link, because it can identify the person who got the message.
    """
    text = LINK.sub(_defang_match, text)
    # Catch whatever the pattern above did not recognise.
    text = re.sub(r"http(s?)://", lambda m: f"hxxp{m[1].lower()}://", text, flags=re.IGNORECASE)
    text = re.sub(r"(hxxps?://[^\s?#]*)[?#]\w\S*", r"\1", text)
    return re.sub(r"(www)\.", r"\1[.]", text, flags=re.IGNORECASE)


def _from_links(text: str) -> list[tuple[str, str]]:
    found = []
    for m in LINK.finditer(text):
        if m["local"]:
            found.append(("email", f"{m['local']}@{m['mail_host'].lower()}"))
            continue
        if m["scheme"]:
            authority = _split_end(m["authority"])[0]
            host = re.sub(r":\d*$", "", authority.rpartition("@")[2]).lower()
            if "[.]" not in host:
                continue
            # Like the Android app, without the user name and port: they can hold personal details too.
            found.append(("url", m["scheme"] + host + _split_end(m["tail"] or "")[0]))
        else:
            host = m["host"].lower()
            path = _split_end(m["path"] or "")[0]
            labels = host.split("[.]")
            if not (m["port"] or path or len(labels) > 2 or labels[-1] in COMMON_ENDINGS):
                continue
            if m["port"] or path:
                # The schema wants a scheme, and a bare link has none, so the least assuming one is added.
                found.append(("url", f"hxxp://{host}{path}"))
        if re.fullmatch(HOST, host, re.IGNORECASE):
            found.append(("domain", host))
    return found


def extract(transcript: list[dict]) -> list[dict]:
    """Artifacts from what the scammer wrote, each with the turns it appeared in."""
    turns: dict[tuple[str, str], list[int]] = {}
    for entry in transcript:
        if entry["speaker"] != "scammer":
            continue
        text = defang(entry["text"])
        found = [("impersonated_brand", m[1]) for m in [BRAND.match(text)] if m]
        found += _from_links(text)
        found += [("phone_number", m[0]) for m in PHONE.finditer(LINK.sub(" | ", text))]
        for item in found:
            if item[0] in SAFE and not SAFE[item[0]].fullmatch(item[1]):
                continue
            seen = turns.setdefault(item, [])
            if entry["turn"] not in seen:
                seen.append(entry["turn"])

    # An email on a site already seen in a link is more evidence for that site. Other email hosts are not reported:
    # gmail.com is not a scam site because a scammer uses it.
    for (kind, value), where in turns.items():
        site = ("domain", value.rpartition("@")[2])
        if kind == "email" and site in turns:
            turns[site] = sorted({*turns[site], *where})

    artifacts = []
    for (kind, value), where in turns.items():
        artifact = {"type": kind, "value": value, "evidence": {"extracted_from": "chat_turn", "turns": where}}
        if kind in ("url", "domain", "email"):
            artifact["defanged"] = True
        artifacts.append(artifact)
    return artifacts
