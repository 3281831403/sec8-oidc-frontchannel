"""OpenID Connect front-channel logout planning.

An RP registry lists clients, each with an https front-channel logout URI and a
set of registered post logout redirect URIs.  A logout request arrives as a
query string carrying iss and optionally sid and client_id.  Planning walks the
stages parse, shape, canonical, bind, render and settle: the query is decoded
strictly, the issuer and session identifiers are shaped, the registry is put in
canonical order, the session is bound to the clients it owns, iframe URLs are
rendered with percent encoded parameters, and the plan is sealed with a digest.
A plan that is refused reports no iframes and no session identifier.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import quote

ERROR = "invalid frontchannel object"

STAGES = ["parse", "shape", "canonical", "bind", "render", "settle"]

PROFILES = {
    "default": {"max_clients": 8, "max_url": 1024, "require_sid": False},
    "strict": {"max_clients": 4, "max_url": 768, "require_sid": True},
}
DEFAULT_PROFILE = "default"

ISS_MIN = 8
ISS_MAX = 200
SID_MIN = 8
SID_MAX = 64
CLIENT_MIN = 1
CLIENT_MAX = 64
URI_MIN = 8
URI_MAX = 512
STRICT_EVENTS = re.compile(r"[A-Za-z0-9._-]+")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
RESERVED = frozenset(" &=?#")


def limits(profile=DEFAULT_PROFILE):
    """Return the caps that a plan under this profile must obey."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_clients": entry["max_clients"],
        "max_url": entry["max_url"],
        "require_sid": entry["require_sid"],
    }


def _unquote(text):
    """Decode one application/x-www-form-urlencoded token strictly.

    ``+`` stands for a space and every ``%`` must introduce exactly two
    hexadecimal digits; anything else is a malformed escape.
    """
    chars = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "+":
            chars.append(" ")
            index += 1
        elif char == "%":
            if index + 2 >= length:
                raise ValueError(ERROR)
            high = text[index + 1]
            low = text[index + 2]
            if high not in HEX_DIGITS or low not in HEX_DIGITS:
                raise ValueError(ERROR)
            chars.append(chr(int(high + low, 16)))
            index += 3
        else:
            chars.append(char)
            index += 1
    return "".join(chars)


def parse_logout_request(query):
    """Decode a logout query string without guessing at broken escapes."""
    if isinstance(query, (bytes, bytearray)):
        try:
            text = bytes(query).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(query)
    body = text[1:] if text.startswith("?") else text
    if not body:
        raise ValueError(ERROR)
    found = {}
    seen = set()
    for segment in body.split("&"):
        if not segment or "=" not in segment:
            raise ValueError(ERROR)
        key, _, value = segment.partition("=")
        name = _unquote(key)
        if name in seen:
            raise ValueError(ERROR)
        seen.add(name)
        if name not in ("iss", "sid", "client_id"):
            continue
        found[name] = _unquote(value)
    return {
        "iss": found.get("iss"),
        "sid": found.get("sid"),
        "client_id": found.get("client_id"),
    }


def _check_issuer(value):
    text = str(value)
    if not ISS_MIN <= len(text) <= ISS_MAX:
        raise ValueError(ERROR)
    if not text.isascii() or not text.startswith("https://"):
        raise ValueError(ERROR)
    if "#" in text or "?" in text:
        raise ValueError(ERROR)
    host = text[8:].split("/", 1)[0]
    if not host or "@" in host or ":" in host or host != host.lower():
        raise ValueError(ERROR)
    return text


def _check_sid(value):
    text = str(value)
    if not SID_MIN <= len(text) <= SID_MAX:
        raise ValueError(ERROR)
    return text


def _check_client_id(value):
    text = str(value)
    if not CLIENT_MIN <= len(text) <= CLIENT_MAX:
        raise ValueError(ERROR)
    if not text.isascii() or any(char in RESERVED for char in text):
        raise ValueError(ERROR)
    return text


def _check_uri(value):
    text = str(value)
    if not URI_MIN <= len(text) <= URI_MAX:
        raise ValueError(ERROR)
    if not text.isascii() or not text.startswith("https://") or "#" in text:
        raise ValueError(ERROR)
    if text.count("?") > 1:
        raise ValueError(ERROR)
    host = text[8:].split("/", 1)[0]
    if not host or "@" in host or host != host.lower():
        raise ValueError(ERROR)
    return text


def _check_request(request, caps):
    _check_issuer(request["iss"])
    if request["sid"] is not None:
        _check_sid(request["sid"])
    elif caps["require_sid"]:
        raise ValueError(ERROR)
    if request["client_id"] is not None:
        _check_client_id(request["client_id"])


def canonical_clients(clients):
    """Order clients by identifier and fold repeated registrations.

    Two registrations for the same client identifier must agree on the
    front-channel logout URI; a disagreement poisons the whole registry.
    """
    table = {}
    for entry in clients:
        client_id = _check_client_id(entry["client_id"])
        uri = _check_uri(entry["frontchannel_logout_uri"])
        redirects = {_check_uri(item) for item in entry.get("post_logout_redirect_uris", [])}
        if client_id in table:
            existing = table[client_id]
            if existing["frontchannel_logout_uri"] != uri:
                raise ValueError(ERROR)
            redirects.update(existing["post_logout_redirect_uris"])
        table[client_id] = {
            "client_id": client_id,
            "frontchannel_logout_uri": uri,
            "post_logout_redirect_uris": sorted(redirects),
        }
    return [table[key] for key in sorted(table)]


def bind_session(request, registry, now):
    """Collect the registered clients that the session identifier owns."""
    sid = request["sid"]
    if sid is None:
        return {"sid": None, "expired": False, "clients": []}
    session = registry["sessions"].get(sid)
    if session is None:
        return {"sid": sid, "expired": False, "clients": []}
    if session["expires_at"] <= now:
        return {"sid": sid, "expired": True, "clients": []}
    wanted = list(session["client_ids"])
    if request["client_id"] is not None:
        wanted = [item for item in wanted if item == request["client_id"]]
    selected = set(wanted)
    bound = [entry for entry in registry["clients"] if entry["client_id"] in selected]
    return {"sid": sid, "expired": False, "clients": bound}


def render_url(client, request, cap=None):
    """Render one iframe URL, encoding both parameters."""
    limit = limits()["max_url"] if cap is None else int(cap)
    uri = client["frontchannel_logout_uri"]
    separator = "&" if "?" in uri else "?"
    url = "%s%siss=%s&sid=%s" % (
        uri,
        separator,
        quote(request["iss"], safe=""),
        quote(request["sid"] or "", safe=""),
    )
    if len(url) > limit:
        raise ValueError(ERROR)
    return url


def plan_digest(plan):
    """Seal a finished plan; refused plans have nothing to seal."""
    if plan["state"] != "planned":
        raise ValueError(ERROR)
    payload = "\n".join(
        "%s %s" % (item["client_id"], item["url"]) for item in plan["iframes"]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_post_logout(client_id, redirect_uri, state, registry):
    """Check a post logout redirect against the registry entries."""
    clients = {entry["client_id"]: entry for entry in canonical_clients(registry["clients"])}
    wanted = _check_client_id(client_id)
    if wanted not in clients:
        raise KeyError(wanted)
    target = _check_uri(redirect_uri)
    if target not in clients[wanted]["post_logout_redirect_uris"]:
        raise ValueError(ERROR)
    if not isinstance(state, str) or not state.isascii() or not state.isprintable():
        raise ValueError(ERROR)
    if len(state) > 128:
        raise ValueError(ERROR)
    return {"client_id": wanted, "redirect_uri": target, "state": state}


def logout_plan(query, registry, now, profile=DEFAULT_PROFILE):
    """Run the six stage plan and report the first stage that refuses."""
    caps = limits(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "iframes": None,
        "sid": None,
        "digest": None,
        "profile": profile,
    }
    attempted = ["parse"]
    try:
        request = parse_logout_request(query)
    except ValueError:
        result["reason"] = "malformed_request"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "shape"
    attempted.append("shape")
    try:
        _check_request(request, caps)
    except ValueError:
        result["reason"] = "malformed_request"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        clients = canonical_clients(registry["clients"])
    except ValueError:
        result["reason"] = "noncanonical_registry"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "bind"
    attempted.append("bind")
    bound = bind_session(request, {"clients": clients, "sessions": registry["sessions"]}, now)
    if bound["expired"]:
        result["reason"] = "expired_session"
        result["stages"] = list(attempted)
        return result
    if not bound["clients"]:
        result["reason"] = "unbound_session"
        result["stages"] = list(attempted)
        return result
    if len(bound["clients"]) > caps["max_clients"]:
        result["reason"] = "too_many_clients"
        result["stages"] = list(attempted)
        return result
    result["stage"] = "render"
    attempted.append("render")
    iframes = []
    for client in bound["clients"]:
        try:
            url = render_url(client, request, caps["max_url"])
        except ValueError:
            result["reason"] = "url_too_long"
            result["stages"] = list(attempted)
            return result
        iframes.append({"client_id": client["client_id"], "url": url})
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="planned",
        stage="settle",
        reason="",
        stages=list(attempted),
        iframes=iframes,
        sid=request["sid"],
    )
    result["digest"] = plan_digest(
        {"state": "planned", "iframes": iframes}
    )
    return result
