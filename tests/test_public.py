"""Public smoke tests for the front-channel logout planner."""

from __future__ import annotations

from urllib.parse import quote

import pytest

from oidcfc import (
    bind_session,
    canonical_clients,
    limits,
    logout_plan,
    parse_logout_request,
    plan_digest,
)

ISS = "https://idp.example.com"
NOW = 1700000000


def client(client_id, uri, redirects=None):
    return {
        "client_id": client_id,
        "frontchannel_logout_uri": uri,
        "post_logout_redirect_uris": list(redirects or []),
    }


def registry(clients, sessions):
    return {"clients": clients, "sessions": sessions}


def query(sid="sess-0001", client_id=None, issuer=ISS):
    parts = ["iss=" + quote(issuer, safe="")]
    if sid is not None:
        parts.append("sid=" + quote(sid, safe=""))
    if client_id is not None:
        parts.append("client_id=" + quote(client_id, safe=""))
    return "&".join(parts)


def session(*client_ids, ttl=60):
    return {"client_ids": list(client_ids), "expires_at": NOW + ttl}


def test_limits_expose_the_strict_profile() -> None:
    default = limits()
    assert default["profile"] == "default"
    assert (default["max_clients"], default["max_url"]) == (8, 1024)
    assert default["require_sid"] is False
    strict = limits("strict")
    assert strict["profile"] == "strict"
    assert (strict["max_clients"], strict["max_url"]) == (4, 768)
    assert strict["require_sid"] is True
    for bad in ("loose", "Strict", ""):
        with pytest.raises(ValueError):
            limits(bad)


def test_query_decoding_is_strict() -> None:
    parsed = parse_logout_request("?iss=https%3A%2F%2Fidp.example.com&sid=a-b.c_d9&extra=1")
    assert parsed["iss"] == ISS
    assert parsed["sid"] == "a-b.c_d9"
    assert parsed["client_id"] is None
    assert parse_logout_request("sid=a+b")["sid"] == "a b"
    assert parse_logout_request("client_id=a=b")["client_id"] == "a=b"
    for broken in ("sid=a%2", "sid=a%zz", "sid=a&sid=b", "iss", "&sid=abcdefgh", ""):
        with pytest.raises(ValueError):
            parse_logout_request(broken)


def test_plan_orders_clients_and_encodes_parameters() -> None:
    clients = [
        client("rp-two", "https://rp2.example.com/fc", ["https://rp2.example.com/done"]),
        client("rp-one", "https://rp1.example.com/fc?tenant=a"),
    ]
    sessions = {"sess-0001": session("rp-one", "rp-two")}
    plan = logout_plan(query(), registry(clients, sessions), NOW)
    assert plan["state"] == "planned"
    assert plan["stage"] == "settle"
    assert plan["stages"] == ["parse", "shape", "canonical", "bind", "render", "settle"]
    assert plan["sid"] == "sess-0001"
    assert [item["client_id"] for item in plan["iframes"]] == ["rp-one", "rp-two"]
    first = plan["iframes"][0]["url"]
    assert first.startswith("https://rp1.example.com/fc?tenant=a&iss=https%3A%2F%2Fidp.example.com")
    assert first.endswith("&sid=sess-0001")
    assert plan["iframes"][1]["url"].startswith("https://rp2.example.com/fc?iss=")
    assert plan["iframes"][1]["url"].count("?") == 1
    assert len(plan["digest"]) == 64
    again = logout_plan(query(), registry(clients, sessions), NOW)
    assert again["digest"] == plan["digest"]
    assert again["iframes"] == plan["iframes"]
    assert plan_digest({"state": "planned", "iframes": []}) != plan["digest"]


def test_bind_respects_the_session_window() -> None:
    clients = [client("rp-one", "https://rp1.example.com/fc")]
    live = registry(clients, {"sess-0001": session("rp-one", ttl=5)})
    assert logout_plan(query(), live, NOW)["state"] == "planned"
    edge = registry(clients, {"sess-0001": {"client_ids": ["rp-one"], "expires_at": NOW}})
    refused = logout_plan(query(), edge, NOW)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "bind"
    assert refused["reason"] == "expired_session"
    assert refused["iframes"] is None
    assert refused["sid"] is None
    unknown = logout_plan(query("sess-9999"), live, NOW)
    assert unknown["reason"] == "unbound_session"
    filtered = logout_plan(query("sess-0001", "rp-other"), live, NOW)
    assert filtered["reason"] == "unbound_session"
    kept = logout_plan(query("sess-0001", "rp-one"), live, NOW)
    assert kept["state"] == "planned" and len(kept["iframes"]) == 1
    loose = bind_session({"iss": ISS, "sid": None, "client_id": None}, live, NOW)
    assert loose == {"sid": None, "expired": False, "clients": []}


def test_render_enforces_the_configured_url_cap() -> None:
    dense = ISS + "/" + "@" * 176
    assert len(dense) == 200
    short = client("rp-one", "https://rp1.example.com/" + "a" * 273)
    sessions = {"sess-0001": session("rp-one")}
    planned = logout_plan(query(), registry([short], sessions), NOW)
    assert planned["state"] == "planned"
    assert len(planned["iframes"][0]["url"]) <= 1024
    wide = client("rp-one", "https://rp1.example.com/" + "a" * 488)
    assert len(wide["frontchannel_logout_uri"]) == 512
    refused = logout_plan(query(issuer=dense), registry([wide], sessions), NOW)
    assert refused["stage"] == "render"
    assert refused["reason"] == "url_too_long"
    assert refused["iframes"] is None
    strict = logout_plan(query(issuer=dense), registry([wide], sessions), NOW, profile="strict")
    assert strict["reason"] == "url_too_long"
