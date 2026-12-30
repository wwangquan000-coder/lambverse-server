#!/usr/bin/env python3
"""Lambverse MCP server (streamable HTTP, JSON-RPC 2.0) + X OAuth endpoints.

Stdlib only. Run locally:  python3 server/app.py   (listens on :8787)

Environment variables (production values are set on the server only):
  PORT                  listen port (default 8787)
  PUBLIC_BASE_URL       e.g. https://YOUR-DOMAIN  (used in mint/auth links)
  MINT_PAGE_URL         default PUBLIC_BASE_URL + "/"
  CONTRACT_ADDRESS      deployed Lambverse contract (unset = local dev placeholder)
  CHAIN_ID              default 8453 (Base)
  SIGNER_PRIVATE_KEY    32-byte hex. MUST be generated on the production
                        server and kept in env/secret manager; never in chat.
                        If unset, an ephemeral dev key is generated per boot.
  X_CLIENT_ID / X_CLIENT_SECRET / X_REDIRECT_URI   see x_oauth.py
  ALLOW_DEV_X_BYPASS    "1" enables a LOCAL-ONLY fake X identity for testing
                        without X credentials. Never enable in production.
"""
import json
import os
import random
import re
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import ethcrypto
import puzzles as puzzle_mod
import x_oauth

PORT = int(os.environ.get("PORT", "8787"))
BASE_URL = os.environ.get("PUBLIC_BASE_URL", f"http://localhost:{PORT}").rstrip("/")
MINT_PAGE_URL = os.environ.get("MINT_PAGE_URL", BASE_URL + "/")
CONTRACT = os.environ.get("CONTRACT_ADDRESS", "0x0000000000000000000000000000000000000001")
CHAIN_ID = int(os.environ.get("CHAIN_ID", "8453"))
AUTH_TTL = int(os.environ.get("AUTHORIZATION_TTL_SECONDS", "300"))
DEV_BYPASS = os.environ.get("ALLOW_DEV_X_BYPASS") == "1"
SESSION_TTL = 2 * 3600
MAX_ATTEMPTS = 50

_signer_hex = os.environ.get("SIGNER_PRIVATE_KEY", "").removeprefix("0x")
if _signer_hex:
    SIGNER_KEY = bytes.fromhex(_signer_hex)
    SIGNER_EPHEMERAL = False
else:
    SIGNER_KEY = secrets.token_bytes(32)  # throwaway local-dev key, never persisted
    SIGNER_EPHEMERAL = True
SIGNER_ADDRESS = ethcrypto.privkey_to_address(SIGNER_KEY)

WALLET_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
sessions: dict[str, dict] = {}
oauth_states: dict[str, dict] = {}  # state -> {session_id, verifier}


def _new_session(wallet: str, dev_x_id: str | None) -> dict:
    sid = secrets.token_urlsafe(24)
    sess = {
        "id": sid,
        "wallet": wallet.lower(),
        "created": time.time(),
        "puzzles": puzzle_mod.new_puzzle_set(random.SystemRandom()),
        "solved": [False] * 5,
        "attempts": [0] * 5,
        "x_user_id": None,
        "x_eligible": False,
        "x_note": "X login not completed yet.",
    }
    if DEV_BYPASS and dev_x_id:
        sess["x_user_id"] = f"dev:{dev_x_id}"
        sess["x_eligible"] = True
        sess["x_note"] = "DEV BYPASS identity (local testing only)."
    sessions[sid] = sess
    return sess


def _get_session(sid: str) -> dict:
    sess = sessions.get(sid or "")
    if not sess or time.time() - sess["created"] > SESSION_TTL:
        raise ValueError("Session not found or expired. Call lamb_start again.")
    return sess


def _status(sess: dict) -> dict:
    return {
        "session": sess["id"],
        "wallet": sess["wallet"],
        "puzzles_solved": sum(sess["solved"]),
        "puzzles_total": 5,
        "solved": {p.name: s for p, s in zip(sess["puzzles"], sess["solved"])},
        "x_verified": bool(sess["x_user_id"]),
        "x_eligible": sess["x_eligible"],
        "x_note": sess["x_note"],
        "ready_to_claim": all(sess["solved"]) and sess["x_eligible"],
    }


# --- MCP tools ---------------------------------------------------------------
def tool_start(args: dict) -> dict:
    wallet = str(args.get("wallet", "")).strip()
    if not WALLET_RE.match(wallet):
        raise ValueError("wallet must be a 0x-prefixed 40-hex-char EVM address.")
    sess = _new_session(wallet, args.get("dev_x_id"))
    out = _status(sess)
    out["puzzles"] = [p.public() for p in sess["puzzles"]]
    if x_oauth.is_configured():
        out["x_login_url"] = f"{BASE_URL}/auth/x/start?session={sess['id']}"
        out["next"] = ("Ask your human to open x_login_url and authorize with X "
                       "(account must be >=90 days old with >=10 followers), "
                       "solve the 5 puzzles, then call lamb_claim.")
    elif DEV_BYPASS:
        out["next"] = "Dev bypass active. Solve the 5 puzzles, then call lamb_claim."
    else:
        out["next"] = ("X login is not configured on this server yet. "
                       "Solve the 5 puzzles; claim will unlock once X OAuth is configured.")
    out["mint_price_eth"] = "0.001"
    out["chain"] = {"name": "Base", "chain_id": CHAIN_ID}
    return out


def _puzzle_index(sess: dict, name: str) -> int:
    for i, p in enumerate(sess["puzzles"]):
        if p.name == name:
            return i
    raise ValueError(f"Unknown puzzle {name!r}. Valid: {[p.name for p in sess['puzzles']]}")


def tool_probe(args: dict) -> dict:
    sess = _get_session(args.get("session"))
    i = _puzzle_index(sess, args.get("puzzle", ""))
    return sess["puzzles"][i].probe(args.get("guess"))


def tool_answer(args: dict) -> dict:
    sess = _get_session(args.get("session"))
    i = _puzzle_index(sess, args.get("puzzle", ""))
    if sess["solved"][i]:
        return {"puzzle": sess["puzzles"][i].name, "correct": True, "note": "Already solved."}
    sess["attempts"][i] += 1
    if sess["attempts"][i] > MAX_ATTEMPTS:
        raise ValueError("Too many attempts for this puzzle. Start a new session.")
    correct = sess["puzzles"][i].check(args.get("answer"))
    if correct:
        sess["solved"][i] = True
    out = {"puzzle": sess["puzzles"][i].name, "correct": correct,
           "puzzles_solved": sum(sess["solved"]), "puzzles_total": 5}
    if all(sess["solved"]):
        out["next"] = "All puzzles solved. Call lamb_claim to get the mint authorization link."
    return out


def tool_status(args: dict) -> dict:
    return _status(_get_session(args.get("session")))


def tool_claim(args: dict) -> dict:
    sess = _get_session(args.get("session"))
    if not all(sess["solved"]):
        raise ValueError(f"Puzzles not finished: {sum(sess['solved'])}/5 solved.")
    if not sess["x_eligible"] or not sess["x_user_id"]:
        raise ValueError("X eligibility not verified. " + sess["x_note"])
    expiry = int(time.time()) + AUTH_TTL
    nonce = secrets.token_bytes(32)
    x_hash = ethcrypto.x_account_hash(sess["x_user_id"])
    digest = ethcrypto.authorization_digest(CHAIN_ID, CONTRACT, sess["wallet"], x_hash, expiry, nonce)
    sig = ethcrypto.sign_hash(SIGNER_KEY, ethcrypto.eip191_hash(digest))
    params = {
        "wallet": sess["wallet"],
        "x": "0x" + x_hash.hex(),
        "expiry": str(expiry),
        "nonce": "0x" + nonce.hex(),
        "sig": "0x" + sig.hex(),
        "contract": CONTRACT,
        "chain": str(CHAIN_ID),
    }
    mint_url = MINT_PAGE_URL + "#mint?" + urllib.parse.urlencode(params)
    return {
        "mint_url": mint_url,
        "expires_in_seconds": AUTH_TTL,
        "mint_price_eth": "0.001",
        "chain": {"name": "Base", "chain_id": CHAIN_ID},
        "contract": CONTRACT,
        "instructions": ("Give mint_url to your human immediately; it expires in "
                         f"{AUTH_TTL} seconds. They connect the same wallet, "
                         "confirm Base network, and pay 0.001 ETH + gas to mint. "
                         "If it expires, call lamb_claim again for a fresh one."),
    }


TOOLS = {
    "lamb_start": (tool_start, "Start a Lambverse mint session for a wallet address. Returns 5 puzzles and the X login URL.",
                    {"type": "object", "properties": {"wallet": {"type": "string", "description": "0x EVM wallet address that will mint"},
                                                       "dev_x_id": {"type": "string", "description": "Local dev only"}},
                     "required": ["wallet"]}),
    "lamb_probe": (tool_probe, "Probe a puzzle for hint feedback (e.g. beacon frequency guess).",
                    {"type": "object", "properties": {"session": {"type": "string"}, "puzzle": {"type": "string"}, "guess": {}},
                     "required": ["session", "puzzle"]}),
    "lamb_answer": (tool_answer, "Submit an answer for one puzzle.",
                     {"type": "object", "properties": {"session": {"type": "string"}, "puzzle": {"type": "string"}, "answer": {}},
                      "required": ["session", "puzzle", "answer"]}),
    "lamb_status": (tool_status, "Check session progress (puzzles + X verification).",
                     {"type": "object", "properties": {"session": {"type": "string"}}, "required": ["session"]}),
    "lamb_claim": (tool_claim, "After all 5 puzzles and X verification, get the short-lived mint authorization link.",
                    {"type": "object", "properties": {"session": {"type": "string"}}, "required": ["session"]}),
}


def handle_rpc(payload: dict) -> dict | None:
    method = payload.get("method", "")
    rpc_id = payload.get("id")
    if method.startswith("notifications/"):
        return None
    try:
        if method == "initialize":
            result = {
                "protocolVersion": payload.get("params", {}).get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lambverse", "version": "0.1.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [{"name": n, "description": d, "inputSchema": s}
                                 for n, (_, d, s) in TOOLS.items()]}
        elif method == "tools/call":
            params = payload.get("params", {})
            fn = TOOLS[params["name"]][0]
            out = fn(params.get("arguments") or {})
            result = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                      "isError": False}
        else:
            return {"jsonrpc": "2.0", "id": rpc_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"}}
    except Exception as exc:  # tool errors surface as isError content for tools/call
        if method == "tools/call":
            result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": rpc_id,
                    "error": {"code": -32603, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


# --- HTTP layer ----------------------------------------------------------------
WEB_INDEX = Path(__file__).resolve().parent.parent / "web" / "index.html"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep logs terse
        print(f"{self.command} {self.path.split('?')[0]}")

    def _send(self, code, body: bytes, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode())

    def do_POST(self):
        if self.path.split("?")[0] != "/mcp":
            return self._json(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "invalid JSON"})
        if isinstance(payload, list):  # JSON-RPC batch
            replies = [r for r in (handle_rpc(p) for p in payload) if r is not None]
            return self._json(200, replies) if replies else self._send(202, b"")
        reply = handle_rpc(payload)
        return self._json(200, reply) if reply is not None else self._send(202, b"")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == "/health":
            return self._json(200, {"ok": True, "signer": SIGNER_ADDRESS,
                                    "signer_ephemeral_dev_key": SIGNER_EPHEMERAL,
                                    "x_configured": x_oauth.is_configured(),
                                    "dev_bypass": DEV_BYPASS, "contract": CONTRACT,
                                    "chain_id": CHAIN_ID})
        if path == "/":
            if WEB_INDEX.exists():
                return self._send(200, WEB_INDEX.read_bytes(), "text/html; charset=utf-8")
            return self._json(200, {"service": "lambverse", "mcp": "/mcp"})
        if path == "/auth/x/start":
            return self._auth_start(qs)
        if path == "/auth/x/callback":
            return self._auth_callback(qs)
        return self._json(404, {"error": "not found"})

    def _auth_start(self, qs):
        if not x_oauth.is_configured():
            return self._send(503, b"X OAuth is not configured on this server yet.", "text/plain")
        try:
            sess = _get_session(qs.get("session", [""])[0])
        except ValueError as exc:
            return self._send(400, str(exc).encode(), "text/plain")
        verifier, challenge = x_oauth.make_pkce_pair()
        state = secrets.token_urlsafe(24)
        oauth_states[state] = {"session_id": sess["id"], "verifier": verifier}
        url = x_oauth.build_authorize_url(state, challenge)
        self.send_response(302)
        self.send_header("Location", url)
        self.end_headers()

    def _auth_callback(self, qs):
        code = qs.get("code", [""])[0]
        state = qs.get("state", [""])[0]
        entry = oauth_states.pop(state, None)
        if not code or not entry:
            return self._send(400, b"Invalid or expired X login state. Start again from your AI.", "text/plain")
        try:
            sess = _get_session(entry["session_id"])
            token = x_oauth.exchange_code(code, entry["verifier"])
            user = x_oauth.fetch_me(token)
        except Exception as exc:
            return self._send(502, f"X login failed: {exc}".encode(), "text/plain")
        eligible, note = x_oauth.check_eligibility(user)
        sess["x_user_id"] = str(user["id"])
        sess["x_eligible"] = eligible
        sess["x_note"] = note
        msg = ("X account verified. Go back to your AI to finish the puzzles and claim."
               if eligible else f"X account not eligible: {note}")
        return self._send(200, msg.encode(), "text/plain; charset=utf-8")


if __name__ == "__main__":
    print(f"Lambverse MCP server on :{PORT}  signer={SIGNER_ADDRESS} "
          f"ephemeral={SIGNER_EPHEMERAL} x_configured={x_oauth.is_configured()} dev_bypass={DEV_BYPASS}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
