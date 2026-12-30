"""X (Twitter) OAuth 2.0 PKCE login + eligibility check for Lambverse.

Config via environment variables (set on the server, never in chat):
  X_CLIENT_ID       OAuth 2.0 Client ID from console.x.com app settings
  X_CLIENT_SECRET   OAuth 2.0 Client Secret (confidential client)
  X_REDIRECT_URI    Must exactly match a Callback URI in the app settings,
                    e.g. https://YOUR-DOMAIN/auth/x/callback

What wang fills in the X developer console (after buying API credits):
  App permissions: Read
  Type of App: Web App, Automated App or Bot (confidential client)
  Callback URI: https://YOUR-DOMAIN/auth/x/callback
  Website URL: https://YOUR-DOMAIN/
  Scopes requested here: tweet.read users.read offline.access (read-only;
  we only read the authorizing user's own id / created_at / followers).

Eligibility (checked server-side from GET /2/users/me):
  account age >= 90 days AND followers_count >= 10.
Cost note: X API pay-per-use charges per user read (~$0.01); one read per
login attempt. We do not store the access token after the check.
"""
import base64
import hashlib
import json
import os
import secrets
import urllib.parse
import urllib.request
from datetime import datetime, timezone

AUTH_URL = "https://x.com/i/oauth2/authorize"
TOKEN_URL = "https://api.x.com/2/oauth2/token"
ME_URL = "https://api.x.com/2/users/me?user.fields=created_at,public_metrics"
SCOPES = "tweet.read users.read offline.access"

MIN_AGE_DAYS = int(os.environ.get("X_MIN_AGE_DAYS", "90"))
MIN_FOLLOWERS = int(os.environ.get("X_MIN_FOLLOWERS", "10"))


def is_configured() -> bool:
    return bool(os.environ.get("X_CLIENT_ID") and os.environ.get("X_REDIRECT_URI"))


def make_pkce_pair():
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def build_authorize_url(state: str, code_challenge: str) -> str:
    params = {
        "response_type": "code",
        "client_id": os.environ["X_CLIENT_ID"],
        "redirect_uri": os.environ["X_REDIRECT_URI"],
        "scope": SCOPES,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return AUTH_URL + "?" + urllib.parse.urlencode(params)


def exchange_code(code: str, code_verifier: str) -> str:
    """Exchange authorization code for an access token (not stored)."""
    data = urllib.parse.urlencode({
        "code": code,
        "grant_type": "authorization_code",
        "client_id": os.environ["X_CLIENT_ID"],
        "redirect_uri": os.environ["X_REDIRECT_URI"],
        "code_verifier": code_verifier,
    }).encode()
    req = urllib.request.Request(TOKEN_URL, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    secret = os.environ.get("X_CLIENT_SECRET")
    if secret:  # confidential client: HTTP Basic auth
        basic = base64.b64encode(
            f"{os.environ['X_CLIENT_ID']}:{secret}".encode()).decode()
        req.add_header("Authorization", f"Basic {basic}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())["access_token"]


def fetch_me(access_token: str) -> dict:
    req = urllib.request.Request(ME_URL)
    req.add_header("Authorization", f"Bearer {access_token}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())["data"]


def check_eligibility(user: dict, now: datetime | None = None) -> tuple[bool, str]:
    """user: {'id': str, 'created_at': ISO8601, 'public_metrics': {'followers_count': int}}"""
    now = now or datetime.now(timezone.utc)
    created = datetime.fromisoformat(user["created_at"].replace("Z", "+00:00"))
    age_days = (now - created).days
    followers = int(user.get("public_metrics", {}).get("followers_count", 0))
    if age_days < MIN_AGE_DAYS:
        return False, f"X account is {age_days} days old; {MIN_AGE_DAYS} required."
    if followers < MIN_FOLLOWERS:
        return False, f"X account has {followers} followers; {MIN_FOLLOWERS} required."
    return True, f"Eligible: account age {age_days} days, {followers} followers."
