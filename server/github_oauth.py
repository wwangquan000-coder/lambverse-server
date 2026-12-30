"""GitHub OAuth App login + eligibility check for Lambverse (default provider).

Free: GitHub API reads of the authorizing user's own public profile cost
nothing (no credits/card), unlike X pay-per-use. This is why GitHub is the
default AUTH_PROVIDER; X remains available via AUTH_PROVIDER=x.

Config via environment variables (set on the server, never in chat):
  GITHUB_CLIENT_ID       OAuth App Client ID (GitHub Settings ->
                         Developer settings -> OAuth Apps)
  GITHUB_CLIENT_SECRET   OAuth App Client Secret
  GITHUB_REDIRECT_URI    Must exactly match the OAuth App's
                         "Authorization callback URL", e.g.
                         https://<railway-host>/auth/github/callback

OAuth App settings wang fills in:
  Application name: Lambverse
  Homepage URL: https://lambverse.xyz
  Authorization callback URL: https://<railway-host>/auth/github/callback
  Scope requested here: read:user (read-only public profile; we only read
  the authorizing user's own id / login / created_at / followers /
  public_repos). Access token is not stored after the check.

Eligibility (checked server-side from GET https://api.github.com/user):
  account age >= 30 days AND public_repos > 1 (i.e. >= 2).
  Followers have no threshold (0 followers is fine). User's wording was
  "满30天、0粉丝也行、或仓库大于1、每账号限1", landed as
  age >= 30 AND public_repos >= 2; followers are read for the note only.
  Thresholds stay env-adjustable: GITHUB_MIN_AGE_DAYS (default 30),
  GITHUB_MIN_PUBLIC_REPOS (default 2).
One mint per GitHub account: the account id is hashed (keccak256 of
"github:<id>") and bound into the mint authorization, same mechanism the
X path used; the contract interface is unchanged.
"""
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone

AUTH_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
ME_URL = "https://api.github.com/user"
SCOPES = "read:user"

MIN_AGE_DAYS = int(os.environ.get("GITHUB_MIN_AGE_DAYS", "30"))
MIN_PUBLIC_REPOS = int(os.environ.get("GITHUB_MIN_PUBLIC_REPOS", "2"))  # repos > 1


def is_configured() -> bool:
    return bool(os.environ.get("GITHUB_CLIENT_ID")
                and os.environ.get("GITHUB_CLIENT_SECRET")
                and os.environ.get("GITHUB_REDIRECT_URI"))


def build_authorize_url(state: str) -> str:
    params = {
        "client_id": os.environ["GITHUB_CLIENT_ID"],
        "redirect_uri": os.environ["GITHUB_REDIRECT_URI"],
        "scope": SCOPES,
        "state": state,
    }
    return AUTH_URL + "?" + urllib.parse.urlencode(params)


def exchange_code(code: str) -> str:
    """Exchange authorization code for an access token (not stored)."""
    data = urllib.parse.urlencode({
        "client_id": os.environ["GITHUB_CLIENT_ID"],
        "client_secret": os.environ["GITHUB_CLIENT_SECRET"],
        "code": code,
        "redirect_uri": os.environ["GITHUB_REDIRECT_URI"],
    }).encode()
    req = urllib.request.Request(TOKEN_URL, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "Lambverse-MCP")
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read())
    if "access_token" not in payload:
        raise ValueError(f"GitHub token exchange failed: {payload.get('error', 'unknown')}")
    return payload["access_token"]


def fetch_me(access_token: str) -> dict:
    req = urllib.request.Request(ME_URL)
    req.add_header("Authorization", f"Bearer {access_token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "Lambverse-MCP")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())


def check_eligibility(user: dict, now: datetime | None = None) -> tuple[bool, str]:
    """user: GitHub GET /user payload {id, login, created_at, followers, public_repos}"""
    now = now or datetime.now(timezone.utc)
    created = datetime.fromisoformat(user["created_at"].replace("Z", "+00:00"))
    age_days = (now - created).days
    followers = int(user.get("followers", 0))
    repos = int(user.get("public_repos", 0))
    if age_days < MIN_AGE_DAYS:
        return False, f"GitHub account is {age_days} days old; {MIN_AGE_DAYS} required."
    if repos < MIN_PUBLIC_REPOS:
        return False, (f"GitHub account has {repos} public repos; "
                       f"need >{MIN_PUBLIC_REPOS - 1} public repos "
                       f"(followers: {followers}, no follower requirement).")
    return True, (f"Eligible: account age {age_days} days, "
                  f"{followers} followers, {repos} public repos.")
