"""Fetch a PUBLIC GitHub repository as a ZIP. SSRF-safe: the download URL is rebuilt from validated parts and
only ever points at codeload.github.com. Private repositories are not supported (no tokens are handled)."""
import re
from urllib.parse import urlparse

import httpx

from . import config

_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF = re.compile(r"^[A-Za-z0-9._/\-]{1,200}$")
_HELP = "Enter a public GitHub repository URL such as https://github.com/owner/repo (or .../tree/<branch>)."


def parse_repo_url(url: str) -> tuple[str, str, str]:
    """Return (owner, repo, ref). ref is 'HEAD' (default branch) unless a /tree/<branch> URL is given."""
    u = urlparse((url or "").strip())
    if u.scheme != "https" or (u.hostname or "").lower() not in {"github.com", "www.github.com"} or u.username or u.password or u.port:
        raise ValueError(_HELP)
    parts = [p for p in u.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError(_HELP)
    owner, repo = parts[0], parts[1].removesuffix(".git")
    ref = "HEAD"
    if len(parts) >= 4 and parts[2] == "tree":
        ref = "/".join(parts[3:])
    elif len(parts) > 2:
        raise ValueError("Use the repository root URL or a /tree/<branch> URL, not a file or folder link.")
    if not (_OWNER.match(owner) and _REPO.match(repo) and _REF.match(ref)) or ".." in ref or ref.startswith("/") or ref.endswith("/"):
        raise ValueError(_HELP)
    return owner, repo, ref


async def fetch_repo_zip(owner: str, repo: str, ref: str) -> bytes:
    url = f"https://codeload.github.com/{owner}/{repo}/zip/{ref}"
    data = bytearray()
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=30.0, headers={"User-Agent": "VibeAudit/1.0"}) as client:
            for _ in range(3):                                   # follow at most 3 redirects, same host only
                async with client.stream("GET", url) as r:
                    if r.status_code in (301, 302, 307, 308):
                        nxt = urlparse(r.headers.get("location", ""))
                        if nxt.scheme != "https" or nxt.hostname != "codeload.github.com":
                            raise ValueError("GitHub redirected somewhere unexpected, so the download was stopped.")
                        url = nxt.geturl()
                        continue
                    if r.status_code == 404:
                        raise ValueError("Repository or branch not found. Only public repositories are supported.")
                    if r.status_code != 200:
                        raise ValueError(f"GitHub returned status {r.status_code}. Try again in a minute.")
                    async for chunk in r.aiter_bytes():
                        data += chunk
                        if len(data) > config.MAX_UPLOAD_BYTES:
                            raise ValueError(f"The repository archive is larger than {config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
                    return bytes(data)
            raise ValueError("Too many redirects from GitHub.")
    except httpx.HTTPError as exc:
        raise ValueError("Could not reach GitHub. Check your internet connection.") from exc
