#!/usr/bin/env python3
"""
Claude Chat to Trilium Notes Sync

Automatically syncs Claude.ai conversations to Trilium Notes.
- Makes API requests directly to claude.ai over HTTPS using curl_cffi
  (Chrome TLS impersonation) so credentials never leave this process
- Falls back to FlareSolverr (no credentials sent) if Cloudflare escalates
  to an interactive challenge
- Tracks sync state to only process new/updated chats
- Merges updates into existing Trilium notes

Environment Variables:
    TRILIUM_URL: Trilium server URL (default: http://localhost:8080)
    TRILIUM_TOKEN: ETAPI token from Trilium
    CLAUDE_SESSION_KEY: sessionKey cookie value from claude.ai
    STATE_FILE: Path to sync state file (default: /data/state.json)
    SYNC_INTERVAL: Seconds between syncs, 0 for one-shot (default: 0)
    LOG_LEVEL: Logging level (default: INFO)

    PARENT_NOTE_ID: Trilium note ID to use as parent (optional)
    PARENT_NOTE_TITLE: Title for auto-created parent note (default: Claude Chats)

    PUSHOVER_USER_KEY: Pushover user key for notifications (optional)
    PUSHOVER_API_TOKEN: Pushover application token (optional)
    PUSHOVER_DEVICE: Specific device to notify (optional)

    FLARESOLVERR_URL: FlareSolverr endpoint for Cloudflare bypass (default: http://flaresolverr:8191/v1)
"""

import asyncio
import hashlib
import html
import json
import logging
import mimetypes
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlparse

import httpx
from curl_cffi.requests import AsyncSession
from trilium_py.client import ETAPI

from version import get_version

# Configuration from environment
CONFIG = {
    "trilium_url": os.environ.get("TRILIUM_URL", "http://localhost:8080"),
    "trilium_token": os.environ.get("TRILIUM_TOKEN", ""),
    "claude_session_key": os.environ.get("CLAUDE_SESSION_KEY", ""),
    "state_file": os.environ.get("STATE_FILE", "/data/state.json"),
    "sync_interval": int(os.environ.get("SYNC_INTERVAL", "0")),
    "log_level": os.environ.get("LOG_LEVEL", "INFO"),

    # Parent note configuration
    "parent_note_id": os.environ.get("PARENT_NOTE_ID", ""),
    "parent_note_title": os.environ.get("PARENT_NOTE_TITLE", "Claude Chats"),
    "parent_note_label": "claudeChatsRoot",

    # Pushover notifications
    "pushover_user_key": os.environ.get("PUSHOVER_USER_KEY", ""),
    "pushover_api_token": os.environ.get("PUSHOVER_API_TOKEN", ""),
    "pushover_device": os.environ.get("PUSHOVER_DEVICE", ""),

    # FlareSolverr for Cloudflare bypass
    "flaresolverr_url": os.environ.get("FLARESOLVERR_URL", "http://flaresolverr:8191/v1"),
}

# Unsupported block placeholder text to filter out
UNSUPPORTED_BLOCK_TEXT = "This block is not supported on your current device yet."

# Setup logging
logging.basicConfig(
    level=getattr(logging, CONFIG["log_level"]),
    format="%(asctime)s - %(levelname)s - %(message)s",
)
log = logging.getLogger(__name__)


class SecretRedactor(logging.Filter):
    """Redact configured secrets from every log line, including from
    third-party loggers (httpx, trilium-py) that share the root handler."""

    def __init__(self, secrets: list):
        super().__init__()
        self._secrets = [s for s in secrets if s]

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in self._secrets:
            if secret in message:
                message = message.replace(secret, "[REDACTED]")
        record.msg = message
        record.args = None
        return True


for _handler in logging.getLogger().handlers:
    _handler.addFilter(SecretRedactor([
        CONFIG["trilium_token"],
        CONFIG["claude_session_key"],
        CONFIG["pushover_user_key"],
        CONFIG["pushover_api_token"],
    ]))


def filter_unsupported_blocks(text: str) -> str:
    """Remove 'unsupported block' placeholder lines from text.

    Filters out lines containing the placeholder text that appears
    when Claude's tool use blocks can't be rendered. Also removes
    empty code blocks and collapses consecutive empty lines.
    """
    if not text or UNSUPPORTED_BLOCK_TEXT not in text:
        return text

    lines = text.split("\n")
    filtered_lines = [
        line for line in lines
        if UNSUPPORTED_BLOCK_TEXT not in line
    ]

    # Collapse multiple consecutive empty lines into one
    result = []
    prev_empty = False
    for line in filtered_lines:
        is_empty = line.strip() == ""
        if is_empty and prev_empty:
            continue  # Skip consecutive empty lines
        result.append(line)
        prev_empty = is_empty

    text = "\n".join(result)

    # Remove empty code blocks (``` followed by ``` with only whitespace between)
    text = re.sub(r"```\w*\s*```", "", text)

    # Clean up any resulting multiple empty lines again
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


# Map language attribute to file extension
LANGUAGE_EXTENSIONS = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "jsx": ".jsx",
    "tsx": ".tsx",
    "java": ".java",
    "c": ".c",
    "cpp": ".cpp",
    "c++": ".cpp",
    "csharp": ".cs",
    "c#": ".cs",
    "go": ".go",
    "rust": ".rs",
    "ruby": ".rb",
    "php": ".php",
    "swift": ".swift",
    "kotlin": ".kt",
    "scala": ".scala",
    "shell": ".sh",
    "bash": ".sh",
    "sql": ".sql",
    "yaml": ".yaml",
    "yml": ".yaml",
    "toml": ".toml",
    "html": ".html",
    "css": ".css",
    "scss": ".scss",
    "lua": ".lua",
    "r": ".r",
    "perl": ".pl",
    "haskell": ".hs",
    "elixir": ".ex",
    "clojure": ".clj",
    "dart": ".dart",
    "zig": ".zig",
    "dockerfile": ".Dockerfile",
    "makefile": ".Makefile",
    "graphql": ".graphql",
    "proto": ".proto",
    "terraform": ".tf",
    "nix": ".nix",
}


# Extensions that should be treated as text content (code notes in Trilium)
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".cpp", ".cs",
    ".go", ".rs", ".rb", ".php", ".swift", ".kt", ".scala", ".sh",
    ".sql", ".yaml", ".yml", ".toml", ".html", ".css", ".scss",
    ".lua", ".r", ".pl", ".hs", ".ex", ".clj", ".dart", ".zig",
    ".md", ".txt", ".csv", ".json", ".xml", ".tex", ".dot",
    ".graphql", ".proto", ".tf", ".nix", ".svg", ".mermaid",
    ".Dockerfile", ".Makefile", ".ini", ".cfg", ".conf", ".env",
    ".gitignore", ".dockerignore", ".editorconfig",
}


def get_mime_from_filename(filename: str) -> str:
    """Determine MIME type from a file name's extension.

    Uses Python's mimetypes module with fallback to the LANGUAGE_EXTENSIONS
    map for code file types.
    """
    if not filename:
        return "application/octet-stream"

    ext = os.path.splitext(filename)[1].lower()
    if not ext:
        return "application/octet-stream"

    # Try mimetypes module first
    mime, _ = mimetypes.guess_type(filename)
    if mime:
        return mime

    # Fallback: reverse-lookup from LANGUAGE_EXTENSIONS
    for lang, lang_ext in LANGUAGE_EXTENSIONS.items():
        if lang_ext == ext:
            # Map common languages to MIME types
            lang_mimes = {
                "python": "text/x-python",
                "javascript": "application/javascript",
                "typescript": "application/typescript",
                "jsx": "application/javascript",
                "tsx": "application/typescript",
                "java": "text/x-java",
                "rust": "text/x-rust",
                "go": "text/x-go",
                "ruby": "text/x-ruby",
                "shell": "text/x-shellscript",
                "bash": "text/x-shellscript",
            }
            return lang_mimes.get(lang, "text/plain")

    return "application/octet-stream"


def is_text_file(filename: str) -> bool:
    """Check if a filename indicates a text-based file."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in TEXT_EXTENSIONS


class PushoverNotifier:
    """Send notifications via Pushover."""

    API_URL = "https://api.pushover.net/1/messages.json"

    def __init__(self, user_key: str, api_token: str, device: str = ""):
        self.user_key = user_key
        self.api_token = api_token
        self.device = device
        self.enabled = bool(user_key and api_token)

        if not self.enabled:
            log.debug("Pushover notifications disabled (no credentials)")

    def send(
        self,
        message: str,
        title: str = "Claude-Trilium Sync",
        priority: int = 0,
        url: str = "",
        url_title: str = "",
    ) -> bool:
        """Send a Pushover notification."""
        if not self.enabled:
            return False

        payload = {
            "token": self.api_token,
            "user": self.user_key,
            "message": message,
            "title": title,
            "priority": priority,
        }

        if self.device:
            payload["device"] = self.device
        if url:
            payload["url"] = url
            if url_title:
                payload["url_title"] = url_title

        try:
            resp = httpx.post(self.API_URL, data=payload, timeout=10.0)
            resp.raise_for_status()
            log.debug(f"Pushover notification sent: {title}")
            return True
        except Exception as e:
            log.warning(f"Failed to send Pushover notification: {e}")
            return False

    def notify_session_expired(self):
        """Send a session expired notification."""
        return self.send(
            message="Claude session key has expired. Update CLAUDE_SESSION_KEY to resume syncing.",
            title="Claude Session Expired",
            priority=1,
            url="https://claude.ai",
            url_title="Open Claude to get new session key",
        )

    def notify_error(self, error: str):
        """Send a generic error notification."""
        return self.send(
            message=f"Sync error: {error}",
            title="Claude-Trilium Sync Error",
            priority=0,
        )


# Global notifier instance
notifier = PushoverNotifier(
    CONFIG["pushover_user_key"],
    CONFIG["pushover_api_token"],
    CONFIG["pushover_device"],
)


class SyncState:
    """Tracks which conversations have been synced and their content hashes."""

    def __init__(self, state_file: str):
        self.state_file = Path(state_file)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.data = self._load()

    def _load(self) -> dict:
        if self.state_file.exists():
            with open(self.state_file) as f:
                return json.load(f)
        return {"conversations": {}, "last_sync": None}

    def save(self):
        """Save state atomically by writing to temp file then renaming."""
        temp_file = self.state_file.with_suffix(".tmp")
        with open(temp_file, "w") as f:
            json.dump(self.data, f, indent=2, default=str)
        temp_file.replace(self.state_file)

    def get_conversation_hash(self, conv_id: str) -> Optional[str]:
        return self.data["conversations"].get(conv_id, {}).get("content_hash")

    def get_trilium_note_id(self, conv_id: str) -> Optional[str]:
        return self.data["conversations"].get(conv_id, {}).get("trilium_note_id")

    def update_conversation(
        self, conv_id: str, content_hash: str, trilium_note_id: str, frame_scan: bool = False
    ):
        self.data["conversations"][conv_id] = {
            "content_hash": content_hash,
            "trilium_note_id": trilium_note_id,
            "last_synced": datetime.now(timezone.utc).isoformat(),
            "frame_scan": frame_scan,
        }
        self.data["last_sync"] = datetime.now(timezone.utc).isoformat()
        self.save()

    def is_frame_scanned(self, conv_id: str) -> bool:
        return bool(self.data["conversations"].get(conv_id, {}).get("frame_scan"))

    def mark_frame_scanned(self, conv_id: str):
        self.data["conversations"][conv_id]["frame_scan"] = True
        self.save()


class ClaudeAPI:
    """HTTP client for Claude.ai API.

    All API requests go directly to claude.ai over HTTPS using curl_cffi's
    Chrome TLS impersonation, which passes Cloudflare's fingerprint checks.
    The session key is only ever transmitted to claude.ai.

    If Cloudflare escalates to an interactive challenge, FlareSolverr is
    used to solve it - WITHOUT any credentials, since FlareSolverr logs
    full request bodies (including cookies) in plain text. Only the
    clearance cookies and User-Agent from the solve are reused.
    """

    BASE_URL = "https://claude.ai"
    FRAME_CONTENT_DOMAIN = "frame.claudeusercontent.com"
    FRAME_HEADERS = {"X-Frame-CP": "go"}  # /api/frame/* answers 404 without it
    UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    def __init__(self, session_key: str):
        self.session_key = session_key
        self._org_id: Optional[str] = None
        self._flaresolverr_url: Optional[str] = None
        self._cookies: Optional[list] = None
        self._user_agent: Optional[str] = None
        self._client: Optional[AsyncSession] = None
        self._frames: Optional[dict] = None
        self._frames_loaded = False

    def _get_flaresolverr_url(self) -> str:
        """Get normalized FlareSolverr URL."""
        if self._flaresolverr_url:
            return self._flaresolverr_url

        # Normalize FlareSolverr URL - ensure it ends with /v1
        url = CONFIG['flaresolverr_url'].rstrip('/')
        if not url.endswith('/v1'):
            url = f"{url}/v1"
        self._flaresolverr_url = url
        return url

    async def _solve_cloudflare_challenge(self):
        """Solve the Cloudflare challenge via FlareSolverr.

        Requests the claude.ai homepage WITHOUT any cookies - the session
        key is never sent to FlareSolverr, which logs full request bodies
        in plain text. Only the clearance cookies and User-Agent from the
        solution are captured for use in direct HTTPS requests.
        """
        flaresolverr_url = self._get_flaresolverr_url()

        log.info(f"[FLARESOLVERR] Solving Cloudflare challenge for {self.BASE_URL}")

        async with httpx.AsyncClient() as client:
            response = await client.post(
                flaresolverr_url,
                json={
                    "cmd": "request.get",
                    "url": self.BASE_URL,
                    "maxTimeout": 60000,
                },
                timeout=90.0
            )
            data = response.json()

        if data.get("status") != "ok":
            error_msg = data.get("message", "Unknown error")
            log.error(f"[FLARESOLVERR] <<< Error: {error_msg}")
            raise ValueError(f"FlareSolverr error: {error_msg}")

        solution = data["solution"]
        self._cookies = solution.get("cookies", [])
        user_agent = solution.get("userAgent")
        if user_agent:
            self._user_agent = user_agent

        log.info(
            f"[FLARESOLVERR] Challenge solved: {len(self._cookies)} cookies, "
            f"status {solution.get('status', 0)}"
        )

        # Rebuild the HTTP client so fresh clearance cookies are applied
        await self._reset_client()

    async def _reset_client(self):
        """Close the shared HTTP client so it is rebuilt with current cookies."""
        if self._client:
            await self._client.close()
            self._client = None

    def _get_client(self) -> AsyncSession:
        """Get the shared HTTP client for direct claude.ai requests.

        The session key lives only in this client's cookie jar and is
        transmitted exclusively over HTTPS to claude.ai.
        """
        if self._client is None:
            headers = {}
            if self._user_agent:
                headers["User-Agent"] = self._user_agent
            self._client = AsyncSession(
                impersonate="chrome",
                headers=headers,
                timeout=60,
                allow_redirects=True,
            )
            self._client.cookies.set("sessionKey", self.session_key, domain="claude.ai")
            for cookie in self._cookies or []:
                if cookie.get("name") == "sessionKey":
                    continue
                self._client.cookies.set(
                    cookie["name"],
                    cookie["value"],
                    domain=cookie.get("domain", "claude.ai"),
                )
        return self._client

    @staticmethod
    def _is_challenge(status_code: int, body: str) -> bool:
        """Detect a Cloudflare challenge page instead of an API response."""
        if status_code not in (403, 503):
            return False
        stripped = body.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            return False  # JSON body means the API itself responded
        return True

    async def _direct_request(self, url: str, headers: Optional[dict] = None):
        """Make a direct HTTPS request to claude.ai.

        curl_cffi's Chrome impersonation normally passes Cloudflare without
        any priming. If a challenge page comes back anyway, it is solved via
        FlareSolverr (no credentials sent) and the request retried once.
        """
        client = self._get_client()
        log.info(f"[CLAUDE API] >>> GET {url}")
        resp = await client.get(url, headers=headers)

        if self._is_challenge(resp.status_code, resp.text):
            log.warning(
                f"[CLAUDE API] Cloudflare challenge received ({resp.status_code}) "
                "- solving via FlareSolverr..."
            )
            await self._solve_cloudflare_challenge()
            client = self._get_client()
            resp = await client.get(url, headers=headers)

        return resp

    async def _api_request(self, endpoint: str) -> dict:
        """Make a direct API request to claude.ai."""
        full_url = f"{self.BASE_URL}/api{endpoint}"

        response = await self._direct_request(full_url)
        status_code = response.status_code
        body = response.text

        log.info(f"[CLAUDE API] <<< HTTP Status: {status_code}")

        if status_code == 403:
            if self._is_challenge(status_code, body):
                log.error("[CLAUDE API] <<< 403 Cloudflare challenge not passed")
                raise ValueError("HTTP 403: Cloudflare challenge not passed - check FlareSolverr")
            # Cloudflare was passed, so the API itself rejected the credentials
            log.error("[CLAUDE API] <<< 403 Forbidden - invalid or expired session key")
            raise ValueError("Session expired or invalid - please update CLAUDE_SESSION_KEY")

        if status_code == 401:
            log.error("[CLAUDE API] <<< 401 Unauthorized - Session expired")
            raise ValueError("Session expired - please update CLAUDE_SESSION_KEY")

        if status_code >= 400:
            raise ValueError(f"HTTP {status_code}: Request failed")

        # Parse JSON response from the HTML body
        # FlareSolverr returns the page content, which for API endpoints is JSON
        try:
            result = json.loads(body)
        except json.JSONDecodeError:
            # Try to extract JSON from HTML if wrapped
            json_match = re.search(r'<pre[^>]*>(.*?)</pre>', body, re.DOTALL)
            if json_match:
                result = json.loads(json_match.group(1))
            else:
                log.error(f"[CLAUDE API] <<< Failed to parse response: {body[:200]}...")
                raise ValueError("Failed to parse API response as JSON")

        # Check for error response
        if isinstance(result, dict) and "error" in result:
            error_type = result.get("type", "unknown")
            error_msg = result.get("error", {})
            if isinstance(error_msg, dict):
                error_msg = error_msg.get("message", str(error_msg))
            log.error(f"[CLAUDE API] <<< API Error ({error_type}): {error_msg}")
            raise ValueError(f"Claude API error: {error_msg}")

        # Log response info
        if isinstance(result, list):
            log.info(f"[CLAUDE API] <<< Response: {len(result)} items returned")
            if result and len(result) > 0:
                first_item = result[0]
                if isinstance(first_item, dict):
                    keys = list(first_item.keys())[:5]
                    log.info(f"[CLAUDE API] <<< Item keys: {keys}")
                else:
                    log.info(f"[CLAUDE API] <<< First item type: {type(first_item).__name__}")
                    log.info(f"[CLAUDE API] <<< First item preview: {str(first_item)[:100]}")
        elif isinstance(result, dict):
            keys = list(result.keys())[:10]
            log.info(f"[CLAUDE API] <<< Response: dict with keys: {keys}")

        return result

    async def _get_org_id(self) -> str:
        """Get the organization ID for the authenticated user."""
        if self._org_id:
            log.info(f"[CLAUDE API] Using cached organization ID: {self._org_id}")
            return self._org_id

        log.info("[CLAUDE API] Fetching organization ID...")
        orgs = await self._api_request("/organizations")

        if not orgs:
            log.error("[CLAUDE API] No organizations returned!")
            raise ValueError("No organizations found for this account")

        # Log all available organizations
        log.info(f"[CLAUDE API] Found {len(orgs)} organizations:")
        for i, org in enumerate(orgs):
            org_name = org.get("name", "Unknown")
            org_id = org.get("uuid", "Unknown")
            caps = org.get("capabilities", [])
            log.info(f"[CLAUDE API]   [{i}] {org_name} (ID: {org_id})")
            log.info(f"[CLAUDE API]       Capabilities: {caps[:5]}...")

        # Try to find an org with chat capabilities, otherwise use first
        # Prefer orgs that are NOT "Individual Org" as those may have restrictions
        selected_org = orgs[0]
        for org in orgs:
            org_name = org.get("name", "")
            # Skip individual orgs if we have other options
            if "Individual" not in org_name and len(orgs) > 1:
                selected_org = org
                break

        self._org_id = selected_org["uuid"]
        org_name = selected_org.get("name", "Unknown")
        log.info(f"[CLAUDE API] Selected organization: {org_name} (ID: {self._org_id})")
        return self._org_id

    async def get_conversations_list(self) -> list[dict]:
        """Get list of all conversations with metadata."""
        log.info("[CLAUDE API] Fetching conversations list...")
        org_id = await self._get_org_id()
        result = await self._api_request(f"/organizations/{org_id}/chat_conversations")

        # Handle if result is a dict with a 'conversations' key (pagination wrapper)
        if isinstance(result, dict):
            if "conversations" in result:
                result = result["conversations"]
                log.info(f"[CLAUDE API] Extracted conversations from wrapper")
            elif "items" in result:
                result = result["items"]
                log.info(f"[CLAUDE API] Extracted items from wrapper")

        if not isinstance(result, list):
            log.error(f"[CLAUDE API] Expected list but got {type(result).__name__}")
            return []

        log.info(f"[CLAUDE API] Retrieved {len(result)} conversations from Claude")
        return result

    async def get_conversation(self, conv_id: str) -> Optional[dict]:
        """Get full conversation content by ID."""
        org_id = await self._get_org_id()
        try:
            result = await self._api_request(
                f"/organizations/{org_id}/chat_conversations/{conv_id}"
            )
            msg_count = len(result.get("chat_messages", []))
            all_keys = sorted(result.keys())
            log.info(f"[CLAUDE API] Conversation {conv_id[:8]}... has {msg_count} messages, keys: {all_keys}")
            return result
        except Exception as e:
            log.warning(f"[CLAUDE API] Failed to fetch conversation {conv_id}: {e}")
            return None

    async def list_conversation_files(self, conv_id: str) -> Optional[dict]:
        """List all files in a conversation's sandbox via the wiggle endpoint.

        Returns a dict with 'files' (list of paths) and 'files_metadata' (list
        of dicts with path, size, content_type, created_at, custom_metadata).

        Args:
            conv_id: The conversation UUID

        Returns:
            Parsed JSON response dict, or None on error
        """
        org_id = await self._get_org_id()
        wiggle_url = (
            f"{self.BASE_URL}/api/organizations/{org_id}/conversations/{conv_id}"
            f"/wiggle/list-files"
        )

        log.debug(f"[CLAUDE API] Listing files for conversation {conv_id[:8]}...")

        try:
            response = await self._direct_request(wiggle_url)
            status_code = response.status_code
            body = response.text

            if status_code == 404:
                # Expected: conversation has no sandbox (artifacts live in the frame API)
                log.debug(f"[CLAUDE API] list-files returned 404 for {conv_id[:8]}")
                return None
            if status_code >= 400:
                log.warning(f"[CLAUDE API] list-files returned {status_code} for {conv_id[:8]}")
                return None

            # Parse JSON from FlareSolverr response
            try:
                result = json.loads(body)
            except json.JSONDecodeError:
                # Try extracting from <pre> tags
                json_match = re.search(r'<pre[^>]*>(.*?)</pre>', body, re.DOTALL)
                if json_match:
                    result = json.loads(json_match.group(1))
                else:
                    log.warning(f"[CLAUDE API] Failed to parse list-files response for {conv_id[:8]}")
                    return None

            if isinstance(result, dict) and result.get("success"):
                file_count = len(result.get("files", []))
                log.debug(f"[CLAUDE API] Conversation {conv_id[:8]}... has {file_count} file(s)")
                return result

            # Check for error response
            if isinstance(result, dict) and "error" in result:
                log.warning(f"[CLAUDE API] list-files error for {conv_id[:8]}: {result['error']}")
                return None

            return result

        except Exception as e:
            log.warning(f"[CLAUDE API] Failed to list files for {conv_id[:8]}: {e}")
            return None

    async def get_artifact_file(self, conv_id: str, file_path: str) -> Optional[bytes]:
        """Download a file via the wiggle endpoint (sandbox output files).

        Args:
            conv_id: The conversation UUID
            file_path: The sandbox file path (e.g. /mnt/user-data/outputs/plan.md)

        Returns:
            Binary content of the file, or None if download failed
        """
        org_id = await self._get_org_id()
        encoded_path = quote(file_path, safe="")
        # Note: wiggle endpoint uses 'conversations' not 'chat_conversations'
        wiggle_url = (
            f"{self.BASE_URL}/api/organizations/{org_id}/conversations/{conv_id}"
            f"/wiggle/download-file?path={encoded_path}"
        )

        log.info(f"[CLAUDE API] Downloading artifact file: {file_path}")

        try:
            resp = await self._direct_request(wiggle_url)
            if resp.status_code == 200:
                content = resp.content
                log.info(f"[CLAUDE API] Downloaded artifact file: {len(content)} bytes")
                return content
            else:
                log.warning(
                    f"[CLAUDE API] Wiggle endpoint returned status {resp.status_code} "
                    f"for {file_path}"
                )
        except Exception as e:
            log.warning(f"[CLAUDE API] Failed to download artifact file {file_path}: {e}")

        return None

    async def _frame_request(self, path: str) -> Optional[dict]:
        """GET a claude.ai /api/frame/ endpoint. Returns parsed JSON, or None on failure."""
        org_id = await self._get_org_id()
        sep = "&" if "?" in path else "?"
        url = f"{self.BASE_URL}/api/frame/{path}{sep}org={org_id}"
        try:
            resp = await self._direct_request(url, headers=self.FRAME_HEADERS)
            if resp.status_code != 200:
                log.warning(f"[CLAUDE API] frame/{path.split('?')[0]} returned {resp.status_code}")
                return None
            return json.loads(resp.text)
        except Exception as e:
            log.warning(f"[CLAUDE API] frame/{path.split('?')[0]} request failed: {e}")
            return None

    async def list_frames(self) -> Optional[dict]:
        """List the account's artifacts, keyed by slug. Cached for the sync cycle.

        Returns None if the listing failed.
        """
        if not self._frames_loaded:
            self._frames_loaded = True
            result = await self._frame_request("frames?limit=200&view=compact")
            if isinstance(result, dict) and isinstance(result.get("frames"), list):
                self._frames = {f["slug"]: f for f in result["frames"] if f.get("slug")}
                log.info(f"[CLAUDE API] Account has {len(self._frames)} artifact(s)")
            elif result is not None:
                log.warning("[CLAUDE API] Unexpected frame listing shape - artifact API may have changed")
        return self._frames

    async def get_frame(self, slug: str) -> Optional[dict]:
        """Get one artifact's metadata: title, viewer path, version, file list, asset token."""
        return await self._frame_request(slug)

    async def get_conversation_artifact_slugs(self, conv_id: str, known_slugs: set) -> Optional[list]:
        """Find which of the account's artifacts a conversation references.

        The link only exists inside tool blocks, which the API returns only
        when tool rendering is requested. Returns None if the fetch failed.
        """
        org_id = await self._get_org_id()
        url = (
            f"{self.BASE_URL}/api/organizations/{org_id}/chat_conversations/{conv_id}"
            f"?tree=True&rendering_mode=messages&render_all_tools=true"
        )
        try:
            resp = await self._direct_request(url)
            if resp.status_code != 200:
                log.warning(
                    f"[CLAUDE API] Rendered fetch returned {resp.status_code} for {conv_id[:8]}"
                )
                return None
            conv = json.loads(resp.text)
        except Exception as e:
            log.warning(f"[CLAUDE API] Rendered fetch failed for {conv_id[:8]}: {e}")
            return None

        slugs = []
        for msg in conv.get("chat_messages", []):
            for block in msg.get("content") or []:
                if block.get("type") not in ("tool_use", "tool_result"):
                    continue
                for slug in self.UUID_RE.findall(json.dumps(block)):
                    if slug in known_slugs and slug not in slugs:
                        slugs.append(slug)
        return slugs

    async def get_frame_file(
        self, slug: str, version: str, path: str, asset_token: str, sha256: Optional[str] = None
    ) -> Optional[bytes]:
        """Download one of an artifact's own files from the content host.

        The content host is not claude.ai, so the session key is never sent
        to it; access is granted by the short-lived asset token.
        """
        url = (
            f"https://{slug}.{self.FRAME_CONTENT_DOMAIN}/_f/{version}/{quote(path)}"
            f"?__frame_t={quote(asset_token, safe='')}"
        )
        log.info(f"[CLAUDE API] Downloading artifact file: {path} (artifact {slug[:8]})")
        try:
            resp = await self._get_client().get(
                url,
                headers={
                    "Referer": f"{self.BASE_URL}/",
                    "Sec-Fetch-Dest": "iframe",
                    "Sec-Fetch-Mode": "navigate",
                    "Sec-Fetch-Site": "cross-site",
                },
            )
            host = urlparse(str(resp.url)).hostname or ""
            if resp.status_code != 200 or not host.endswith(self.FRAME_CONTENT_DOMAIN):
                log.warning(
                    f"[CLAUDE API] Artifact file {path} not served: "
                    f"status {resp.status_code}, final host {host}"
                )
                return None
            content = resp.content
            if sha256 and hashlib.sha256(content).hexdigest() != sha256:
                log.warning(f"[CLAUDE API] Artifact file {path} failed sha256 check")
                return None
            log.info(f"[CLAUDE API] Downloaded artifact file: {len(content)} bytes")
            return content
        except Exception as e:
            log.warning(f"[CLAUDE API] Failed to download artifact file {path}: {e}")
            return None

    async def get_all_conversations_full(self) -> list[dict]:
        """Get all conversations with full message content."""
        log.info("[CLAUDE API] Starting to fetch all conversations with full content...")
        conversations_meta = await self.get_conversations_list()
        log.info(f"[CLAUDE API] Found {len(conversations_meta)} conversations to fetch")

        full_conversations = []
        for i, conv_meta in enumerate(conversations_meta):
            # Handle if conv_meta is not a dict
            if not isinstance(conv_meta, dict):
                log.warning(f"[CLAUDE API] Skipping non-dict item at index {i}: {type(conv_meta).__name__}")
                continue

            conv_id = conv_meta.get("uuid")
            if not conv_id:
                log.warning(f"[CLAUDE API] Skipping conversation without uuid at index {i}")
                continue

            name = conv_meta.get("name", "Untitled")[:50]
            log.info(f"[CLAUDE API] Fetching [{i+1}/{len(conversations_meta)}]: {name}")

            conv = await self.get_conversation(conv_id)
            if conv:
                full_conversations.append(conv)

            # Small delay to be nice to the API
            await asyncio.sleep(0.3)

        log.info(f"[CLAUDE API] Successfully fetched {len(full_conversations)} full conversations")
        return full_conversations

    async def close(self):
        """Cleanup resources."""
        await self._reset_client()
        self._org_id = None
        self._cookies = None


class TriliumSync:
    """Syncs conversations to Trilium Notes."""

    def __init__(
        self,
        trilium_url: str,
        token: str,
        parent_note_id: str = "",
        parent_note_title: str = "Claude Chats",
        parent_label: str = "claudeChatsRoot",
    ):
        log.info(f"[TRILIUM] Initializing connection to {trilium_url}")
        log.info(f"[TRILIUM] Token length: {len(token)} chars")
        self.trilium_url = trilium_url
        self.ea = ETAPI(trilium_url, token)
        self.parent_note_id = parent_note_id
        self.parent_note_title = parent_note_title
        self.parent_label = parent_label
        self._resolved_parent_id: Optional[str] = None
        log.info(f"[TRILIUM] Parent note ID: {parent_note_id or '(auto-create)'}")
        log.info(f"[TRILIUM] Parent note title: {parent_note_title}")

    def find_note_by_conversation_id(self, conv_id: str) -> Optional[str]:
        """Find existing Trilium note by claudeConversationId label."""
        try:
            results = self.ea.search_note(search=f"#claudeConversationId={conv_id}")
            if results and results.get("results"):
                note_id = results["results"][0]["noteId"]
                log.debug(f"Found existing note for conversation {conv_id}: {note_id}")
                return note_id
        except Exception as e:
            log.debug(f"Search for conversation {conv_id} failed: {e}")
        return None

    def _get_or_create_parent_note(self) -> str:
        """Get or create the parent note for Claude chats."""
        if self._resolved_parent_id:
            log.info(f"[TRILIUM] Using cached parent note ID: {self._resolved_parent_id}")
            return self._resolved_parent_id

        if self.parent_note_id:
            log.info(f"[TRILIUM] >>> GET note {self.parent_note_id}")
            try:
                note = self.ea.get_note(self.parent_note_id)
                if note:
                    self._resolved_parent_id = self.parent_note_id
                    log.info(f"[TRILIUM] <<< Found specified parent note: {note.get('title', self.parent_note_id)}")
                    return self._resolved_parent_id
            except Exception as e:
                log.warning(f"[TRILIUM] <<< Specified parent note {self.parent_note_id} not found: {e}")
                log.warning("[TRILIUM] Falling back to auto-create behavior")

        log.info(f"[TRILIUM] >>> SEARCH for #{self.parent_label}")
        try:
            results = self.ea.search_note(search=f"#{self.parent_label}")
            if results and results.get("results"):
                self._resolved_parent_id = results["results"][0]["noteId"]
                log.info(f"[TRILIUM] <<< Found existing parent note: {self._resolved_parent_id}")
                return self._resolved_parent_id
            log.info("[TRILIUM] <<< No existing parent note found")
        except Exception as e:
            log.info(f"[TRILIUM] <<< Search failed, will create new parent: {e}")

        log.info(f"[TRILIUM] >>> CREATE note '{self.parent_note_title}' under root")
        try:
            result = self.ea.create_note(
                parentNoteId="root",
                title=self.parent_note_title,
                type="text",
                content="<p>Automatically synced conversations from Claude.ai</p>",
            )
            if not result or "note" not in result or "noteId" not in result["note"]:
                raise ValueError(f"Invalid response from create_note: {result}")
            self._resolved_parent_id = result["note"]["noteId"]
            log.info(f"[TRILIUM] <<< Created note with ID: {self._resolved_parent_id}")
        except Exception as e:
            log.error(f"[TRILIUM] <<< Failed to create parent note '{self.parent_note_title}': {e}")
            raise RuntimeError(f"Cannot create parent note: {e}") from e

        log.info(f"[TRILIUM] >>> CREATE attribute #{self.parent_label} on {self._resolved_parent_id}")
        try:
            self.ea.create_attribute(
                noteId=self._resolved_parent_id,
                type="label",
                name=self.parent_label,
                value="",
                isInheritable=False,
            )
            log.info("[TRILIUM] <<< Attribute created successfully")
        except Exception as e:
            log.warning(f"[TRILIUM] <<< Failed to add label to parent note: {e}")

        log.info(f"[TRILIUM] Parent note ready: '{self.parent_note_title}' ({self._resolved_parent_id})")
        return self._resolved_parent_id

    def _create_file_note(
        self,
        parent_note_id: str,
        title: str,
        file_content: bytes,
        mime: str = "application/octet-stream",
    ) -> dict:
        """Create a file-type note with binary content using two-step ETAPI approach.

        trilium-py's create_note() sends JSON which can't serialize bytes.
        Instead we: 1) create the note with placeholder string content,
        2) PUT the actual binary content via the ETAPI content endpoint.

        Args:
            parent_note_id: Parent note ID
            title: Note title
            file_content: Raw binary content
            mime: MIME type for the file

        Returns:
            The create_note result dict

        Raises:
            ValueError: If binary content upload fails
        """
        import requests as req

        # Step 1: Create note with placeholder string content
        result = self.ea.create_note(
            parentNoteId=parent_note_id,
            title=title,
            type="file",
            mime=mime,
            content="placeholder",
        )
        note_id = result["note"]["noteId"]

        # Step 2: Upload actual binary content via PUT
        url = f"{self.trilium_url}/etapi/notes/{note_id}/content"
        resp = req.put(
            url,
            data=file_content,
            headers={
                "content-type": "application/octet-stream",
                "Content-Transfer-Encoding": "binary",
                "Authorization": self.ea.token,
            },
        )
        if resp.status_code != 204:
            raise ValueError(f"Failed to upload binary content: HTTP {resp.status_code}")

        return result

    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters."""
        return (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    def _format_lists(self, text: str) -> str:
        """Process markdown lists into HTML with proper ul/ol handling.

        Handles:
        - Unordered lists (- or *)
        - Ordered lists (1. 2. etc)
        - Blank lines between list items (tolerates them)
        - Mixed list types (flushes and switches)
        """
        lines = text.split("\n")
        result = []
        current_list_type = None  # 'ul' or 'ol'
        list_items = []

        def flush_list():
            """Output accumulated list items wrapped in appropriate tag."""
            nonlocal list_items, current_list_type
            if list_items and current_list_type:
                tag = current_list_type
                result.append(f"<{tag}>")
                result.extend(list_items)
                result.append(f"</{tag}>")
                list_items = []
                current_list_type = None

        for line in lines:
            stripped = line.strip()

            # Check for unordered list item (- or *)
            ul_match = re.match(r"^[\-\*]\s+(.+)$", stripped)
            # Check for ordered list item (1. 2. etc)
            ol_match = re.match(r"^\d+\.\s+(.+)$", stripped)

            if ul_match:
                # If we were in an ordered list, flush it first
                if current_list_type == "ol":
                    flush_list()
                current_list_type = "ul"
                list_items.append(f"<li>{ul_match.group(1)}</li>")
            elif ol_match:
                # If we were in an unordered list, flush it first
                if current_list_type == "ul":
                    flush_list()
                current_list_type = "ol"
                list_items.append(f"<li>{ol_match.group(1)}</li>")
            elif stripped == "" and current_list_type:
                # Empty line while in a list - continue the list
                # (This handles blank lines between list items)
                continue
            else:
                # Non-list line - flush any pending list and add the line
                flush_list()
                result.append(line)

        # Flush any remaining list at end
        flush_list()

        return "\n".join(result)

    def _format_message_content(self, text: str) -> str:
        """Format message content with markdown to HTML conversion."""
        text = filter_unsupported_blocks(text)
        text = self._escape_html(text)

        # Code blocks with language
        text = re.sub(
            r"```(\w*)\n?(.*?)```",
            r'<pre><code class="language-\1">\2</code></pre>',
            text,
            flags=re.DOTALL,
        )

        # Inline code
        text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)

        # Bold
        text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)

        # Italic
        text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)

        # Links
        text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)

        # Headers
        text = re.sub(r"^### (.+)$", r"<h4>\1</h4>", text, flags=re.MULTILINE)
        text = re.sub(r"^## (.+)$", r"<h3>\1</h3>", text, flags=re.MULTILINE)
        text = re.sub(r"^# (.+)$", r"<h2>\1</h2>", text, flags=re.MULTILINE)

        # Lists - use dedicated method for proper handling
        text = self._format_lists(text)

        # Line breaks - skip code blocks and list elements
        lines = text.split("\n")
        result = []
        in_code = False
        for line in lines:
            if "<pre>" in line:
                in_code = True
            if "</pre>" in line:
                in_code = False
                result.append(line)
                continue
            # Skip adding <br/> to list elements
            if any(tag in line for tag in ["<ul>", "</ul>", "<ol>", "</ol>", "<li>"]):
                result.append(line)
                continue
            if not in_code and line.strip():
                result.append(line + "<br/>")
            else:
                result.append(line + "\n" if in_code else line)

        return "".join(result)

    def _format_conversation(self, conv: dict) -> str:
        """Convert conversation to HTML for Trilium."""
        title = conv.get("name", "Untitled Conversation")
        created = conv.get("created_at", "")
        updated = conv.get("updated_at", "")
        messages = conv.get("chat_messages", [])

        html_parts = [
            f"<h1>{self._escape_html(title)}</h1>",
            f"<p><strong>Created:</strong> {created}<br/>",
            f"<strong>Updated:</strong> {updated}<br/>",
            f"<strong>Messages:</strong> {len(messages)}</p>",
            "<hr/>",
        ]

        for msg in messages:
            sender = msg.get("sender", "unknown")
            text = msg.get("text", "")
            timestamp = msg.get("created_at", "")

            is_human = sender == "human"
            sender_label = "Human" if is_human else "Claude"

            formatted_text = self._format_message_content(text)

            html_parts.append(f"""
<div style="margin: 1.5em 0; padding: 0.5em 0;">
    <p style="margin: 0 0 0.5em 0;"><strong>{sender_label}</strong> <span style="color: #6b7280; font-size: 0.875em;">({timestamp})</span></p>
    <div style="margin: 0;">{formatted_text}</div>
</div>
<hr style="border: none; border-top: 1px solid #e5e7eb; margin: 0;" />
""")

        return "\n".join(html_parts)

    def _create_artifact_note(
        self,
        parent_note_id: str,
        file_item: dict,
        file_content: Optional[bytes] = None,
    ) -> Optional[str]:
        """Create a child note for an artifact file under the conversation note.

        Args:
            parent_note_id: The conversation note ID to attach to
            file_item: Dict with file_name, file_uuid (path), and path keys
            file_content: Optional downloaded binary content of the file

        Returns:
            The created note ID, or None if creation failed
        """
        file_name = file_item.get("file_name", "unknown")
        file_uuid = file_item.get("file_uuid", "")
        sandbox_path = file_item.get("path", "")
        mime = get_mime_from_filename(file_name)

        if not file_content:
            log.debug(f"[TRILIUM] Skipping artifact with no content: {file_name}")
            return None

        # Determine note type: text-based files -> code note, binary -> file note
        if is_text_file(file_name):
            # Text content: create a code-type note
            try:
                text_content = file_content.decode("utf-8")
            except UnicodeDecodeError:
                text_content = file_content.decode("utf-8", errors="replace")

            log.info(f"[TRILIUM] >>> CREATE code artifact note '{file_name}' under {parent_note_id}")
            try:
                result = self.ea.create_note(
                    parentNoteId=parent_note_id,
                    title=f"[Artifact] {file_name}",
                    type="code",
                    mime=mime,
                    content=text_content,
                )
                note_id = result["note"]["noteId"]
            except Exception as e:
                log.warning(f"[TRILIUM] <<< Failed to create code artifact note: {e}")
                return None
        else:
            # Binary content: create a file-type note (two-step ETAPI approach)
            log.info(f"[TRILIUM] >>> CREATE file artifact note '{file_name}' under {parent_note_id} ({len(file_content)} bytes)")
            try:
                result = self._create_file_note(
                    parent_note_id=parent_note_id,
                    title=f"[Artifact] {file_name}",
                    file_content=file_content,
                    mime=mime,
                )
                note_id = result["note"]["noteId"]
            except Exception as e:
                log.warning(f"[TRILIUM] <<< Failed to create file artifact note: {e}")
                return None

        # Add labels to identify this as an artifact
        try:
            self.ea.create_attribute(
                noteId=note_id, type="label", name="claudeArtifact",
                value="", isInheritable=False,
            )
            self.ea.create_attribute(
                noteId=note_id, type="label", name="claudeArtifactId",
                value=file_uuid, isInheritable=False,
            )
            self.ea.create_attribute(
                noteId=note_id, type="label", name="claudeArtifactPath",
                value=sandbox_path, isInheritable=False,
            )
            self.ea.create_attribute(
                noteId=note_id, type="label", name="originalFileName",
                value=file_name, isInheritable=False,
            )
        except Exception as e:
            log.warning(f"[TRILIUM] <<< Failed to add labels to artifact note {note_id}: {e}")

        log.info(f"[TRILIUM] <<< Created artifact note: {note_id} ({file_name})")
        return note_id

    def _create_artifact_link_note(
        self, parent_note_id: str, slug: str, frame: dict, type_title: str
    ) -> Optional[str]:
        """Create a child note linking to an artifact on claude.ai."""
        title = frame.get("title") or "Untitled artifact"
        viewer_path = frame.get("viewerPath")
        if not viewer_path:
            log.warning(f"[TRILIUM] Artifact {slug[:8]} has no viewer path - cannot link")
            return None
        url = f"{frame.get('viewerOrigin') or 'https://claude.ai'}{viewer_path}"

        details = [f"Type: {type_title}"] if type_title else []
        if frame.get("updated_at"):
            details.append(f"Updated: {frame['updated_at']}")
        content = f'<p><a href="{html.escape(url)}">{html.escape(title)}</a></p>'
        content += "".join(f"<p>{html.escape(str(d))}</p>" for d in details)

        log.info(f"[TRILIUM] >>> CREATE artifact link note '{title}' under {parent_note_id}")
        try:
            result = self.ea.create_note(
                parentNoteId=parent_note_id,
                title=f"[Artifact] {title}",
                type="text",
                content=content,
            )
            note_id = result["note"]["noteId"]
        except Exception as e:
            log.warning(f"[TRILIUM] <<< Failed to create artifact link note: {e}")
            return None

        try:
            for name, value in (
                ("claudeArtifact", ""),
                ("claudeArtifactId", slug),
                ("claudeArtifactPath", f"frame:{slug}"),
                ("claudeArtifactUrl", url),
            ):
                self.ea.create_attribute(
                    noteId=note_id, type="label", name=name,
                    value=value, isInheritable=False,
                )
        except Exception as e:
            log.warning(f"[TRILIUM] <<< Failed to add labels to artifact note {note_id}: {e}")

        log.info(f"[TRILIUM] <<< Created artifact link note: {note_id} ({title})")
        return note_id

    def _get_existing_artifact_notes(self, parent_note_id: str) -> dict:
        """Get existing artifact child notes for a conversation.

        Returns:
            Dict mapping artifact path (or file_uuid for legacy notes) to note_id
        """
        try:
            results = self.ea.search_note(
                search=f"#claudeArtifact note.parents.noteId={parent_note_id}"
            )
            if results and results.get("results"):
                existing = {}
                for note in results["results"]:
                    note_id = note["noteId"]
                    try:
                        attrs = self.ea.get_note(note_id)
                        if attrs:
                            # Prefer claudeArtifactPath for dedup (new approach)
                            for attr in attrs.get("attributes", []):
                                if attr.get("name") == "claudeArtifactPath" and attr.get("value"):
                                    existing[attr["value"]] = note_id
                                    break
                            else:
                                # Fallback to claudeArtifactId (legacy notes)
                                for attr in attrs.get("attributes", []):
                                    if attr.get("name") == "claudeArtifactId" and attr.get("value"):
                                        existing[attr["value"]] = note_id
                                        break
                                else:
                                    # Last resort: use title
                                    title = note.get("title", "")
                                    if title.startswith("[Artifact] "):
                                        existing[title[11:]] = note_id
                    except Exception:
                        title = note.get("title", "")
                        if title.startswith("[Artifact] "):
                            existing[title[11:]] = note_id
                return existing
        except Exception as e:
            log.debug(f"Failed to search for existing artifacts: {e}")
        return {}

    async def _sync_artifacts(
        self,
        conv: dict,
        parent_note_id: str,
        claude_api: Optional["ClaudeAPI"] = None,
    ) -> bool:
        """Sync a conversation's artifacts as child notes.

        Covers both stores: sandbox output files (older conversations) and
        frame artifacts (current claude.ai). Returns True if the frame scan
        completed, so the caller can record it.
        """
        conv_id = conv.get("uuid", "")
        if not claude_api or not conv_id:
            return False

        await self._sync_sandbox_artifacts(conv_id, parent_note_id, claude_api)
        return await self._sync_frame_artifacts(conv_id, parent_note_id, claude_api)

    async def _sync_frame_artifacts(
        self, conv_id: str, parent_note_id: str, claude_api: "ClaudeAPI"
    ) -> bool:
        """Sync artifacts from the claude.ai frame API.

        Each artifact gets a link note; artifacts with files of their own
        (HTML pages, designs) also get one note per file. Returns False if
        anything failed, so the scan is retried next cycle.
        """
        frames = await claude_api.list_frames()
        if frames is None:
            return False
        if not frames:
            return True

        slugs = await claude_api.get_conversation_artifact_slugs(conv_id, set(frames))
        if slugs is None:
            return False
        if not slugs:
            return True

        log.info(f"[TRILIUM] Conversation {conv_id[:8]}... references {len(slugs)} artifact(s)")
        existing = self._get_existing_artifact_notes(parent_note_id)

        created = 0
        skipped = 0
        complete = True

        for slug in slugs:
            frame = await claude_api.get_frame(slug)
            if not frame:
                complete = False
                continue

            link_key = f"frame:{slug}"
            if link_key in existing:
                skipped += 1
            elif self._create_artifact_link_note(
                parent_note_id, slug, frame, frames[slug].get("type_title", "")
            ):
                created += 1
            else:
                complete = False

            for file_meta in frame.get("files", []):
                path = file_meta.get("path")
                if not path or file_meta.get("src"):
                    continue  # src marks files shared from the artifact's type
                file_key = f"{link_key}/{path}"
                if file_key in existing:
                    skipped += 1
                    continue

                content = await claude_api.get_frame_file(
                    slug, frame.get("ver", ""), path,
                    frame.get("assetToken", ""), file_meta.get("sha256"),
                )
                if not content:
                    log.warning(f"[TRILIUM] Could not download artifact file: {path}")
                    complete = False
                    continue

                file_item = {
                    "file_name": os.path.basename(path),
                    "file_uuid": file_key,
                    "path": file_key,
                }
                if self._create_artifact_note(parent_note_id, file_item, content):
                    created += 1
                else:
                    complete = False

        log.info(f"[TRILIUM] Frame artifacts: {created} created, {skipped} skipped")
        return complete

    async def _sync_sandbox_artifacts(
        self, conv_id: str, parent_note_id: str, claude_api: "ClaudeAPI"
    ):
        """Sync sandbox output files as child notes.

        Uses the wiggle/list-files endpoint to discover output files, then
        downloads each via the wiggle/download-file endpoint.
        """
        # List all files in the conversation sandbox
        file_list = await claude_api.list_conversation_files(conv_id)
        if not file_list or not file_list.get("success"):
            return

        # Filter to only output files (Claude-generated artifacts)
        output_files = [
            p for p in file_list.get("files", [])
            if p.startswith("/mnt/user-data/outputs/")
        ]

        if not output_files:
            return

        log.info(
            f"[TRILIUM] Conversation {conv_id[:8]}... has "
            f"{len(output_files)} artifact file(s)"
        )

        # Get existing artifact notes to avoid duplicates (keyed by path)
        existing_artifacts = self._get_existing_artifact_notes(parent_note_id)

        artifact_count = 0
        skipped_count = 0

        for file_path in output_files:
            file_name = os.path.basename(file_path)

            # Check if artifact already exists (by path)
            if file_path in existing_artifacts:
                skipped_count += 1
                log.debug(f"[TRILIUM] Skipping existing artifact: {file_name}")
                continue

            # Download content via wiggle endpoint
            file_content = await claude_api.get_artifact_file(conv_id, file_path)
            if not file_content:
                log.warning(f"[TRILIUM] Could not download artifact: {file_name}")
                continue

            # Build file_item dict compatible with _create_artifact_note()
            file_item = {
                "file_name": file_name,
                "file_uuid": file_path,  # Use path as unique ID
                "path": file_path,
            }

            note_id = self._create_artifact_note(
                parent_note_id, file_item, file_content
            )
            if note_id:
                artifact_count += 1

        if artifact_count > 0 or skipped_count > 0:
            log.info(
                f"[TRILIUM] Artifacts: {artifact_count} created, "
                f"{skipped_count} skipped"
            )

    async def sync_conversation(
        self,
        conv: dict,
        existing_note_id: Optional[str] = None,
        claude_api: Optional["ClaudeAPI"] = None,
    ) -> tuple:
        """Sync a single conversation to Trilium.

        Returns (note ID, whether the frame artifact scan completed).

        Args:
            conv: The conversation dict from Claude API
            existing_note_id: Optional existing Trilium note ID to update
            claude_api: Optional ClaudeAPI instance for listing and downloading artifacts
        """
        title = conv.get("name", "Untitled Conversation")
        content = self._format_conversation(conv)
        conv_id = conv.get("uuid", "")
        updated_at = conv.get("updated_at", "")
        msg_count = len(conv.get("chat_messages", []))

        log.info(f"[TRILIUM] Syncing conversation: {title[:50]}")
        log.info(f"[TRILIUM]   - Conversation ID: {conv_id}")
        log.info(f"[TRILIUM]   - Messages: {msg_count}")
        log.info(f"[TRILIUM]   - Content length: {len(content)} chars")

        if existing_note_id:
            log.info(f"[TRILIUM] >>> PATCH note {existing_note_id} (update existing)")
            try:
                self.ea.patch_note(noteId=existing_note_id, title=title)
                self.ea.update_note_content(noteId=existing_note_id, content=content)
                log.info(f"[TRILIUM] <<< Updated successfully: {title[:50]}")
                scanned = await self._sync_artifacts(conv, existing_note_id, claude_api)
                return existing_note_id, scanned
            except Exception as e:
                log.warning(f"[TRILIUM] <<< Failed to update note {existing_note_id}: {e}")
                log.warning("[TRILIUM] Will create new note instead")

        parent_id = self._get_or_create_parent_note()
        log.info(f"[TRILIUM] >>> CREATE note '{title[:50]}' under {parent_id}")
        result = self.ea.create_note(
            parentNoteId=parent_id,
            title=title,
            type="text",
            content=content,
        )
        note_id = result["note"]["noteId"]
        log.info(f"[TRILIUM] <<< Created note: {note_id}")

        log.info(f"[TRILIUM] >>> CREATE attributes on {note_id}")
        self.ea.create_attribute(
            noteId=note_id,
            type="label",
            name="claudeConversationId",
            value=conv_id,
            isInheritable=False,
        )
        self.ea.create_attribute(
            noteId=note_id,
            type="label",
            name="claudeUpdatedAt",
            value=updated_at,
            isInheritable=False,
        )
        self.ea.create_attribute(
            noteId=note_id,
            type="label",
            name="claudeChat",
            value="",
            isInheritable=False,
        )
        log.info("[TRILIUM] <<< Attributes created: claudeConversationId, claudeUpdatedAt, claudeChat")

        scanned = await self._sync_artifacts(conv, note_id, claude_api)

        log.info(f"[TRILIUM] Successfully synced: {title[:50]}")
        return note_id, scanned


def compute_content_hash(conv: dict) -> str:
    """Compute hash of conversation content for change detection."""
    content = json.dumps(
        {
            "messages": [
                {
                    "sender": m.get("sender"),
                    "text": filter_unsupported_blocks(m.get("text", "")),
                }
                for m in conv.get("chat_messages", [])
            ],
            "name": conv.get("name", ""),
            "updated_at": conv.get("updated_at", ""),
        },
        sort_keys=True,
    )
    return hashlib.sha256(content.encode()).hexdigest()[:16]


async def run_sync():
    """Run a single sync cycle."""
    log.info("=" * 60)
    log.info("[SYNC] Starting sync cycle")
    log.info("=" * 60)

    log.info(f"[SYNC] State file: {CONFIG['state_file']}")
    state = SyncState(CONFIG["state_file"])
    log.info(f"[SYNC] Last sync: {state.data.get('last_sync', 'Never')}")
    log.info(f"[SYNC] Known conversations in state: {len(state.data.get('conversations', {}))}")

    log.info("[SYNC] Initializing Claude API client...")
    log.info(f"[SYNC] Session key length: {len(CONFIG['claude_session_key'])} chars")
    claude = ClaudeAPI(CONFIG["claude_session_key"])

    trilium = TriliumSync(
        CONFIG["trilium_url"],
        CONFIG["trilium_token"],
        parent_note_id=CONFIG["parent_note_id"],
        parent_note_title=CONFIG["parent_note_title"],
        parent_label=CONFIG["parent_note_label"],
    )

    log.info("-" * 60)
    log.info("[SYNC] Phase 1: Fetching conversations from Claude.ai")
    log.info("-" * 60)

    try:
        conversations = await claude.get_all_conversations_full()
    except Exception as e:
        error_msg = str(e)
        log.error(f"[SYNC] FAILED to fetch conversations: {error_msg}")
        if "401" in error_msg or "session expired" in error_msg.lower() or "login" in error_msg.lower():
            log.error("[SYNC] Authentication failed. Check your CLAUDE_SESSION_KEY.")
            notifier.notify_session_expired()
        else:
            log.error(f"[SYNC] API error: {e}")
            notifier.notify_error(error_msg)
        await claude.close()
        return

    if not conversations:
        log.warning("[SYNC] No conversations found - nothing to sync")
        await claude.close()
        return

    log.info("-" * 60)
    log.info("[SYNC] Phase 2: Syncing to Trilium Notes")
    log.info("-" * 60)
    log.info(f"[SYNC] Processing {len(conversations)} conversations...")

    synced = 0
    skipped = 0
    errors = 0

    for i, conv in enumerate(conversations):
        conv_id = conv.get("uuid", "")
        conv_name = conv.get("name", "Untitled")[:40]
        if not conv_id:
            continue

        content_hash = compute_content_hash(conv)
        existing_hash = state.get_conversation_hash(conv_id)

        log.info(f"[SYNC] [{i+1}/{len(conversations)}] {conv_name}")
        log.info(f"[SYNC]   Hash: {content_hash} (existing: {existing_hash or 'none'})")

        if existing_hash == content_hash:
            # One-time backfill: conversations synced before frame artifacts were supported
            note_id = state.get_trilium_note_id(conv_id)
            if note_id and not state.is_frame_scanned(conv_id):
                if await trilium._sync_frame_artifacts(conv_id, note_id, claude):
                    state.mark_frame_scanned(conv_id)
                await asyncio.sleep(0.3)
            log.info(f"[SYNC]   -> SKIPPED (unchanged)")
            skipped += 1
            continue

        try:
            existing_note_id = state.get_trilium_note_id(conv_id)
            if not existing_note_id:
                # State file may have been lost - check Trilium directly
                existing_note_id = trilium.find_note_by_conversation_id(conv_id)
                if existing_note_id:
                    log.info(f"Recovered note ID from Trilium for: {conv.get('name', conv_id)[:30]}")
            note_id, scanned = await trilium.sync_conversation(conv, existing_note_id, claude)
            state.update_conversation(conv_id, content_hash, note_id, frame_scan=scanned)
            log.info(f"[SYNC]   -> SUCCESS (note: {note_id})")
            synced += 1
        except Exception as e:
            log.error(f"[SYNC]   -> FAILED: {e}")
            errors += 1

    # Close Claude API client after all syncs complete
    log.info("[SYNC] Closing Claude API client...")
    await claude.close()
    log.info("[SYNC] Claude API client closed")

    log.info("=" * 60)
    log.info(f"[SYNC] Sync complete!")
    log.info(f"[SYNC]   Synced: {synced}")
    log.info(f"[SYNC]   Skipped (unchanged): {skipped}")
    log.info(f"[SYNC]   Errors: {errors}")
    log.info("=" * 60)


async def async_main():
    """Async main entry point."""
    log.info("=" * 60)
    log.info(f"Claude-Trilium Sync v{get_version()}")
    log.info("=" * 60)

    log.info("[CONFIG] Configuration:")
    log.info(f"[CONFIG]   TRILIUM_URL: {CONFIG['trilium_url']}")
    log.info(f"[CONFIG]   TRILIUM_TOKEN: {'*' * 8}... ({len(CONFIG['trilium_token'])} chars)")
    log.info(f"[CONFIG]   CLAUDE_SESSION_KEY: {'*' * 8}... ({len(CONFIG['claude_session_key'])} chars)")
    log.info(f"[CONFIG]   STATE_FILE: {CONFIG['state_file']}")
    log.info(f"[CONFIG]   SYNC_INTERVAL: {CONFIG['sync_interval']}s")
    log.info(f"[CONFIG]   LOG_LEVEL: {CONFIG['log_level']}")
    log.info(f"[CONFIG]   PARENT_NOTE_ID: {CONFIG['parent_note_id'] or '(auto)'}")
    log.info(f"[CONFIG]   PARENT_NOTE_TITLE: {CONFIG['parent_note_title']}")
    if CONFIG['pushover_user_key']:
        log.info(f"[CONFIG]   PUSHOVER: Enabled")
    else:
        log.info(f"[CONFIG]   PUSHOVER: Disabled")
    log.info(f"[CONFIG]   FLARESOLVERR_URL: {CONFIG['flaresolverr_url']}")

    if not CONFIG["trilium_token"]:
        log.error("[CONFIG] TRILIUM_TOKEN not set!")
        log.error("[CONFIG] Get token from Trilium: Options -> ETAPI -> Create new token")
        sys.exit(1)

    if not CONFIG["claude_session_key"]:
        log.error("[CONFIG] CLAUDE_SESSION_KEY not set!")
        log.error("[CONFIG] Get from Claude.ai: DevTools -> Application -> Cookies -> sessionKey")
        sys.exit(1)

    interval = CONFIG["sync_interval"]

    if interval <= 0:
        log.info("[MODE] Running in one-shot mode")
        await run_sync()
    else:
        log.info(f"[MODE] Running in continuous mode, interval: {interval}s")
        while True:
            try:
                await run_sync()
            except Exception as e:
                log.exception(f"[SYNC] Sync failed with exception: {e}")
            log.info(f"[MODE] Sleeping {interval}s until next sync...")
            await asyncio.sleep(interval)


def main():
    """Main entry point."""
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
