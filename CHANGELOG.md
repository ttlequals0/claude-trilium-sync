# Changelog

All notable changes to this project will be documented in this file.

## [1.8.0] - 2026-12-03

### Fixed
- Artifact sync silently stopped after 2026-09-19. claude.ai moved artifacts out
  of the conversation sandbox into a separate frame API, so wiggle/list-files
  returns 404 for current conversations. That failure was logged at DEBUG
  - Artifacts are now discovered through /api/frame/frames and /api/frame/<slug>
    (both need the X-Frame-CP header) and matched to a conversation by the
    artifact IDs in its tool blocks
  - Sandbox output files are still synced for older conversations
- Artifact listing and download failures are logged at WARNING; only the
  expected 404 for a conversation without a sandbox stays at DEBUG

### Added
- Link note per artifact under its conversation, labelled #claudeArtifactUrl,
  pointing at the artifact on claude.ai. Docs artifacts get the link only,
  since they are live documents with no files of their own
- File notes for artifacts that have their own files (HTML pages, designs),
  downloaded from the artifact content host and checked against the sha256
  the API reports
- One-time backfill: conversations synced by earlier versions are scanned for
  frame artifacts on the first cycle even if unchanged, tracked by frame_scan
  in the state file. A scan that fails is retried on the next cycle

### Changed
- sync_conversation() returns (note_id, frame_scan_completed)

### Security
- Dockerfile runs apk upgrade and removes pip once dependencies are installed.
  pip is unused at runtime and vendors an old setuptools. Trivy findings on
  the image go from 24 HIGH / 17 MEDIUM (stale base packages) to zero

## [1.7.0] - 2026-07-13

### Security
- Stop sending the Claude session key to FlareSolverr
  - FlareSolverr logs every incoming request body (including cookies) in plain
    text at INFO level, which exposed the session key in container logs and any
    centralized log store (confirmed in Loki)
  - API requests now go directly to claude.ai over HTTPS using curl_cffi with
    Chrome TLS impersonation, which passes Cloudflare's fingerprint checks
    without a browser (verified against the live API; plain httpx is blocked
    with a challenge page even with clearance cookies)
  - FlareSolverr is kept only as a fallback: if Cloudflare ever escalates to an
    interactive challenge, it is solved WITHOUT sending any cookies, and only
    the clearance cookies and User-Agent are reused
  - Users should rotate their Claude session key after upgrading, since prior
    versions leaked it into FlareSolverr logs
- Add SecretRedactor logging filter that scrubs the Trilium token, Claude
  session key, and Pushover credentials from all log output, including
  third-party loggers sharing the root handler

### Changed
- All Claude API requests use a shared curl_cffi AsyncSession with a cookie
  jar, so rotated Cloudflare cookies (Set-Cookie) persist across requests
- A 403 with a JSON body is now reported as an expired/invalid session key
  (triggers the Pushover session-expired notification); previously any 403 was
  ambiguously reported as "Cloudflare or auth issue"
- Removed _flaresolverr_request(), _get_cloudflare_cookies(), and
  _ensure_cloudflare_cookies(); replaced by _solve_cloudflare_challenge(),
  _direct_request(), and _is_challenge()
- Pin dependencies for reproducible builds: curl_cffi==0.15.0, httpx==0.28.1,
  trilium-py==1.3.9 (previously floating >= constraints; all used ETAPI
  methods verified compatible with trilium-py 1.3.9)
- Switch base image from python:3.12-slim to python:3.12-alpine and upgrade
  pip during build: Trivy scan goes from 5 CRITICAL / 40 HIGH (1.6.0 image)
  to zero MEDIUM/HIGH/CRITICAL findings (the Debian base shipped unfixed
  CVEs in perl-base, util-linux, ncurses, and gzip that alpine does not
  include at all)

## [1.6.0] - 2026-03-28

### Changed
- Rewrite artifact discovery to use wiggle/list-files endpoint instead of broken files_v2 field
- Artifacts now discovered by listing all conversation sandbox files and filtering
  for /mnt/user-data/outputs/ paths (Claude-generated content only)
- Artifact deduplication now uses file path instead of file_uuid

### Removed
- Remove all attachment sync code; user-uploaded files are no longer synced to Trilium
  - Removed: _sync_attachments(), _create_attachment_note(), _get_existing_attachment_notes()
  - Removed: get_attachment_content() from ClaudeAPI
- Remove dead antArtifact XML type mapping code (ARTIFACT_TYPE_EXTENSIONS, get_artifact_extension(), get_artifact_mime())
- Remove attachment data from content hash computation

### Added
- New list_conversation_files() method on ClaudeAPI using wiggle/list-files endpoint
- Supports both new path-based and legacy file_uuid-based artifact deduplication

## [1.5.1] - 2026-02-17

### Fixed
- Fix binary file downloads returning 325-byte HTML instead of actual file content
  - FlareSolverr cannot handle binary/octet-stream downloads (documented limitation since v2.0)
  - Artifact downloads now use direct httpx with Cloudflare clearance cookies extracted from prior FlareSolverr requests
  - User-Agent from FlareSolverr is captured and reused to satisfy Cloudflare validation
- Fix "Object of type bytes is not JSON serializable" when creating file-type notes in Trilium
  - trilium-py's `create_note()` sends JSON which cannot serialize bytes
  - New `_create_file_note()` helper uses two-step ETAPI approach: create note with placeholder, then PUT binary content
  - Fixes both attachment and artifact file-type note creation

## [1.5.0] - 2026-02-17

### Changed
- Rewrote artifact extraction to use `files_v2` field instead of parsing `<antArtifact>` XML tags
  - Claude API does not include artifact XML tags in message text, even with `rendering_mode=raw`
  - Artifacts (sandbox output files) are now discovered via the `files_v2` field on each message
  - Artifact files are downloaded via the wiggle endpoint (`/wiggle/download-file`)
  - Text-based artifacts (.py, .md, .html, etc.) are saved as code-type notes in Trilium
  - Binary artifacts are saved as file-type notes with proper MIME types
  - Artifacts are identified by `file_uuid` for deduplication (replaces XML `identifier`)
  - New label `claudeArtifactPath` stores the original sandbox path for reference

### Added
- `get_artifact_file()` method on `ClaudeAPI` for downloading files via wiggle endpoint
  - Tries FlareSolverr first, falls back to direct httpx request with session cookie
- `get_mime_from_filename()` helper to determine MIME type from file extension
- `is_text_file()` helper to distinguish text vs binary artifact files

### Removed
- `parse_artifacts()` function (no longer needed; artifacts are not in message text)
- `strip_artifact_tags()` function and its call in `_format_message_content()`
- `rendering_mode=raw` query parameter from `get_conversation()` endpoint
- Diagnostic logging added in v1.4.2 (no longer needed after root cause identified)

## [1.4.2] - 2026-02-17

### Fixed
- Add diagnostic logging to inspect message structure from Claude API
  - Logs all message keys to identify where artifact data is stored
  - Logs non-standard fields (content blocks, metadata) with type info
  - Logs all conversation response keys (previously truncated at 10)
  - Will reveal whether artifacts are in `content` blocks, a separate field, or elsewhere

## [1.4.1] - 2026-02-17

### Fixed
- Add `rendering_mode=raw` query parameter to `get_conversation()` API call
  - Claude API strips `<antArtifact>` XML tags from message text by default
  - Without `rendering_mode=raw`, artifact extraction found zero artifacts across all conversations
  - The raw rendering mode returns the original model output with artifact tags inline
- Add debug logging to confirm artifact tag presence in message text after fix

## [1.4.0] - 2026-02-17

### Added
- Artifact extraction and sync from Claude conversations
  - Parses `<antArtifact>` XML tags embedded in Claude's message text
  - Each artifact is saved as a code-type child note under the conversation
  - Artifacts preserve original content with proper MIME types and file extensions
  - Supports all artifact types: React (`.jsx`), HTML, Markdown, SVG, Mermaid, code in 40+ languages
  - Artifacts are labeled with `claudeArtifact`, `claudeArtifactId`, `claudeArtifactType`, and `claudeArtifactLanguage`
  - Existing artifacts are updated in-place on re-sync (matched by identifier)
  - Artifact XML tags are replaced with `[Artifact: title]` placeholders in the conversation HTML
  - New helper functions: `parse_artifacts()`, `strip_artifact_tags()`, `get_artifact_extension()`, `get_artifact_mime()`

## [1.3.0] - 2026-01-30

### Added
- Download actual file content for attachments from Claude API
  - Attachments with downloadable content are now stored as file-type notes in Trilium
  - Files preserve original binary content, not just metadata
  - Falls back to text notes with metadata when content cannot be downloaded
  - New `get_attachment_content()` method in ClaudeAPI for fetching file data

### Changed
- `sync_conversation()` and `_sync_attachments()` are now async methods
- Claude API client is kept open during sync to enable attachment downloads
- Logging now shows count of attachments downloaded with content

## [1.2.4] - 2026-01-30

### Fixed
- Fix duplicate notes created instead of updating existing ones
  - Changed `patch_note_content()` to `update_note_content()` for trilium-py compatibility
  - Updates to existing conversations now correctly modify the existing Trilium note

## [1.2.3] - 2026-01-19

### Fixed
- Remove empty code blocks left after filtering unsupported block text
  - Handles markdown code fences that become empty after text removal
  - Collapses multiple empty lines to prevent rendering artifacts

## [1.2.2] - 2026-01-19

### Fixed
- Empty grey boxes no longer appear after filtering unsupported blocks
  - Collapse consecutive empty lines left behind after filtering

## [1.2.1] - 2026-01-19

### Added
- Filter out "This block is not supported on your current device yet." placeholder text from messages
  - Removes grey placeholder boxes that appear for tool use blocks (web searches, artifacts, etc.)
  - Filtering applied before HTML conversion for clean output in Trilium notes
  - Hash computation also filters this text to avoid unnecessary re-syncs

## [1.1.0] - 2025-12-23

### Added
- Attachment support: Claude message attachments are now saved as child notes under the conversation
  - Each attachment creates a child note with extracted content (if available)
  - Attachments are labeled with `claudeAttachment` and `claudeAttachmentFileName` for easy identification
  - Duplicate attachments are skipped on sync updates

### Fixed
- Improved list formatting in markdown to HTML conversion
  - Blank lines between list items no longer break the list grouping
  - Ordered lists (1. 2. 3.) now properly render with `<ol>` tags instead of `<ul>`
  - Mixed list types are handled correctly
  - List items no longer get spurious `<br/>` tags added

## [1.0.1] - 2025-12-21

### Fixed
- Added `isInheritable=False` to all `create_attribute()` calls for explicit trilium-py API compatibility
- Added Trilium-side deduplication check to prevent duplicate notes when state file is lost
  - New `find_note_by_conversation_id()` method queries Trilium for existing notes by `claudeConversationId` label
  - If state file has no record but Trilium has the note, sync will update instead of creating duplicates

## [1.0.0] - 2025-12-19

### Added
- Initial release of Claude to Trilium Notes sync
- Automatic sync of Claude.ai conversations to Trilium Notes
- FlareSolverr integration for Cloudflare bypass (routes all requests through real Chrome browser)
- Session key authentication with Claude.ai API
- ETAPI integration with Trilium Notes
- Content hashing for incremental sync (only sync changed conversations)
- Parent note organization with labels
- Pushover notifications for session expiry and errors
- Docker support with persistent state volume
- Comprehensive verbose logging with tagged messages ([FLARESOLVERR], [CLAUDE API], [TRILIUM], [SYNC], [CONFIG])

### Features
- Retry logic with exponential backoff for transient API failures
- Atomic state file saves to prevent data corruption
- FlareSolverr URL auto-normalization (appends /v1 if missing)
- Improved organization selection (prefers non-Individual orgs)
- Markdown to HTML conversion:
  - Code blocks with syntax highlighting
  - Inline code
  - Bold and italic text
  - Headers (h2, h3, h4)
  - Links
  - Unordered and ordered lists
- Clean message formatting with horizontal line separators
- Configurable sync interval (one-shot or continuous mode)
