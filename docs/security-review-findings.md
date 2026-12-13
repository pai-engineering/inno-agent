# Security review findings (injection / SSRF / path / secrets)

Scope: `apps/inno-agent/src/`, `scripts/`, `electron/`, Docker files.  
Threat model used (per request): **unauthenticated network attacker who can reach the HTTP port**, or **agent tools reachable via unauthenticated chat API**. Local-only single-user desktop use is out of scope except where Docker/default bind makes network exposure the default.

---

## Summary

| ID | Severity | Issue |
|----|----------|--------|
| F1 | Critical | Unauthenticated HTTP surface + all-interfaces bind / Docker publish |
| F2 | Critical | Unauthenticated Practice Lab PTY → host shell |
| F3 | High | Agent `parse_document` / `l2_archive` arbitrary local file read |
| F4 | High | Built-in `read` / bash `cat *` not workspace-bounded |
| F5 | High | SSRF via `POST /api/settings/providers/probe-models` |
| F6 | High | Provider / OCR / content-hub settings enable SSRF + secret exfil |
| F7 | High | Bundle content-hub tar extract has no path validation (tar slip) |
| F8 | Medium | OCR local path check is lexical-only (symlink escape) |
| F9 | Medium | MCP `command` transport writable without auth (RCE after enable/restart) |
| — | Info | L3 SQL, zip `..` checks, path-safety HTTP helpers, bridge token compare look sound |

No hardcoded production API keys/tokens found in source (examples/tests only). No `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED` / weak TLS minVersion in app code. No `eval` / `new Function` / `vm` sinks in `apps/inno-agent/src`. Settings merges are field-picked, not raw `Object.assign` of request bodies into config.

---

## F1 — Unauthenticated API + network exposure (Critical)

**Evidence**

```1597:1601:apps/inno-agent/src/server.ts
server.listen(port, () => {
	// Prewarm outside the request path; the HTTP server remains immediately usable.
	void warmWordPreviews(paths.dataDir).catch(() => logger.debug("Word preview engine not prewarmed"));
	console.log(`[inno-server] listening on http://localhost:${port}`);
```

```1:16:docker-compose.yml
services:
  inno-agent:
    build: .
    ports:
      - "3000:3000"
```

`listen(port)` without a host binds `0.0.0.0` in Node. Docker publishes `3000:3000`. Almost all `/api/*` routes have no auth; only the bridge ingress checks a bearer token (`channels/bridge/bridge-server.ts`).

**Attack path**

1. Attacker reaches host:3000 (LAN, mispublished Docker, cloud VM).
2. Calls any API: chat, settings, workspace files, terminal, skill upload, MCP config.

**Mitigations**

- None for HTTP API auth.
- Bridge path alone uses `timingSafeEqual` bearer check.
- Product assumption appears to be trusted-local; Docker/default bind break that assumption.

---

## F2 — Unauthenticated PTY / shell (Critical)

**Evidence**

```41:52:apps/inno-agent/src/server/routes/practice.ts
	if (method === "POST" && url === "/api/terminal/sessions") {
		const body = (await readBody(req)) as Record<string, unknown>;
		const sessionId = typeof body.sessionId === "string" ? body.sessionId.trim() : "";
		if (!sessionId) { json(res, 400, { error: "Missing sessionId" }); return true; }
		// ...
			const ts = terminalManager.create({ sessionId, workspaceId: requestedWs, cols, rows });
			json(res, 201, { id: ts.id, sessionId: ts.sessionId, workspaceId: ts.workspaceId, cwd: ts.cwd, status: "ready" });
```

```1442:1458:apps/inno-agent/src/server.ts
server.on("upgrade", (req, socket, head) => {
	// ...
	const m = /^\/api\/terminal\/sessions\/([^/?]+)\/ws$/.exec(url.split("?")[0]);
	// ...
	wss.handleUpgrade(req, socket, head, (ws) => {
		bindTerminalWs(ws, terminalId);
	});
});
```

```111:117:apps/inno-agent/src/terminal/local-pty-backend.ts
		const pty = spawn(shell, [], {
			name: "xterm-256color",
			cols: opts.cols,
			rows: opts.rows,
			cwd,
			env: env as { [key: string]: string },
		});
```

**Attack path**

1. `POST /api/terminal/sessions` with any `sessionId`.
2. WebSocket upgrade to `/api/terminal/sessions/<id>/ws`.
3. Send shell input → arbitrary commands as the server OS user.

**Mitigations**

- Requires knowing/creating a terminal id (returned in step 1).
- No auth, no origin check, no CSRF token on upgrade.

---

## F3 — `parse_document` / `l2_archive` arbitrary file read (High)

**Evidence**

```52:70:apps/inno-agent/src/agent/document-tools.ts
			const workspaceDir = ctx.cwd || process.env.INNO_WORKSPACE_DIR || process.cwd();
			const resolvedPath = isAbsolute(typed.filePath)
				? typed.filePath
				: resolve(workspaceDir, typed.filePath);

			// Check file existence before attempting parse
			reportProgress("正在检查文件", "checking");
			if (!existsSync(resolvedPath)) {
```

```132:142:apps/inno-agent/src/memory/l2/l2-tools.ts
			if (isFileType && params.filePath) {
				const workspaceDir = getActiveWorkspaceDir?.() || process.env.INNO_WORKSPACE_DIR || process.cwd();
				resolvedFilePath = isAbsolute(params.filePath)
					? params.filePath
					: resolve(workspaceDir, params.filePath);
				// ...
					parsed = await parseDocument(resolvedFilePath);
```

Workspace mutation guard only covers built-in `write`/`edit`:

```474:475:apps/inno-agent/src/agent/inno-extension.ts
		pi.on("tool_call", async (event) => {
			if (event.toolName !== "write" && event.toolName !== "edit") return undefined;
```

Permission default allows custom tools (`"*": "allow"` in `permission-system-config.ts`).

**Attack path**

1. Unauthenticated `POST /api/chat` or `/api/chat/stream`.
2. Prompt steers model to call `parse_document` / `l2_archive` with e.g. absolute `…/config/config.json`, `/etc/passwd`, or `../../../…`.
3. File contents returned in tool result / chat (and may be archived into L2).

**Mitigations**

- None in these tools (unlike `office_*`, which uses `resolveContainedPathAsync`).
- Permission plugin does not ask on these tools.

---

## F4 — Built-in `read` / bash read-allowlist not workspace-bounded (High)

**Evidence**

- `tool_call` guard: only `write`/`edit` (`inno-extension.ts:474-475`).
- Managed bash policy auto-allows `cat *`, `head *`, `tail *` (`permission-system-config.ts:91-93`).
- `external_directory: "allow"` (`permission-system-config.ts:136`).

**Attack path**

1. Unauthenticated chat.
2. Model uses built-in `read` or `bash` with `cat <path>` on config/secrets/host files.
3. Contents stream back over SSE.

**Mitigations**

- Hard denials for `*.env`, `~/.ssh/*`, `~/.aws/*`, `*.pem`, `*.key` on the `path` surface — **does not cover** `config.json`, session JSONL, or arbitrary host paths via `cat`.
- Optional `--sandbox` / `pi-sandbox` if enabled; not default for `npm run server` / Docker.

---

## F5 — Direct SSRF: model probe (High)

**Evidence**

```51:65:apps/inno-agent/src/agent/model-probe.ts
export async function probeProviderModels(input: ProbeModelsInput): Promise<ProbeModelsResult> {
	const baseUrl = input.baseUrl?.trim();
	if (!baseUrl) throw new Error("缺少 Base URL");
	if (!/^https?:\/\//i.test(baseUrl)) throw new Error("Base URL 必须以 http(s):// 开头");
	// ...
	const url = normalizeModelsUrl(baseUrl);
	// ...
		res = await fetch(url, {
			headers: buildHeaders(input.api, apiKey),
			signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
		});
```

Wired from unauthenticated `POST /api/settings/providers/probe-models` (`server/routes/settings.ts` ~309).

**Attack path**

1. `POST /api/settings/providers/probe-models` with `baseUrl=http://169.254.169.254/` or `http://127.0.0.1:<internal>/`.
2. Server fetches attacker-chosen URL (plus attacker-supplied API key as Bearer / x-api-key).

**Mitigations**

- Scheme limited to `http(s)`.
- 10s timeout, response treated as model list JSON (blind/partial SSRF; response body partially echoed via errors/ids).
- No blocklist for link-local, localhost, private ranges, or metadata IPs.

---

## F6 — Settings-driven SSRF / credential pivot (High)

**Evidence**

- `PUT/POST /api/settings/providers` accepts arbitrary `baseUrl` (`settings.ts` `parseProviderPayload`, ~206).
- `PUT /api/settings/ocr` accepts arbitrary `baseUrl` (~659).
- `PUT /api/settings/content-hub` accepts arbitrary bundle `baseUrl` (~731).
- OCR then `fetch(jsonUrl)` from provider response (`ocr-tools.ts:155-156`).
- Chat/completions then call the configured provider `baseUrl`.

**Attack path (provider)**

1. Register provider with `baseUrl` pointing at attacker or internal service.
2. Trigger chat → host sends prompts and **stored API keys** to that URL, or hits internal HTTP services.

**Attack path (OCR)**

1. Set OCR `baseUrl` to attacker-controlled fake OCR API.
2. Via chat, invoke `ocr_image`.
3. Fake API returns `resultUrl.jsonUrl` → internal URL; server fetches it (`fetchResult`).

**Mitigations**

- None for destination allowlisting.
- OCR URL mode also forwards `fileUrl` to the OCR vendor (second-party fetch), which is a different SSRF shape when using the real Baidu endpoint.

---

## F7 — Bundle tar extract without path validation (High)

**Evidence**

```101:120:apps/inno-agent/src/content-source/bundle-source.ts
	async downloadItem(category: ContentCategory, name: string, targetDir: string): Promise<void> {
		if (!isSafeItemName(name)) throw new Error(`Invalid item name: ${name}`);
		const url = `${this.base}/${category}/${encodeURIComponent(name)}.tar.gz`;
		const res = await fetch(url, { headers: this.headers() });
		// ...
			const result = spawnSync("tar", ["-xzf", tarPath, "-C", targetDir, "--strip-components=1"], { encoding: "utf-8" });
```

Contrast: zip upload path validates entries before extract (`server.ts` `validateZipEntries`, ~566-596). GitHub source skips `..` in blob paths (`github-source.ts:187`).

**Attack path**

1. `PUT /api/settings/content-hub` `{ "type":"bundle", "baseUrl":"http://attacker" }`.
2. Attacker serves `index.json` + malicious `skills/<id>.tar.gz` with `../` members.
3. `POST /api/skill-library/import` → `importSkillFromLibrary` → `downloadItem` extracts into temp dir **without entry validation**.
4. Tar slip can write outside `extractDir` (arbitrary file write as server user) before/while install copies into skills.

**Mitigations**

- `isSafeItemName` only on the item id, not archive members.
- No `--absolute-names` rejection / member walk / `safeJoin` after extract.
- Zip skill/workspace import **does** reject `..` / absolute entries (partial mitigation elsewhere).

---

## F8 — OCR local path: lexical only (Medium)

**Evidence**

```70:77:apps/inno-agent/src/agent/ocr-tools.ts
function resolveLocalPath(filePath: string, workspaceDir: string): string | null {
	const root = resolve(workspaceDir);
	const cleaned = isAbsolute(filePath) ? filePath : filePath.replace(/^\/+/, "");
	const resolved = resolve(root, cleaned);
	const rel = relative(root, resolved);
	if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
	return resolved;
}
```

Does not use `resolveContainedPath` / realpath (unlike HTTP `safeJoinReal` and `office-tools`).

**Attack path**

1. Via chat/bash (or prior write), plant symlink in workspace → host file.
2. Call `ocr_image` with that relative path.
3. `readFileSync` follows symlink; bytes uploaded to OCR API (data exfil) / processed.

**Mitigations**

- Absolute paths outside workspace rejected by `relative`/`..` check.
- Symlink-aware guards exist elsewhere but are not reused here.

---

## F9 — Unauthenticated MCP stdio `command` config (Medium)

**Evidence**

```190:208:apps/inno-agent/src/mcp/mcp-config-store.ts
export function validateServerEntry(name: string, entry: McpServerEntry): string | null {
	// ...
	if (entry.command !== undefined) {
		if (typeof entry.command !== "string" || !entry.command.trim()) return "command must be a non-empty string";
		if (entry.args !== undefined && (!Array.isArray(entry.args) || entry.args.some((a) => typeof a !== "string"))) {
			return "args must be an array of strings";
		}
```

`PUT /api/mcp/servers/:name` writes managed config with no auth (`settings.ts` ~596). Activation needs `mcp.enabled` + restart, also toggleable via API.

**Attack path**

1. Enable MCP + upsert server `{ "command":"…", "args":[…] }`.
2. After restart, adapter spawns attacker command.

**Mitigations**

- Not immediate RCE without restart/enable.
- Still durable persistence as the service user.
- Stronger than needed once F1 exists; listed because it is a clear command-injection-shaped sink.

---

## Areas reviewed and not reported as exploitable

### Path containment (HTTP)

`utils/path-safety.ts` + `server/file-helpers.ts` `safeJoinReal` are symlink-aware (realpath of existing ancestor, fail-closed on dangling links). Workspace/wiki/skill file routes generally use them. Wiki listing uses `listWikiPagePaths` then `join` (paths from enumerator, not raw query).

### Zip slip (skill / workspace import)

`validateZipEntries` rejects absolute / `..` / `\` entries before `unzip` (`server.ts:566-596`). `copyDirectoryContents` skips non-file/non-dir entries (symlink Dirents skipped). Residual risk: exotic zip features / Windows path forms — lower than F7.

### L3 SQLite

Parameterized statements; FTS query built via quoted tokens with `"` escaped (`memory/l3/sqlite-store.ts` `buildMatchExpression`, ~94-100). No string-concatenated SQL from user input found.

### Command injection in PowerShell zip helpers

Paths interpolated into PowerShell are server-generated temp paths with `'` escaped (`server.ts`, `workspaces.ts`). User filename is slugified for skill zip name, not spliced raw into the shell string as a free-form command.

### Hardcoded secrets / weak TLS / unsafe deserialize

- Secrets in tree: placeholders (`config.example.json` `replace-me`), test fixtures (`tvly-1234`), i18n placeholders — not live credentials.
- No `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED` in app source.
- Crypto use is mostly SHA-256 hashing / `randomBytes` / `timingSafeEqual` for bridge auth.
- YAML via `yaml` package for frontmatter (skills/wiki); not `js-yaml` `load` with custom types. Skill upload frontmatter uses a line parser, not full YAML exec.
- No prototype-pollutiony `Object.assign(config, body)`; provider/settings parsers pick known fields.

### Electron

`electron/main.js` spawns local server with fixed args; `open-with.js` uses `execFile` with fixed osascript — not HTTP-attacker-controlled in the same way as F1–F2 when the UI is local-only. If the spawned server is reachable on the LAN, F1–F9 still apply.

---

## Recommended fix priority (guidance only)

1. Bind `127.0.0.1` by default; require explicit `INNO_HOST=0.0.0.0` for LAN; document Docker auth/network posture.
2. Add authentication (or at least a shared secret / loopback-only mode) before exposing chat, terminal, settings, uploads.
3. Reuse `resolveContainedPath` / `resolveContainedPathAsync` in `parse_document`, `l2_archive`, and `ocr_image` local mode; extend `tool_call` guard to `read` (and consider document/OCR tools).
4. SSRF allowlist / private-IP block for probe, provider, OCR, content-hub fetches.
5. Mirror zip entry validation for bundle `tar` (list members, reject `..` / absolute / symlinks) or extract with a library that enforces containment.
