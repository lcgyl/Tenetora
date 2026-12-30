import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { dirname, join, resolve } from "node:path"

const TENETORA_MARKER = "tenetora-go-opencode-runtime-adapter-v1"
const TENETORA_VERSION = __TENETORA_VERSION_JSON__
const DEFAULT_HOOK_TIMEOUT_MS = 25000
const MAX_HOOK_OUTPUT_BYTES = 256 * 1024
const TENETORA_ROOT = __TENETORA_HOME_JSON__
const TENETORA_EXECUTABLE = __TENETORA_COMMAND_JSON__
const TENETORA_RUNTIME_MANIFEST_SHA256 = __TENETORA_MANIFEST_JSON__
const TENETORA_RUNTIME_SOURCE_SHA256 = __TENETORA_SOURCE_JSON__

function hookInvocation(mode) {
  return { command: TENETORA_EXECUTABLE, args: ["hook", mode, "--platform", "opencode"] }
}

const MAX_HOOK_INPUT_BYTES = 1024 * 1024
const CLEANUP_GRACE_MS = 1000
const GROUP_CONFIRM_MS = 250

function delay(ms) { return new Promise((resolveDelay) => setTimeout(resolveDelay, ms)) }

function groupStatus(pid) {
  try { process.kill(-pid, 0); return "present" }
  catch (error) {
    if (error?.code === "ESRCH") return "absent"
    if (error?.code === "EPERM") return "unknown"
    return "error"
  }
}

async function confirmGroupGone(pid) {
  const deadline = Date.now() + GROUP_CONFIRM_MS
  do {
    const state = groupStatus(pid)
    if (state === "absent") return true
    if (state === "error") return false
    await delay(5)
  } while (Date.now() < deadline)
  return false
}

function signalOwnedGroup(pid, signal) {
  // Permission unknown is not permission to signal a different group.
  const state = groupStatus(pid)
  if (state === "absent") return true
  if (state !== "present") return false
  try { process.kill(-pid, signal); return true }
  catch (error) { return error?.code === "ESRCH" }
}

async function stopWindowsTree(pid) {
  // Node cannot send a cooperative SIGTERM on Windows. A tree-targeted native
  // OS command is used only for this still-owned child; native Windows testing
  // remains separate from pure argv rendering.
  return new Promise((resolveStop) => {
    let killer
    try { killer = spawn("taskkill.exe", ["/pid", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore", shell: false }) }
    catch { resolveStop(false); return }
    const timer = setTimeout(() => { try { killer.kill() } catch {} ; resolveStop(false) }, GROUP_CONFIRM_MS)
    killer.on("error", () => { clearTimeout(timer); resolveStop(false) })
    killer.on("close", (code) => { clearTimeout(timer); resolveStop(code === 0) })
  })
}

function encodePayload(payload) {
  let stringBytes = 0
  let nodes = 0
  const raw = JSON.stringify(payload, (_key, value) => {
    if (++nodes > 65536) throw new Error("input-too-large")
    if (typeof value === "string") {
      stringBytes += Buffer.byteLength(value, "utf8")
      if (stringBytes > MAX_HOOK_INPUT_BYTES) throw new Error("input-too-large")
    }
    return value
  })
  if (typeof raw !== "string" || Buffer.byteLength(raw, "utf8") > MAX_HOOK_INPUT_BYTES) throw new Error("input-too-large")
  return raw
}

function validResponse(mode, value) {
  const names = { "session-start": "SessionStart", "pre-tool-commit": "PreToolUse" }
  if (!value || typeof value !== "object" || Array.isArray(value) || !names[mode]) return false
  if (Object.keys(value).some((key) => !["hookSpecificOutput", "decision", "reason", "systemMessage"].includes(key))) return false
  for (const key of ["decision", "reason", "systemMessage"]) if (key in value && typeof value[key] !== "string") return false
  if (value.decision && (mode !== "pre-tool-commit" || value.decision !== "block" || !value.reason?.trim())) return false
  if (!value.decision && value.reason) return false
  if ("hookSpecificOutput" in value) {
    const specific = value.hookSpecificOutput
    if (!specific || typeof specific !== "object" || Array.isArray(specific) || specific.hookEventName !== names[mode]) return false
    if (Object.keys(specific).some((key) => !["hookEventName", "additionalContext", "permissionDecision", "permissionDecisionReason"].includes(key))) return false
    for (const key of ["additionalContext", "permissionDecision", "permissionDecisionReason"]) if (key in specific && typeof specific[key] !== "string") return false
    if (specific.permissionDecision && (mode !== "pre-tool-commit" || specific.permissionDecision !== "deny" || !specific.permissionDecisionReason?.trim())) return false
    if (!specific.permissionDecision && specific.permissionDecisionReason) return false
  }
  return true
}

function runHook(mode, payload, cwd, signal, metadata = false, owner) {
  if (owner?.disposed || signal?.aborted) return Promise.resolve({ ok: false, payload: {}, reason: "cancelled", cleanupConfirmed: true })
  let input
  try { input = metadata ? "" : encodePayload(payload) }
  catch { return Promise.resolve({ ok: false, payload: {}, reason: "input-too-large", cleanupConfirmed: true }) }
  const invocation = metadata
    ? { command: TENETORA_EXECUTABLE, args: ["local-env", "--list", "--path", cwd, "--json"] }
    : hookInvocation(mode)
  return new Promise((resolveHook) => {
    let child
    try {
      child = spawn(invocation.command, invocation.args, {
        cwd,
        env: { ...process.env, TENETORA_HOOK_PLATFORM: "opencode", TENETORA_PLUGIN_ROOT: TENETORA_ROOT },
        stdio: ["pipe", "pipe", "pipe"], shell: false,
        detached: process.platform !== "win32", windowsHide: true,
      })
    } catch {
      resolveHook({ ok: false, payload: {}, reason: "spawn-error", cleanupConfirmed: true })
      return
    }
    const chunks = []
    let stdoutBytes = 0
    let closed = false
    let exitStatus = null
    let spawnFailed = false
    let failure = ""
    let settled = false
    let finishing = false
    let forceTimer
    let finalTimer
    let executionTimer
    let windowsStopPromise
    let doneResolve
    const done = new Promise((resolveDone) => { doneResolve = resolveDone })
    const finish = (value) => {
      if (settled) return
      settled = true
      clearTimeout(executionTimer); clearTimeout(forceTimer); clearTimeout(finalTimer)
      signal?.removeEventListener?.("abort", aborted)
      owner?.active.delete(stop)
      doneResolve(value)
      resolveHook(value)
    }
    const finalize = async () => {
      if (settled || finishing || !closed) return
      finishing = true
      let cleanupConfirmed = true
      if (process.platform === "win32" && windowsStopPromise) cleanupConfirmed = await windowsStopPromise
      if (!spawnFailed && process.platform !== "win32") {
        if (groupStatus(child.pid) !== "absent") {
          if (!failure) failure = "background-child"
          signalOwnedGroup(child.pid, "SIGKILL")
          cleanupConfirmed = await confirmGroupGone(child.pid)
        }
      }
      if (failure || spawnFailed || exitStatus !== 0) {
        finish({ ok: false, payload: {}, reason: failure || (spawnFailed ? "spawn-error" : "exit"), cleanupConfirmed })
        return
      }
      try {
        const raw = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, stdoutBytes))
        const value = raw.trim() ? JSON.parse(raw) : {}
        if (metadata ? !value || typeof value !== "object" || Array.isArray(value) : !validResponse(mode, value)) throw new Error("invalid-envelope")
        finish({ ok: true, payload: value, cleanupConfirmed })
      } catch { finish({ ok: false, payload: {}, reason: "invalid-json", cleanupConfirmed }) }
    }
    const stop = (reason = "cancelled") => {
      if (settled || failure) return
      failure = reason
      clearTimeout(executionTimer)
      if (!child.pid) { spawnFailed = true; closed = true; void finalize(); return }
      if (process.platform === "win32") {
        windowsStopPromise = stopWindowsTree(child.pid)
        void windowsStopPromise.then((confirmed) => {
          if (!closed) { try { child.kill() } catch {} }
          if (!confirmed) finish({ ok: false, payload: {}, reason, cleanupConfirmed: false })
          else if (closed) void finalize()
        })
      } else {
        // Cooperative termination lets the verified Go CLI cancel its own
        // nested process owners before this outer group is forcibly reaped.
        signalOwnedGroup(child.pid, "SIGTERM")
      }
      forceTimer = setTimeout(() => {
        if (settled) return
        if (process.platform === "win32") { try { child.kill() } catch {} }
        else signalOwnedGroup(child.pid, "SIGKILL")
        finalTimer = setTimeout(() => {
          if (!settled) finish({ ok: false, payload: {}, reason, cleanupConfirmed: false })
        }, GROUP_CONFIRM_MS)
      }, CLEANUP_GRACE_MS)
      if (closed) void finalize()
    }
    const aborted = () => stop("cancelled")
    stop.done = done
    owner?.active.add(stop)
    executionTimer = setTimeout(() => stop("timeout"), hookTimeoutMs())
    signal?.addEventListener?.("abort", aborted, { once: true })
    if (signal?.aborted) stop("cancelled")
    child.stdout.on("data", (chunk) => {
      if (settled || failure) return
      stdoutBytes += chunk.length
      if (stdoutBytes > MAX_HOOK_OUTPUT_BYTES) { stop("output-too-large"); return }
      chunks.push(Buffer.from(chunk))
    })
    // Native diagnostics can contain local details. Drain stderr without
    // copying it into the model's tool-block reason.
    child.stderr.on("data", () => {})
    child.stdin.on("error", () => stop("stdin-error"))
    child.on("error", () => { spawnFailed = true; closed = true; void finalize() })
    child.on("close", (status) => { closed = true; exitStatus = status; void finalize() })
    try { child.stdin.end(input) }
    catch { stop("stdin-error") }
  })
}

async function nativePayload(mode, payload, cwd, owner) {
  const result = await runHook(mode, payload, cwd, undefined, false, owner)
  return result.ok ? result.payload : { _tenetoraFailure: true, _tenetoraCleanupConfirmed: result.cleanupConfirmed }
}

function hookTimeoutMs() {
  const configured = Number.parseInt(process.env.TENETORA_OPENCODE_HOOK_TIMEOUT_MS || "", 10)
  return Number.isFinite(configured) ? Math.min(25000, Math.max(100, configured)) : DEFAULT_HOOK_TIMEOUT_MS
}

function shellTokens(command) {
  // Tokenize enough shell syntax to identify intent on a failed runtime path.
  // Quoted operators stay data; this never executes or authorizes a command.
  const tokens = []
  let word = "", quote = "", escaped = false, present = false, redirection = false
  const flush = () => { if (present) tokens.push(word); word = ""; present = false }
  for (const char of command) {
    if (escaped) { if (char !== "\n") word += char; present = true; escaped = false; continue }
    if (quote) {
      if (char === quote) quote = ""
      else if (char === "\\" && quote === '"') escaped = true
      else word += char
      continue
    }
    if (char === ">") redirection = true
    if (char === "\\") { escaped = true; present = true }
    else if (char === '"' || char === "'") { quote = char; present = true }
    else if (";&|\n".includes(char)) { flush(); tokens.push(null) }
    else if (/\s/.test(char)) flush()
    else { word += char; present = true }
  }
  if (quote || escaped) return { tokens: [], redirection, incomplete: true }
  flush()
  return { tokens, redirection, incomplete: false }
}

function gitWriteIntent(command) {
  const { tokens } = shellTokens(command)
  for (let index = 0; index < tokens.length; index += 1) {
    if (index && tokens[index - 1] !== null) continue
    let cursor = index
    while (typeof tokens[cursor] === "string" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[cursor])) cursor += 1
    const executable = typeof tokens[cursor] === "string" ? tokens[cursor].replaceAll("\\", "/").split("/").pop().toLowerCase() : ""
    if (!["git", "git.exe"].includes(executable)) continue
    cursor += 1
    while (typeof tokens[cursor] === "string") {
      const token = tokens[cursor]
      if (["-C", "-c", "--git-dir", "--work-tree"].includes(token)) { cursor += 2; continue }
      if (/^(?:-C.+|-c.+|--git-dir=|--work-tree=)/.test(token) || ["--no-pager", "--paginate", "--bare", "--no-optional-locks"].includes(token)) { cursor += 1; continue }
      if (["commit", "push"].includes(token)) return true
      break
    }
  }
  return false
}

function governedGitWrite(command, cwd) {
  // The native authority rejects compound writes and targets outside the
  // caller's governance context. Do not infer shell execution or a new cwd
  // while that authority is unavailable. Ungoverned callers remain silent.
  if (!gitWriteIntent(command)) return false
  for (let current = resolve(cwd); ; current = dirname(current)) {
    if (existsSync(join(current, ".tenetora"))) return true
    if (existsSync(join(current, ".git")) || dirname(current) === current) return false
  }
}

function governedRoot(cwd) {
  for (let current = resolve(cwd); ; current = dirname(current)) {
    if (existsSync(join(current, ".tenetora"))) return current
    if (existsSync(join(current, ".git")) || dirname(current) === current) return ""
  }
}

const FILE_MUTATORS = new Set(["write", "edit", "multiedit", "delete", "move", "apply_patch", "str_replace_editor"])
const SHELL_TOOLS = new Set(["bash", "sh", "shell", "terminal", "exec", "run", "powershell", "pwsh"])
const SHELL_MUTATORS = new Set(["rm", "rmdir", "mv", "del", "erase", "unlink", "truncate", "shred", "remove-item", "move-item", "clear-content"])

function mutationIntent(tool, command) {
  const name = String(tool || "").trim().toLowerCase()
  if (FILE_MUTATORS.has(name)) return true
  if (!SHELL_TOOLS.has(name) || typeof command !== "string") return false
  const { tokens, redirection } = shellTokens(command)
  if (redirection) return true
  for (let index = 0; index < tokens.length; index += 1) {
    if (index && tokens[index - 1] !== null) continue
    let cursor = index
    while (typeof tokens[cursor] === "string" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[cursor])) cursor += 1
    const executable = typeof tokens[cursor] === "string" ? tokens[cursor].replaceAll("\\", "/").split("/").pop().toLowerCase() : ""
    if (SHELL_MUTATORS.has(executable)) return true
  }
  return false
}

async function readLocalEnvPaths(root, owner) {
  // This public metadata command is independent of Hook cache configuration.
  // No retry of the failed hook, private wire read, or user-setting override.
  const result = await runHook("local-env-metadata", {}, root, undefined, true, owner)
  const payload = result.payload
  if (!result.ok || payload?.format !== "tenetora-go-local-environment-v1" || payload?.status !== "pass" || payload?.display_redacted === true || !Array.isArray(payload?.paths)) return null
  const paths = []
  for (const item of payload.paths) {
    if (typeof item !== "string" || !item.trim() || item !== item.trim()) return null
    const path = item.replaceAll("\\", "/")
    if (path.startsWith("/") || /^[A-Za-z]:/.test(path) || /[\x00-\x1f<>]/.test(path) || path.split("/").includes("..") || path === ".tenetora" || path.startsWith(".tenetora/")) return null
    paths.push(path)
  }
  return paths
}

function contextFrom(payload) {
  return payload?.hookSpecificOutput?.additionalContext || payload?.systemMessage || ""
}

function denialFrom(payload) {
  if (payload?.hookSpecificOutput?.permissionDecision === "deny") {
    return payload.hookSpecificOutput.permissionDecisionReason || "Blocked by Tenetora."
  }
  if (payload?.decision === "block") return payload.reason || "Blocked by Tenetora."
  return ""
}

function validGitResponse(payload) {
  if (payload?.decision === "block") return typeof payload.reason === "string" && !!payload.reason.trim()
  const specific = payload?.hookSpecificOutput
  return specific?.hookEventName === "PreToolUse" && (
    typeof specific.additionalContext === "string" && !!specific.additionalContext.trim() ||
    specific.permissionDecision === "deny"
  )
}

export const TenetoraPlugin = async ({ directory, worktree }) => {
  const owner = { disposed: false, active: new Set() }
  let disposal
  const sessionContexts = new Map()
  const root = worktree || directory
  async function sessionContext(sessionID, refresh = false) {
    if (owner.disposed) return ""
    const key = typeof sessionID === "string" && sessionID ? sessionID : ""
    if (!refresh && key && sessionContexts.has(key)) {
      const entry = sessionContexts.get(key)
      return entry.pending || entry.context
    }
    const entry = { context: "", pending: null }
    if (key) {
      sessionContexts.delete(key)
      if (sessionContexts.size >= 128) sessionContexts.delete(sessionContexts.keys().next().value)
      sessionContexts.set(key, entry)
    }
    const pending = (async () => {
      const payload = await nativePayload("session-start", { hook_event_name: "SessionStart", session_id: key, cwd: root }, root, owner)
      if (owner.disposed) return ""
      const context = contextFrom(payload)
      entry.pending = null
      if (payload._tenetoraFailure) {
        if (key && sessionContexts.get(key) === entry) sessionContexts.delete(key)
        return ""
      }
      entry.context = context
      return context
    })()
    entry.pending = pending
    return pending
  }
  return {
    dispose: () => {
      if (disposal) return disposal
      owner.disposed = true
      sessionContexts.clear()
      const pending = [...owner.active]
      for (const stop of pending) stop("disposed")
      disposal = Promise.all(pending.map((stop) => stop.done)).then((results) => {
        if (results.some((result) => result.cleanupConfirmed !== true)) throw new Error("Tenetora could not confirm cleanup of its disposed native calls.")
      })
      return disposal
    },
    "experimental.chat.system.transform": async (input, output) => {
      const sessionID = typeof input.sessionID === "string" ? input.sessionID : ""
      const context = await sessionContext(sessionID)
      // OpenCode reconstructs the system array on every model request. Cache
      // the Go result, not the fact that some previous array received it.
      if (!owner.disposed && context && !output.system.includes(context)) output.system.push(context)
    },
    "tool.execute.before": async (input, output) => {
      if (owner.disposed) throw new Error("Tenetora plugin is disposed; reopen the host session before running tools.")
      const command = output?.args?.command
      const fileMutation = FILE_MUTATORS.has(String(input.tool || "").trim().toLowerCase())
      if (typeof command !== "string" && !fileMutation) return
      const toolInput = { ...(output?.args || {}) }
      if (!("file_path" in toolInput) && typeof toolInput.filePath === "string") toolInput.file_path = toolInput.filePath
      const payload = await nativePayload(
        "pre-tool-commit",
        {
          hook_event_name: "PreToolUse",
          session_id: input.sessionID,
          tool_name: input.tool,
          tool_input: toolInput,
          cwd: root,
        },
        root, owner,
      )
      if (owner.disposed) throw new Error("Tenetora plugin is disposed; reopen the host session before running tools.")
      if (payload._tenetoraCleanupConfirmed === false || typeof command === "string" && governedGitWrite(command, root) && (payload._tenetoraFailure || !validGitResponse(payload))) {
        throw new Error("Tenetora Git guard is unavailable or returned invalid output; restore the managed runtime and retry.")
      }
      if (payload._tenetoraFailure && mutationIntent(input.tool, command)) {
        const governed = governedRoot(root)
        if (governed) {
          const registered = await readLocalEnvPaths(governed, owner)
          if (owner.disposed) throw new Error("Tenetora plugin is disposed; reopen the host session before running tools.")
          if (registered === null || registered.length > 0) {
            throw new Error(registered === null
              ? "Tenetora cannot verify registered local-environment metadata; restore the managed runtime before this mutation."
              : "Tenetora could not complete the native check for registered local-environment paths; restore the managed runtime before this mutation.")
          }
        }
      }
      const reason = denialFrom(payload)
      if (reason) throw new Error(reason)
    },
    "experimental.session.compacting": async (input, output) => {
      const context = await sessionContext(input.sessionID, true)
      if (!owner.disposed && context && !output.context.includes(context)) output.context.push(context)
    },
  }
}

void TENETORA_MARKER
void TENETORA_VERSION

void TENETORA_RUNTIME_MANIFEST_SHA256
void TENETORA_RUNTIME_SOURCE_SHA256
