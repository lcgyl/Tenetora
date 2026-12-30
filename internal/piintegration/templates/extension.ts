import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { resolve } from "node:path"

const TENETORA_MARKER = "tenetora-go-pi-runtime-adapter-v1"
const TENETORA_VERSION = __TENETORA_VERSION_JSON__
const TENETORA_ROOT = __TENETORA_HOME_JSON__
const TENETORA_EXECUTABLE = __TENETORA_COMMAND_JSON__
const TENETORA_RUNTIME_MANIFEST_SHA256 = __TENETORA_MANIFEST_JSON__
const TENETORA_RUNTIME_SOURCE_SHA256 = __TENETORA_SOURCE_JSON__
const DEFAULT_HOOK_TIMEOUT_MS = 2500
const MAX_HOOK_OUTPUT_BYTES = 256 * 1024
const OPAQUE_SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/

function hookInvocation(mode) {
  // The native executable is not a .cmd file. Use ordinary argv on every OS;
  // cmd.exe escaping and windowsVerbatimArguments would corrupt this contract.
  return { command: TENETORA_EXECUTABLE, args: ["hook", mode, "--platform", "pi"] }
}

function hookTimeoutMs() {
  const configured = Number.parseInt(process.env.TENETORA_PI_HOOK_TIMEOUT_MS || "", 10)
  if (!Number.isFinite(configured)) return DEFAULT_HOOK_TIMEOUT_MS
  return Math.min(Math.max(configured, 100), 10000)
}

const MAX_HOOK_INPUT_BYTES = 1024 * 1024
const CLEANUP_GRACE_MS = 1000
const GROUP_CONFIRM_MS = 250
const activeHooks = new Set()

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
  const names = { "session-start": "SessionStart", "user-prompt-submit": "UserPromptSubmit", "pre-tool-commit": "PreToolUse" }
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

function runHook(mode, payload, cwd, signal) {
  if (signal?.aborted) return Promise.resolve({ ok: false, payload: {}, reason: "cancelled", cleanupConfirmed: true })
  let input
  try { input = encodePayload(payload) }
  catch { return Promise.resolve({ ok: false, payload: {}, reason: "input-too-large", cleanupConfirmed: true }) }
  const invocation = hookInvocation(mode)
  return new Promise((resolveHook) => {
    let child
    try {
      child = spawn(invocation.command, invocation.args, {
        cwd,
        env: { ...process.env, TENETORA_HOOK_PLATFORM: "pi", TENETORA_PLUGIN_ROOT: TENETORA_ROOT },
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
      activeHooks.delete(stop)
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
        if (!validResponse(mode, value)) throw new Error("invalid-envelope")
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
    activeHooks.add(stop)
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

function contextFrom(payload) {
  const context = payload?.hookSpecificOutput?.additionalContext || payload?.systemMessage || ""
  return typeof context === "string" ? context : ""
}

function denialFrom(payload) {
  if (payload?.hookSpecificOutput?.permissionDecision === "deny") {
    return payload.hookSpecificOutput.permissionDecisionReason || "Blocked by Tenetora."
  }
  if (payload?.decision === "block") return payload.reason || "Blocked by Tenetora."
  return ""
}

function stableSessionId(value) {
  const text = typeof value === "string" ? value.trim() : ""
  if (!text) return ""
  if (OPAQUE_SESSION_ID.test(text)) return text
  return `pi-session-${createHash("sha256").update(text.replaceAll("\\", "/"), "utf8").digest("hex").slice(0, 32)}`
}

function sessionId(ctx) {
  try {
    const id = ctx?.sessionManager?.getSessionId?.()
    if (typeof id === "string" && id.trim()) return stableSessionId(id)
  } catch { /* fall back to the older SDK's opaque file-derived association */ }
  let sessionFile = ""
  try {
    sessionFile = ctx?.sessionManager?.getSessionFile?.() || ""
  } catch {
    sessionFile = ""
  }
  return stableSessionId(sessionFile || ctx?.sessionId || ctx?.sessionID)
}

function sessionContextKey(ctx, id, cwd) {
  if (id) return `id:${id}:cwd:${resolve(cwd)}`
  if (ctx?.sessionManager && (typeof ctx.sessionManager === "object" || typeof ctx.sessionManager === "function")) {
    return ctx.sessionManager
  }
  if (ctx && (typeof ctx === "object" || typeof ctx === "function")) return ctx
  return null
}

function workingDirectory(event, ctx) {
  return event?.cwd || ctx?.cwd || process.cwd()
}

function readOnlyTool(toolName) {
  return ["read", "grep", "find"].includes(String(toolName || "").trim().toLowerCase())
}

export default function TenetoraPiExtension(pi) {
  const sessionContexts = new Map()
  let contextEpoch = 0

  async function refreshSessionContext(ctx, cwd, signal = ctx?.signal) {
    const epoch = ++contextEpoch
    const id = sessionId(ctx)
    const key = sessionContextKey(ctx, id, cwd)
    if (key !== null) sessionContexts.delete(key)
    const result = await runHook(
      "session-start",
      { hook_event_name: "SessionStart", session_id: id, cwd },
      cwd, signal,
    )
    const context = contextFrom(result.payload)
    if (key !== null && epoch === contextEpoch && !signal?.aborted && result.ok && context) sessionContexts.set(key, context)
    return result
  }

  pi.on("session_start", async (_event, ctx) => {
    sessionContexts.clear()
    await refreshSessionContext(ctx, ctx?.cwd || process.cwd())
  })

  pi.on("before_agent_start", async (event, ctx) => {
    const cwd = workingDirectory(event, ctx)
    const id = sessionId(ctx)
    const key = sessionContextKey(ctx, id, cwd)
    if (key === null || !sessionContexts.has(key)) await refreshSessionContext(ctx, cwd)
    const promptResult = await runHook(
      "user-prompt-submit",
      {
        hook_event_name: "UserPromptSubmit",
        session_id: id,
        prompt: event?.prompt || "",
        cwd,
      },
      cwd, ctx?.signal,
    )
    if (ctx?.signal?.aborted) return undefined
    const context = [
      key === null ? "" : sessionContexts.get(key),
      contextFrom(promptResult.payload),
    ].filter(Boolean).join("\n\n")
    if (!context) return undefined
    return {
      systemPrompt: [event?.systemPrompt, context].filter(Boolean).join("\n\n"),
    }
  })

  pi.on("session_before_compact", async (event, ctx) => {
    // Keep Pi's own summary/history intact; inject refreshed context on the next prompt.
    await refreshSessionContext(ctx, ctx?.cwd || process.cwd(), event?.signal || ctx?.signal)
  })

  pi.on("session_shutdown", async () => {
    contextEpoch++
    const pending = Array.from(activeHooks)
    for (const stop of pending) stop("shutdown")
    await Promise.all(pending.map((stop) => stop.done))
    sessionContexts.clear()
  })

  pi.on("tool_call", async (event, ctx) => {
    const cwd = workingDirectory(event, ctx)
    const result = await runHook(
      "pre-tool-commit",
      {
        hook_event_name: "PreToolUse",
        session_id: sessionId(ctx),
        tool_name: event?.toolName,
        tool_input: event?.input || {},
        cwd,
      },
      cwd, ctx?.signal,
    )
    if (!result.ok && (!readOnlyTool(event?.toolName) || result.cleanupConfirmed === false)) {
      const suffix = result.reason === "timeout" ? " after timeout" : ""
      return {
        block: true,
        reason: `Tenetora hook unavailable${suffix}; tool execution is blocked until the managed runtime is restored.`,
      }
    }
    const reason = denialFrom(result.payload)
    if (reason) return { block: true, reason }
    return undefined
  })
}

void TENETORA_MARKER
void TENETORA_VERSION
void TENETORA_RUNTIME_MANIFEST_SHA256
void TENETORA_RUNTIME_SOURCE_SHA256
