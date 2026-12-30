/** The Cordis adapter asks the verified native CLI; it never invokes a shell. */
/**
 * @typedef {object} CliResult
 * @property {number | null} status
 * @property {string} stdout
 * @property {string} stderr Private diagnostics are drained and never exposed.
 * @property {string | null} error
 * @property {boolean} timedOut
 * @property {Record<string, any> | null} json
 * @property {boolean} cleanupConfirmed
 */
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { delimiter, isAbsolute, join } from 'node:path'

export const TENETORA_MARKER = 'tenetora-go-dsh-runtime-adapter-v1'
export const TENETORA_VERSION = __TENETORA_VERSION_JSON__
export const TENETORA_NATIVE_ROOT = __TENETORA_ROOT_JSON__
export const TENETORA_NATIVE_EXECUTABLE = __TENETORA_EXECUTABLE_JSON__
export const TENETORA_MANIFEST_SHA256 = __TENETORA_MANIFEST_JSON__
export const TENETORA_SOURCE_SHA256 = __TENETORA_SOURCE_JSON__
const MAX_BYTES = 8 * 1024 * 1024
const MAX_INPUT_BYTES = 1024 * 1024
const GRACE_MS = 1000
const GROUP_CONFIRM_MS = 250
const active = new Set()
function delay(ms) { return new Promise((resolveDelay) => setTimeout(resolveDelay, ms)) }
function groupStatus(pid) {
  try { process.kill(-pid, 0); return 'present' }
  catch (error) { return error?.code === 'ESRCH' ? 'absent' : error?.code === 'EPERM' ? 'unknown' : 'error' }
}
function signalOwnedGroup(pid, signal) {
  const state = groupStatus(pid)
  if (state === 'absent') return true
  if (state !== 'present') return false
  try { process.kill(-pid, signal); return true }
  catch (error) { return error?.code === 'ESRCH' }
}
async function confirmGone(pid) {
  const deadline = Date.now() + GROUP_CONFIRM_MS
  do { const state = groupStatus(pid); if (state === 'absent') return true; if (state === 'error') return false; await delay(5) } while (Date.now() < deadline)
  return false
}
async function stopWindowsTree(pid) {
  return new Promise((resolveStop) => {
    let killer
    try { killer = spawn('taskkill.exe', ['/pid', String(pid), '/T', '/F'], { shell: false, windowsHide: true, stdio: 'ignore' }) }
    catch { resolveStop(false); return }
    const timer = setTimeout(() => { try { killer.kill() } catch {}; resolveStop(false) }, GROUP_CONFIRM_MS)
    killer.on('error', () => { clearTimeout(timer); resolveStop(false) })
    killer.on('close', (code) => { clearTimeout(timer); resolveStop(code === 0) })
  })
}
export function commandExists(command) {
  const value = String(command || '').trim()
  if (!value) return false
  if (isAbsolute(value) || value.includes('/') || value.includes('\\')) return existsSync(value)
  const suffixes = process.platform === 'win32' ? ['', '.exe'] : ['']
  return String(process.env.PATH || '').split(delimiter).filter(Boolean).some((directory) => suffixes.some((suffix) => existsSync(join(directory, value + suffix))))
}

function failure(reason, cleanupConfirmed = true, status = null) {
  return { status, stdout: '', stderr: '', error: reason, timedOut: reason === 'ETIMEDOUT', json: null, cleanupConfirmed }
}

/**
 * Direct native argv on every OS; caller config remains data, never shell.
 * @returns {Promise<CliResult>}
 */
export function runTenetora(settings, args, options = {}) {
  if (options.signal?.aborted) return Promise.resolve(failure('ECANCELLED'))
  const command = String(settings.cli || TENETORA_NATIVE_EXECUTABLE)
  if (!commandExists(command)) return Promise.resolve(failure('ENOENT'))
  const prefix = Array.isArray(settings.cliArgs) ? settings.cliArgs : []
  const argv = [...prefix, ...args]
  const input = options.input || ''
  if (typeof input !== 'string' || Buffer.byteLength(input, 'utf8') > MAX_INPUT_BYTES || argv.length > 4096 || argv.some((arg) => typeof arg !== 'string') || argv.reduce((sum, arg) => sum + Buffer.byteLength(arg, 'utf8'), 0) > MAX_INPUT_BYTES) return Promise.resolve(failure('EINPUTLIMIT'))
  return new Promise((resolveCall) => {
    let child
    try { child = spawn(command, argv, { cwd: options.cwd, env: { ...process.env, ...(settings.env || {}), TENETORA_HOME: TENETORA_NATIVE_ROOT }, stdio: ['pipe', 'pipe', 'pipe'], shell: false, detached: process.platform !== 'win32', windowsHide: true }) }
    catch { resolveCall(failure('ENOENT')); return }
    const chunks = []
    let bytes = 0
    let closed = false
    let status = null
    let failed = ''
    let spawnFailed = false
    let settled = false
    let finishing = false
    let forceTimer, finalTimer, executionTimer, windowsStop
    let resolveDone
    const done = new Promise((resolvePending) => { resolveDone = resolvePending })
    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(executionTimer); clearTimeout(forceTimer); clearTimeout(finalTimer)
      options.signal?.removeEventListener?.('abort', aborted)
      active.delete(stop); resolveDone(result); resolveCall(result)
    }
    const finalize = async () => {
      if (settled || finishing || !closed) return
      finishing = true
      let clean = true
      if (process.platform === 'win32' && windowsStop) clean = await windowsStop
      if (!spawnFailed && process.platform !== 'win32' && groupStatus(child.pid) !== 'absent') {
        if (!failed) failed = 'EBACKGROUND'
        signalOwnedGroup(child.pid, 'SIGKILL'); clean = await confirmGone(child.pid)
      }
      if (failed || spawnFailed) { finish(failure(failed || 'ENOENT', clean, status)); return }
      let stdout
      try { stdout = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes)) }
      catch { finish(failure('EUTF8', clean, status)); return }
      let value = null
      if (stdout.trim()) { try { value = JSON.parse(stdout) } catch {} }
      if (value !== null && (typeof value !== 'object' || Array.isArray(value))) { finish(failure('EPROTOCOL', clean, status)); return }
      finish({ status, stdout, stderr: '', error: null, timedOut: false, json: value, cleanupConfirmed: clean })
    }
    const stop = (reason = 'ECANCELLED') => {
      if (settled || failed) return
      failed = reason; clearTimeout(executionTimer)
      if (!child.pid) { spawnFailed = true; closed = true; void finalize(); return }
      if (process.platform === 'win32') {
        windowsStop = stopWindowsTree(child.pid)
        void windowsStop.then((confirmed) => { if (!confirmed) finish(failure(reason, false, status)); else if (closed) void finalize() })
      } else signalOwnedGroup(child.pid, 'SIGTERM')
      forceTimer = setTimeout(() => {
        if (settled) return
        if (process.platform === 'win32') { try { child.kill() } catch {} } else signalOwnedGroup(child.pid, 'SIGKILL')
        finalTimer = setTimeout(() => { if (!settled) finish(failure(reason, false, status)) }, GROUP_CONFIRM_MS)
      }, GRACE_MS)
      if (closed) void finalize()
    }
    const aborted = () => stop('ECANCELLED')
    stop.done = done; active.add(stop)
    const timeout = Math.min(Math.max(Number(settings.timeoutMs) || 20000, 1), 24 * 60 * 60 * 1000)
    executionTimer = setTimeout(() => stop('ETIMEDOUT'), timeout)
    options.signal?.addEventListener?.('abort', aborted, { once: true }); if (options.signal?.aborted) stop('ECANCELLED')
    child.stdout.on('data', (chunk) => { if (settled || failed) return; bytes += chunk.length; if (bytes > MAX_BYTES) { stop('EOUTPUTLIMIT'); return }; chunks.push(Buffer.from(chunk)) })
    // Private native diagnostics are drained, not copied into model feedback.
    child.stderr.on('data', () => {})
    child.stdin.on('error', () => stop('ESTDIN'))
    child.on('error', () => { spawnFailed = true; closed = true; void finalize() })
    child.on('close', (code) => { closed = true; status = code; void finalize() })
    try { child.stdin.end(input) } catch { stop('ESTDIN') }
  })
}

/** Dispose waits for every already-started native invocation and its cleanup. */
export async function stopTenetoraCalls() {
  const pending = Array.from(active)
  for (const stop of pending) stop('ESHUTDOWN')
  await Promise.all(pending.map((stop) => stop.done))
}

export function cliUnavailable(result) { return Boolean(result.error || result.timedOut || result.cleanupConfirmed === false) }

export function guardArguments(root, operation, extra = {}) {
  const args = ['guard', '--action', 'commit', '--operation', operation, '--path', root, '--git-path', root, '--json']
  if (operation === 'commit' && typeof extra.message === 'string' && extra.message.trim()) args.push('--commit-message', extra.message)
  if (extra.strictEvidence) args.push('--strict-evidence')
  return args
}

export function guardReason(payload, fallback) {
  const lines = []
  if (payload && Array.isArray(payload.checks)) {
    for (const check of payload.checks) {
      if (!check || typeof check !== 'object' || check.status !== 'fail') continue
      lines.push(`- ${typeof check.name === 'string' ? check.name : 'check'}${typeof check.code === 'string' ? ` (${check.code})` : ''}: ${typeof check.message === 'string' ? check.message : ''}`.trim())
    }
  }
  if (!lines.length) lines.push(String(fallback || '').trim().slice(-600) || 'the commit guard did not pass')
  return lines.join('\n')
}
