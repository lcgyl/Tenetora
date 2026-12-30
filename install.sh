#!/usr/bin/env bash
# Native bootstrap. Domain installation and runtime publication stay in Go.
set -euo pipefail
umask 077

SOURCE_DIR="${TENETORA_SOURCE_DIR:-}"
ZIP_FILE="${TENETORA_ZIP_FILE:-}"
ZIP_URL="${TENETORA_ZIP_URL:-}"
ZIP_INPUT=0
INDEX_BASE="${TENETORA_RELEASE_INDEX_BASE:-}"
DEFAULT_RELEASE_INDEX_BASE="https://r2.lcgylfamily.cn/tenetora"
MIRROR_URL="${TENETORA_RELEASE_MIRROR:-}"
MANIFEST_URL="${TENETORA_RELEASE_MANIFEST_URL:-}"
RELEASE_ZIP_URL="${TENETORA_RELEASE_ZIP_URL:-}"
LEGACY_MANIFEST_URL="${TENETORA_MANIFEST_URL:-}"
DESCRIPTOR_FILE="${TENETORA_RELEASE_DESCRIPTOR_FILE:-}"
CHANNEL="${TENETORA_CHANNEL:-stable}"
CHANNEL_EXPLICIT=0
[[ -z "${TENETORA_CHANNEL:-}" ]] || CHANNEL_EXPLICIT=1
SOURCE_FLAGS=0
PREPARED_INPUT=0
NEED_HTTP=0
RELEASE_VERSION=""
ACQUIRE_STARTED=""
EXPECTED_MANIFEST_SHA="${TENETORA_SHA256:-}"
RUNTIME_HOME="${TENETORA_HOME:-${HOME:-}/.tenetora}"
PROJECT_PATH="${TENETORA_PATH:-$PWD}"
TOOLS="${TENETORA_TOOLS:-auto}"
SCOPE="${TENETORA_SCOPE:-global}"
MODE="${TENETORA_MODE:-auto}"
LANGUAGE="${TENETORA_LANG:-}"
LANGUAGE_EXPLICIT=0
DRY_RUN=0
RUNTIME_ONLY=0
INSTALL_CLI=1
USER_SHELL="${SHELL:-}"
FORCE=0
TAKEOVER_LEGACY=0
ALLOW_SKILLS_ONLY=0
REQUIRE_FULL=0
CODEX_HOOKS="${TENETORA_CODEX_HOOKS:-auto}"
ALLOW_TRACKED_CODEX_HOOKS=0
PRUNE_SHADOWED=0
NO_PRUNE_SHADOWED=0
PROGRESS="${TENETORA_PROGRESS:-auto}"
VERBOSE=0
SCOPE_ARGS=0
TEMP_ROOT=""
TEMP_ID=""
ZIP_ROOT=""
ZIP_ID=""
CHILD_PID=""
HOST_OS=""
HASH_TOOL=""

text() { if [[ "$LANGUAGE" == zh ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }
warn() { text "$1" "$2" >&2; }
fail() { warn "$1" "$2"; exit "${3:-2}"; }
developer_source_hint() {
  warn 'From the source checkout, run python3 scripts/package-go-candidate.py --go <Go-1.27.4 executable> --output <new-directory>. Pass the output and its manifest_sha256 to --source-dir and --sha256.' '请在源码目录运行 python3 scripts/package-go-candidate.py --go <Go-1.27.4 可执行文件> --output <新目录>，再用 --source-dir 和 --sha256 传入输出目录与 manifest_sha256。'
}
need_value() { [[ "$#" -ge 2 && -n "$2" && "$2" != -* ]] || fail "$1 requires a value." "$1 需要指定值。"; }
normalize_language() {
  case "$1" in
    ''|en|EN|en-US|en-us|English|english) LANGUAGE=en ;;
    zh|ZH|zh-CN|zh-cn|zh-Hans|zh-hans|Chinese|chinese|中文) LANGUAGE=zh ;;
    *) fail 'Unsupported language; use en or zh.' '不支持的语言；请使用 en 或 zh。' ;;
  esac
}
usage() {
  cat <<'HELP'
Tenetora native installer / Tenetora 原生安装器

Local prebuilt bundle / 本地预编译候选：
  bash install.sh --source-dir <bundle> --sha256 <manifest-sha256> \
    --tools <one-tool> [--global|--in-project] [--home <runtime-home>] [--lang zh]

  --source-dir <dir>       Prebuilt native bundle, not an unbuilt source checkout
  --zip-file <file>        Native ZIP, mutually exclusive with other sources
  --zip-url <https-url>    Explicit HTTPS native ZIP; same manifest pin required
  --release-index-base <https-base>  Native3/9-field index layout (explicit base)
  --mirror-url <https-base>          Same native layout at an explicit mirror
  --manifest-url <https-url>        Native9-field descriptor, paired with --zip-url
  --release-descriptor-file <file>  Prepared descriptor, paired with --zip-file
  --channel stable|preview          New installation defaults stable; no shell fallback
  --sha256 <sha256>        Required manifest pin for raw input; optional extra pin for9-field sources
  --tools|-t <tool>        agents|codex|claude|cursor|opencode|pi|zcode|dsh
  --scope|-s <scope>       global|project|both
  --global|-g             Global scope
  --in-project|-i         Selected project scope
  --both|-b               Install both scopes through a supported machine plan
  --path|-p <project>     Selected project path
  --home <dir>            Native runtime home
  --mode|-m <mode>         copy|auto|symlink
  --dry-run               Plan only; runtime and installation surfaces unchanged
  --runtime-only          Install only the verified runtime, no host integration
  --no-cli                Skip user PATH exposure; native runtime is still required
  --shell <shell>         Select the shell profile for the Go PATH configurator
  --force|-f              Forward the request; never grants ownership
  --takeover-legacy       Explicitly migrate a verified historical Tenetora home
  --allow-skills-only     Accept the Go core's supported capability fallback
  --require-full          Require the supported full capability
  --codex-hooks <policy>  auto|native|project|off
  --allow-tracked-codex-hooks
  --prune-shadowed|--no-prune-shadowed
  --progress <mode>|--no-progress|--verbose
  --lang <en|zh>          Language

This migration slice accepts explicit local native bundles, native ZIP files or
explicit HTTPS native ZIP URLs. HTTPS needs curl >=7.20.2; ordinary TLS roots and
proxy environment apply. No insecure download fallback is provided.
--sha256 always pins manifest.json, not the ZIP. ZIP input requires installed
unzip and is checked by the same Go archive validator before target writes.
Index/mirror/pair sources freeze metadata and ZIP, then Go verifies those SAME
prepared files. No public default base or release version is selected. User PATH is managed by the installed Go
CLI. It never
runs a Python package, builds source, installs a toolchain, or removes an unknown
same-name command. A raw source checkout requires an explicit developer build.
本阶段接收明确的本地原生候选、原生 ZIP 或显式 HTTPS ZIP URL（三选一）；--sha256 固定 manifest.json 摘要，而非 ZIP 摘要。
HTTPS 需要 curl >=7.20.2；使用标准证书和环境代理，不提供不安全下载回退。
ZIP 需要已安装的 unzip，并由同一 Go 校验器在写入目标前完成校验；索引/镜像/成对描述符均冻结为同一份本地元数据和 ZIP，再由 Go 完整校验。未选择公开默认基址或发布版本。用户 PATH 由已安装的 Go CLI 管理。
不会运行 Python 包、隐式构建源码、安装工具链或删除未知同名命令。
HELP
}

# A CLI source family is complete on its own; never fill a missing partner
# from old or differently named environment configuration.
begin_source_flags() {
  if [[ "$SOURCE_FLAGS" == 0 ]]; then
    SOURCE_DIR=""; ZIP_FILE=""; ZIP_URL=""; INDEX_BASE=""; MIRROR_URL=""
    MANIFEST_URL=""; RELEASE_ZIP_URL=""; LEGACY_MANIFEST_URL=""; DESCRIPTOR_FILE=""
    SOURCE_FLAGS=1
  fi
}
while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --source-dir) need_value "$@"; begin_source_flags; SOURCE_DIR="$2"; shift 2 ;;
    --zip-file) need_value "$@"; begin_source_flags; ZIP_FILE="$2"; shift 2 ;;
    --zip-url) need_value "$@"; begin_source_flags; ZIP_URL="$2"; shift 2 ;;
    --release-index-base) need_value "$@"; begin_source_flags; INDEX_BASE="$2"; shift 2 ;;
    --mirror-url) need_value "$@"; begin_source_flags; MIRROR_URL="$2"; shift 2 ;;
    --manifest-url) need_value "$@"; begin_source_flags; MANIFEST_URL="$2"; shift 2 ;;
    --release-descriptor-file) need_value "$@"; begin_source_flags; DESCRIPTOR_FILE="$2"; shift 2 ;;
    --channel) need_value "$@"; CHANNEL="$2"; CHANNEL_EXPLICIT=1; shift 2 ;;
    --sha256) need_value "$@"; EXPECTED_MANIFEST_SHA="$2"; shift 2 ;;
    --home) need_value "$@"; RUNTIME_HOME="$2"; shift 2 ;;
    --path|-p) need_value "$@"; PROJECT_PATH="$2"; shift 2 ;;
    --tools|-t) need_value "$@"; TOOLS="$2"; shift 2 ;;
    --scope|-s) need_value "$@"; SCOPE="$2"; SCOPE_ARGS=$((SCOPE_ARGS+1)); shift 2 ;;
    --global|-g) SCOPE=global; SCOPE_ARGS=$((SCOPE_ARGS+1)); shift ;;
    --in-project|-i) SCOPE=project; SCOPE_ARGS=$((SCOPE_ARGS+1)); shift ;;
    --both|-b) SCOPE=both; SCOPE_ARGS=$((SCOPE_ARGS+1)); shift ;;
    --mode|-m) need_value "$@"; MODE="$2"; shift 2 ;;
    --lang) need_value "$@"; LANGUAGE="$2"; LANGUAGE_EXPLICIT=1; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --runtime-only) RUNTIME_ONLY=1; shift ;;
    --no-cli) INSTALL_CLI=0; shift ;;
    --shell) need_value "$@"; USER_SHELL="$2"; shift 2 ;;
    --force|-f) FORCE=1; shift ;;
    --takeover-legacy) TAKEOVER_LEGACY=1; shift ;;
    --allow-skills-only) ALLOW_SKILLS_ONLY=1; shift ;;
    --require-full) REQUIRE_FULL=1; shift ;;
    --codex-hooks) need_value "$@"; CODEX_HOOKS="$2"; shift 2 ;;
    --allow-tracked-codex-hooks) ALLOW_TRACKED_CODEX_HOOKS=1; shift ;;
    --prune-shadowed) PRUNE_SHADOWED=1; shift ;;
    --no-prune-shadowed) NO_PRUNE_SHADOWED=1; shift ;;
    --progress) need_value "$@"; PROGRESS="$2"; shift 2 ;;
    --no-progress) PROGRESS=never; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --url|--source-url|--source-zip-url)
      fail "$1 is not connected to native acquisition yet; use an explicit verified --source-dir bundle. No Python/source fallback was run." "$1 尚未接入原生获取；请使用明确且已校验的 --source-dir 候选。未运行 Python 或源码回退。" ;;
    *) fail "Unknown argument: $1" "未知参数：$1" ;;
  esac
done
normalize_language "$LANGUAGE"
if [[ "$SOURCE_FLAGS" == 0 ]]; then
  if [[ -n "$LEGACY_MANIFEST_URL" ]]; then
    [[ -z "$MANIFEST_URL" && -z "$RELEASE_ZIP_URL" && -n "$ZIP_URL" ]] || fail 'Native descriptor URL environment families are incomplete or conflicting; no partner is borrowed.' '原生描述符 URL 环境组不完整或冲突；不会借用其他组的伙伴。'
    MANIFEST_URL="$LEGACY_MANIFEST_URL"
  elif [[ -n "$MANIFEST_URL" || -n "$RELEASE_ZIP_URL" ]]; then
    [[ -n "$MANIFEST_URL" && -n "$RELEASE_ZIP_URL" && -z "$ZIP_URL" ]] || fail 'Release manifest and ZIP environment URLs must form one complete family.' '发布清单与 ZIP 环境地址必须构成完整的同一组。'
    ZIP_URL="$RELEASE_ZIP_URL"
  fi
fi
case "$CHANNEL" in stable|preview) ;; *) fail 'Channel must be stable or preview.' '渠道必须为 stable 或 preview。' ;; esac
[[ "$SCOPE_ARGS" -le 1 ]] || fail 'Installation scope flags are mutually exclusive.' '安装范围参数互斥。'
case "$SCOPE" in global|project|both) ;; *) fail 'Scope must be global, project or both.' '范围必须为 global、project 或 both。' ;; esac
case "$MODE" in copy|auto|symlink) ;; *) fail 'Mode must be copy, auto or symlink.' '模式必须为 copy、auto 或 symlink。' ;; esac
case "$PROGRESS" in auto|always|never) ;; *) fail 'Invalid progress mode.' '进度模式无效。' ;; esac
case "$CODEX_HOOKS" in auto|native|project|off) ;; *) fail 'Invalid Codex hooks policy.' 'Codex hooks 策略无效。' ;; esac
[[ "$ALLOW_SKILLS_ONLY$REQUIRE_FULL" != 11 && "$PRUNE_SHADOWED$NO_PRUNE_SHADOWED" != 11 ]] || fail 'Conflicting installation flags.' '安装参数冲突。'
SOURCE_COUNT=0
SOURCE_KIND=""
[[ -z "$SOURCE_DIR" ]] || { SOURCE_COUNT=$((SOURCE_COUNT+1)); SOURCE_KIND=directory; }
[[ -z "$INDEX_BASE" ]] || { SOURCE_COUNT=$((SOURCE_COUNT+1)); SOURCE_KIND=index; }
[[ -z "$MIRROR_URL" ]] || { SOURCE_COUNT=$((SOURCE_COUNT+1)); SOURCE_KIND=mirror; }
if [[ -n "$DESCRIPTOR_FILE" || -n "$ZIP_FILE" ]]; then
  SOURCE_COUNT=$((SOURCE_COUNT+1)); SOURCE_KIND=zip-file
  if [[ -n "$DESCRIPTOR_FILE" ]]; then
    [[ -n "$ZIP_FILE" ]] || fail 'Prepared descriptor and ZIP files must be supplied together.' '已冻结的描述符与 ZIP 文件必须成对提供。'
    SOURCE_KIND=prepared
  fi
fi
if [[ -n "$MANIFEST_URL" || -n "$ZIP_URL" ]]; then
  SOURCE_COUNT=$((SOURCE_COUNT+1)); SOURCE_KIND=zip-url
  if [[ -n "$MANIFEST_URL" ]]; then
    [[ -n "$ZIP_URL" ]] || fail 'Descriptor and ZIP URLs must be supplied together in the CLI family.' '描述符与 ZIP URL 必须在同一命令行组中成对提供。'
    SOURCE_KIND=direct-pair
  fi
fi
if [[ "$SOURCE_COUNT" == 0 && -n "$DEFAULT_RELEASE_INDEX_BASE" ]]; then
  INDEX_BASE="$DEFAULT_RELEASE_INDEX_BASE"
  SOURCE_COUNT=1
  SOURCE_KIND=index
fi
[[ "$SOURCE_COUNT" == 1 ]] || fail 'Source families must be mutually exclusive and complete; CLI flags do not borrow environment partners.' '来源组互斥且必须完整；命令行来源不会借用环境伙伴。'
case "$SOURCE_KIND" in index|mirror|direct-pair|prepared) PREPARED_INPUT=1 ;; esac
case "$SOURCE_KIND" in index|mirror|direct-pair|zip-url) NEED_HTTP=1 ;; esac
[[ "$SOURCE_KIND" == directory ]] || ZIP_INPUT=1
[[ "$PREPARED_INPUT" == 1 || "$CHANNEL_EXPLICIT" == 0 ]] || fail 'Channel selection requires a native release descriptor source.' '渠道选择需要原生发布描述符来源。'
if [[ -n "$EXPECTED_MANIFEST_SHA" ]]; then
  [[ ${#EXPECTED_MANIFEST_SHA} == 64 && "$EXPECTED_MANIFEST_SHA" != *[!0-9a-f]* ]] || fail 'Independent manifest SHA256 must be lowercase hexadecimal.' '独立 manifest SHA256 必须为小写十六进制。'
else
  [[ "$PREPARED_INPUT" == 1 ]] || fail 'Raw native inputs require an independently supplied manifest SHA256.' '裸原生输入需要独立提供 manifest SHA256。'
fi
EXTRA_MANIFEST_SHA="$EXPECTED_MANIFEST_SHA"
[[ -n "$RUNTIME_HOME" && -n "${HOME:-}" ]] || fail 'An explicit runtime home and user HOME are required.' '必须具备明确的运行时目录与用户 HOME。'
[[ "$RUNTIME_HOME" != / && "$RUNTIME_HOME" != . && "$RUNTIME_HOME" != .. ]] || fail 'Unsafe runtime home.' '运行时目录不安全。'

case "$(uname -s)" in Darwin) HOST_OS=darwin ;; Linux) HOST_OS=linux ;; *) fail 'This installer supports POSIX Darwin/Linux native bundles only.' '本安装器仅支持 POSIX Darwin/Linux 原生候选。' ;; esac
case "$(uname -m)" in arm64|aarch64) HOST_ARCH=arm64 ;; x86_64|amd64) HOST_ARCH=amd64 ;; *) fail 'No supported native artifact for this CPU.' '此 CPU 没有受支持的原生产物。' ;; esac
for tool in awk dd chmod mktemp mkdir wc od tr stat rm sleep; do command -v "$tool" >/dev/null 2>&1 || fail "Required bootstrap utility missing: $tool" "缺少必要自举工具：$tool"; done
if command -v sha256sum >/dev/null 2>&1; then HASH_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then HASH_TOOL=shasum
else fail 'A SHA256 utility (sha256sum or shasum) is required.' '必须具备 SHA256 工具（sha256sum 或 shasum）。'; fi
if [[ "$ZIP_INPUT" == 1 ]]; then
  for tool in unzip head tail; do command -v "$tool" >/dev/null 2>&1 || fail "Native ZIP requires installed utility: $tool" "原生 ZIP 需要已安装的工具：$tool"; done
fi
if [[ "$NEED_HTTP" == 1 ]]; then
  command -v curl >/dev/null 2>&1 || fail 'HTTPS native ZIP requires installed curl.' 'HTTPS 原生 ZIP 需要已安装的 curl。'
  if ! curl -q --version | awk 'NR==1 {split($2,v,"."); ok=($1=="curl"&&$2~/^[0-9]+[.][0-9]+[.][0-9]+/&&(v[1]>7||(v[1]==7&&(v[2]>20||(v[2]==20&&v[3]>=2)))))} END {exit(!ok)}'; then
    fail 'HTTPS native ZIP requires curl >=7.20.2 for HTTPS-only protocol restrictions; no tool was installed.' 'HTTPS 原生 ZIP 需要 curl >=7.20.2 才能限制协议；未安装任何工具。'
  fi
fi
hash_file() { if [[ "$HASH_TOOL" == sha256sum ]]; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }
identity() { if [[ "$HOST_OS" == darwin ]]; then stat -f '%d:%i' "$1"; else stat -c '%d:%i' "$1"; fi; }
cleanup_scene() {
  local scene="$1" selected="$2" current
  if [[ -n "$scene" && -d "$scene" && ! -L "$scene" ]]; then
    current="$(identity "$scene" 2>/dev/null || true)"
    if [[ -n "$selected" && "$current" == "$selected" ]]; then rm -rf -- "$scene"
    else warn 'Bootstrap staging namespace changed; replacement preserved.' '自举暂存目录身份发生变化；替换对象已保留。'; fi
  fi
}
cleanup() {
  if [[ -n "$CHILD_PID" ]]; then warn 'Native child closure is unknown; all bootstrap staging retained.' '原生子进程关闭状态未知；全部自举暂存现场已保留。'; return; fi
  cleanup_scene "$TEMP_ROOT" "$TEMP_ID"
  cleanup_scene "$ZIP_ROOT" "$ZIP_ID"
}
reap_closed_child() {
  if ! kill -0 "$CHILD_PID" 2>/dev/null; then
    wait "$CHILD_PID" 2>/dev/null || true
    CHILD_PID=""
    return 0
  fi
  return 1
}
abort() {
  local status="$1" attempt
  trap '' INT TERM
  if [[ "$CHILD_PID" == starting ]]; then exit "$status"; fi
  if [[ -n "$CHILD_PID" ]]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    for ((attempt=0; attempt<20; attempt++)); do reap_closed_child && break; sleep 0.05; done
    if [[ -n "$CHILD_PID" ]]; then
      kill -KILL "$CHILD_PID" 2>/dev/null || true
      for ((attempt=0; attempt<20; attempt++)); do reap_closed_child && break; sleep 0.05; done
    fi
    # A live/unobservable process keeps CHILD_PID: EXIT must preserve BOTH scenes.
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'abort 130' INT
trap 'abort 143' TERM
run_native() {
  local status
  # Keep cleanup conservative if a signal lands between spawn and PID capture.
  CHILD_PID=starting
  "$@" &
  CHILD_PID=$!
  if wait "$CHILD_PID"; then status=0; else status=$?; fi
  CHILD_PID=""
  return "$status"
}

# Small classic footer/central-span gates bound unzip inventory allocation only.
# The trusted Go CLI remains the authoritative ZIP/local-header/CRC validator.
zip_resource_gate() {
  local raw="$1" total="$2" offset size count
  if ! tail -c 65557 "$raw" | od -An -v -tu1 | awk -v total="$total" '
function u16(i){return b[i]+256*b[i+1]}
function u32(i){return u16(i)+65536*u16(i+2)}
{for(i=1;i<=NF;i++) b[n++]=$i}
END {
  f=-1
  for(i=n-22;i>=0;i--) if(b[i]==80&&b[i+1]==75&&b[i+2]==5&&b[i+3]==6&&i+22+u16(i+20)==n){f=i;break}
  if(f<0) exit 2
  count=u16(f+10);size=u32(f+12);offset=u32(f+16);absolute=total-n+f
  if(count<2||count>3||u16(f+4)!=0||u16(f+6)!=0||u16(f+8)!=count||offset+size!=absolute||size>count*(46+65535*3)) exit 2
  printf "%.0f %.0f %.0f\n",offset,size,count
}' >"$ZIP_ROOT/footer"; then fail 'Native ZIP footer/inventory is invalid or unbounded.' '原生 ZIP 的尾记录/目录无效或超出边界。' 1; fi
  read -r offset size count <"$ZIP_ROOT/footer"
  if ! dd if="$raw" bs=1 skip="$offset" count="$size" 2>/dev/null | od -An -v -tu1 | awk -v count="$count" -v size="$size" '
function u16(i){return b[i]+256*b[i+1]}
{for(i=1;i<=NF;i++) b[n++]=$i}
END {
  if(n!=size) exit 2
  pos=0
  for(k=0;k<count;k++) {
    if(pos+46>n||b[pos]!=80||b[pos+1]!=75||b[pos+2]!=1||b[pos+3]!=2) exit 2
    pos+=46+u16(pos+28)+u16(pos+30)+u16(pos+32)
    if(pos>n) exit 2
  }
  if(pos!=n) exit 2
}'; then fail 'Native ZIP central inventory exceeds its bounded shape.' '原生 ZIP 的中央目录超出受限形态。' 1; fi
}

# Explicit URL policy is fail-closed before each request. Raw URLs must be
# printable ASCII; encode non-ASCII path bytes. curl resolves relative redirects.
validate_zip_url() {
  local LC_ALL=C
  local value="$1" rest authority host port="" lower
  [[ -n "$value" && ${#value} -le 4096 ]] || return 1
  case "$value" in *[!\!-\~]*|*'?'*|*'#'*) return 1 ;; esac
  case "$value" in [Hh][Tt][Tt][Pp][Ss]://*) ;; *) return 1 ;; esac
  rest="${value#*://}"; authority="${rest%%/*}"
  [[ -n "$authority" && "$authority" != *@* ]] || return 1
  case "$authority" in
    \[*\]*)
      host="${authority%%]*}]"; rest="${authority#*]}"
      [[ "$host" =~ ^\[[0-9A-Fa-f:.]+\]$ ]] || return 1
      case "$rest" in '') ;; :*) port="${rest#:}"; [[ -n "$port" ]] || return 1 ;; *) return 1 ;; esac
      ;;
    *)
      case "$authority" in *:*) host="${authority%:*}"; port="${authority##*:}"; [[ -n "$port" ]] || return 1 ;; *) host="$authority" ;; esac
      [[ "$host" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
      ;;
  esac
  if [[ -n "$port" ]]; then [[ "$port" != *[!0-9]* ]] && awk -v p="$port" 'BEGIN{exit(!(p+0>=1&&p+0<=65535))}' || return 1; fi
  lower="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in *%[01][0-9a-f]*|*%7f*|*%c2%[89][0-9a-f]*) return 1 ;; esac
  printf '%s' "$value" | awk 'BEGIN{ok=1}{for(i=1;i<=length($0);i++) if(substr($0,i,1)=="%") {if(substr($0,i+1,2)!~/^[0-9A-Fa-f][0-9A-Fa-f]$/){ok=0;break};i+=2}} END{exit(!ok)}'
}
# This async function lowers only its own soft per-file limit, then exec keeps
# curl on run_native's tracked PID. No untracked pipe can outlive cleanup.
curl_zip_child() {
  local soft maximum="${4:-67108864}" ceiling
  ceiling=$(((maximum+1023)/1024))
  set +o posix
  soft="$(LC_ALL=C ulimit -S -f)" || return 1
  if [[ "$soft" == unlimited || "$soft" -gt "$ceiling" ]]; then ulimit -S -f "$ceiling" || return 1; fi
  exec curl -q --silent --globoff --proto '=https' --proto-redir '=https' \
    --max-redirs 0 --connect-timeout 10 --max-time "$2" --max-filesize "$maximum" \
    --user-agent 'Tenetora-Upgrader/1' --output "$3" \
    --write-out '%{http_code}\n%{redirect_url}\n' --url "$1" 2>/dev/null
}
download_native_source() {
  local current="$1" output="$2" maximum="$3" started="${ACQUIRE_STARTED:-$SECONDS}" remaining status redirect hop=0
  while :; do
    validate_zip_url "$current" || fail 'ZIP URL or redirect must be an absolute HTTPS URL without credentials, query, fragment or controls; encode non-ASCII paths.' 'ZIP URL 或重定向必须是无凭证、查询、片段或控制字符的 HTTPS 绝对地址；非 ASCII 路径须编码。' 1
    current="https://${current#*://}"
    remaining=$((90-(SECONDS-started)))
    [[ "$remaining" -gt 0 ]] || fail 'HTTPS ZIP download timed out; no installation was applied.' 'HTTPS ZIP 下载超时；未应用安装。' 1
    if ! run_native curl_zip_child "$current" "$remaining" "$output" "$maximum" >"$ZIP_ROOT/transfer"; then
      fail 'HTTPS ZIP transfer failed (TLS, network, size or inherited resource limit); no installation was applied.' 'HTTPS ZIP 传输失败（证书、网络、大小或继承资源上限）；未应用安装。' 1
    fi
    [[ "$(wc -c <"$ZIP_ROOT/transfer" | tr -d '[:space:]')" -le 8192 && "$(wc -l <"$ZIP_ROOT/transfer" | tr -d '[:space:]')" == 2 ]] || fail 'HTTPS ZIP response metadata is invalid.' 'HTTPS ZIP 响应元数据无效。' 1
    { IFS= read -r status; IFS= read -r redirect; } <"$ZIP_ROOT/transfer"
    case "$status" in
      200) return 0 ;;
      301|302|303|307|308)
        [[ "$hop" -lt 4 && -n "$redirect" ]] || fail 'HTTPS ZIP redirect limit or target is invalid.' 'HTTPS ZIP 重定向次数或目标无效。' 1
        current="$redirect"; hop=$((hop+1)) ;;
      *) fail "HTTPS ZIP returned HTTP $status; only HTTP 200 is accepted." "HTTPS ZIP 返回 HTTP $status；仅接受 HTTP 200。" 1 ;;
    esac
  done
}

# Strict bounded flat3/flat9 bootstrap records; complete release authority and
# immutable-file fences remain the Go prepared-source verifier.
parse_release_record() {
  local input="$1" kind="$2" wanted_version="${3:-}"
  [[ "$(wc -c <"$input" | tr -d '[:space:]')" -le 4096 ]] || fail 'Release metadata exceeds4096 bytes.' '发布元数据超过4096字节。' 1
  if ! LC_ALL=C awk -v kind="$kind" -v channel="$CHANNEL" -v wanted="$wanted_version" -v host_os="$HOST_OS" -v host_arch="$HOST_ARCH" '
function bad(){failed=1;exit 2}
function ws(){while(pos<=length(data)&&substr(data,pos,1)~/[ \t\r\n]/)pos++}
function take(c){ws();if(substr(data,pos,1)!=c)bad();pos++}
function hex(c,n){n=index("0123456789abcdef",tolower(c));if(!n)bad();return n-1}
function string( out,c,code,k){
 take("\"");out=""
 while(pos<=length(data)){
  c=substr(data,pos++,1);if(c=="\"")return out
  if(c=="\\") {c=substr(data,pos++,1);if(c=="u"){code=0;for(k=0;k<4;k++)code=code*16+hex(substr(data,pos++,1));if(code<32||code>126)bad();c=sprintf("%c",code)}else if(c!="\""&&c!="\\"&&c!="/")bad()}
  if(c!~/^[ -~]$/)bad();out=out c;if(length(out)>512)bad()
 }
 bad()
}
function number( start,c,v){ws();start=pos;c=substr(data,pos,1);if(c!~/^[0-9]$/)bad();if(c=="0")pos++;else while(substr(data,pos,1)~/^[0-9]$/)pos++;v=substr(data,start,pos-start);if(length(v)>12)bad();return v+0}
function digest(v){return length(v)==64&&v!~/[^0-9a-f]/}
function version(v,base,seq){
 if(length(v)>150)return 0
 if(channel=="stable")return v~/^[0-9]+\.[0-9]+\.[0-9]+$/
 if(v!~/^[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$/)return 0
 seq=v;sub(/^.*-preview\./,"",seq);return seq!~/^0+$/
}
{data=data $0 "\n";if(length(data)>4097)bad()}
END{
 if(failed)exit 2
 pos=1;take("{");count=0;ws()
 while(substr(data,pos,1)!="}"){
  key=string();if(key in seen)bad();seen[key]=1;count++;take(":")
  if(key=="zip_size"&&kind=="descriptor")v[key]=number()
  else if(key=="format"||key=="channel"||key=="version"||(kind=="descriptor"&&(key=="os"||key=="arch"||key=="manifest_sha256"||key=="zip_sha256"||key=="zip_key")))v[key]=string()
  else bad()
  ws();if(substr(data,pos,1)=="}")break;take(",");ws();if(substr(data,pos,1)=="}")bad()
 }
 take("}");ws();if(pos<=length(data)||v["channel"]!=channel||!version(v["version"]))bad()
 if(kind=="channel"){
  if(count!=3||v["format"]!="tenetora-native-channel-v1")bad();print v["version"]
 }else{
  if(count!=9||v["format"]!="tenetora-native-release-v1"||(wanted!=""&&v["version"]!=wanted)||v["os"]!=host_os||v["arch"]!=host_arch||!digest(v["manifest_sha256"])||!digest(v["zip_sha256"])||v["zip_size"]<1||v["zip_size"]>67108864||v["zip_key"]!="tenetora-"v["version"]"-"host_os"-"host_arch".zip")bad()
  print v["version"];print v["manifest_sha256"];print v["zip_sha256"];printf "%.0f\n",v["zip_size"];print v["zip_key"]
 }
}' "$input" >"$ZIP_ROOT/record"; then fail 'Native release metadata shape, type or identity is invalid.' '原生发布元数据形态、类型或身份无效。' 1; fi
}
read_release_descriptor() {
  local wanted="${1:-}"
  parse_release_record "$ZIP_ROOT/descriptor.json" descriptor "$wanted"
  RELEASE_VERSION="$(awk 'NR==1{print;exit}' "$ZIP_ROOT/record")"
  DESCRIPTOR_PIN="$(awk 'NR==2{print;exit}' "$ZIP_ROOT/record")"
  DESCRIPTOR_ZIP_SHA="$(awk 'NR==3{print;exit}' "$ZIP_ROOT/record")"
  DESCRIPTOR_ZIP_SIZE="$(awk 'NR==4{print;exit}' "$ZIP_ROOT/record")"
  ZIP_KEY="$(awk 'NR==5{print;exit}' "$ZIP_ROOT/record")"
  [[ -z "$EXTRA_MANIFEST_SHA" || "$EXTRA_MANIFEST_SHA" == "$DESCRIPTOR_PIN" ]] || fail 'Release descriptor differs from the independent manifest pin.' '发布描述符与独立 manifest 摘要不一致。' 1
  EXPECTED_MANIFEST_SHA="$DESCRIPTOR_PIN"
}

if [[ -n "$SOURCE_DIR" ]]; then
case "$SOURCE_DIR" in
  '~') SOURCE_DIR="$HOME" ;;
  '~/'*) SOURCE_DIR="$HOME/${SOURCE_DIR#\~/}" ;;
esac
SOURCE_LOGICAL="$(CDPATH='' cd -L -- "$SOURCE_DIR" && pwd -L)" || fail 'Cannot resolve the source bundle.' '无法解析来源候选。'
[[ -d "$SOURCE_LOGICAL" && ! -L "$SOURCE_LOGICAL" ]] || fail 'Source must be an unredirected prebuilt bundle directory.' '来源必须是未重定向的预编译候选目录。'
SOURCE_DIR="$(CDPATH='' cd -P -- "$SOURCE_LOGICAL" && pwd -P)" || fail 'Cannot resolve the source bundle.' '无法解析来源候选。'
if [[ "$HOST_OS" == darwin ]]; then
  case "$SOURCE_LOGICAL" in
    /tmp|/tmp/*|/var|/var/*)
      [[ "$SOURCE_DIR" != "/private$SOURCE_LOGICAL" ]] || SOURCE_LOGICAL="$SOURCE_DIR"
      ;;
  esac
fi
[[ "$SOURCE_DIR" == "$SOURCE_LOGICAL" ]] || fail 'Source directory has a redirected ancestor.' '来源目录的上级路径包含重定向。'
if [[ ! -f "$SOURCE_DIR/manifest.json" || -L "$SOURCE_DIR/manifest.json" || ! -r "$SOURCE_DIR/manifest.json" || ! -d "$SOURCE_DIR/bin" || -L "$SOURCE_DIR/bin" || ! -f "$SOURCE_DIR/bin/tenetora" || -L "$SOURCE_DIR/bin/tenetora" || ! -r "$SOURCE_DIR/bin/tenetora" ]]; then
  [[ ! -f "$SOURCE_DIR/go.mod" || -L "$SOURCE_DIR/go.mod" ]] || developer_source_hint
  fail 'No local POSIX prebuilt bundle was found. An unbuilt source checkout/Python ZIP is not executable installation input; build an explicit native candidate first.' '未找到本地 POSIX 预编译候选。未构建源码/Python ZIP 不能作为可执行安装输入；请先显式构建原生候选。'
fi
for entry in "$SOURCE_DIR"/.[!.]* "$SOURCE_DIR"/..?* "$SOURCE_DIR"/*; do
  [[ -e "$entry" || -L "$entry" ]] || continue
  case "${entry##*/}" in manifest.json|bin) ;; *) fail 'Unexpected source bundle entry; all input preserved.' '来源候选包含未知条目；已保留全部输入。' ;; esac
done
for entry in "$SOURCE_DIR/bin"/.[!.]* "$SOURCE_DIR/bin"/..?* "$SOURCE_DIR/bin"/*; do
  [[ -e "$entry" || -L "$entry" ]] || continue
  [[ "${entry##*/}" == tenetora ]] || fail 'Unexpected native bin entry; all input preserved.' '原生 bin 包含未知条目；已保留全部输入。'
done
fi
if [[ "$ZIP_INPUT" == 1 ]]; then
  if [[ -n "$ZIP_FILE" ]]; then
    case "$ZIP_FILE" in '~') ZIP_FILE="$HOME" ;; '~/'*) ZIP_FILE="$HOME/${ZIP_FILE#\~/}" ;; esac
    case "$ZIP_FILE" in /*) ;; *) ZIP_FILE="$PWD/$ZIP_FILE" ;; esac
    [[ -f "$ZIP_FILE" && ! -L "$ZIP_FILE" && -r "$ZIP_FILE" ]] || fail 'ZIP source must be a readable, unredirected regular file.' 'ZIP 来源必须是可读且未重定向的普通文件。' 1
  fi
  ZIP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tenetora-bootstrap-zip.XXXXXXXX")"
  ZIP_ID="$(identity "$ZIP_ROOT")"
  chmod 700 "$ZIP_ROOT"
  ACQUIRE_STARTED="$SECONDS"
  case "$SOURCE_KIND" in
    index|mirror)
      RELEASE_BASE="$INDEX_BASE"; [[ "$SOURCE_KIND" != mirror ]] || RELEASE_BASE="$MIRROR_URL"
      validate_zip_url "$RELEASE_BASE" || fail 'Native index/mirror requires a safe explicit HTTPS base.' '原生索引/镜像需要安全且明确的 HTTPS 基址。' 1
      RELEASE_BASE="${RELEASE_BASE%/}"
      download_native_source "$RELEASE_BASE/$CHANNEL/latest.json" "$ZIP_ROOT/latest.json" 4096
      parse_release_record "$ZIP_ROOT/latest.json" channel
      IFS= read -r GLOBAL_VERSION <"$ZIP_ROOT/record"
      download_native_source "$RELEASE_BASE/$CHANNEL/$GLOBAL_VERSION/$HOST_OS-$HOST_ARCH.json" "$ZIP_ROOT/descriptor.json" 4096
      read_release_descriptor "$GLOBAL_VERSION"
      ZIP_URL="$RELEASE_BASE/$CHANNEL/$RELEASE_VERSION/$ZIP_KEY"
      ;;
    direct-pair)
      download_native_source "$MANIFEST_URL" "$ZIP_ROOT/descriptor.json" 4096
      read_release_descriptor
      ;;
    prepared)
      [[ -f "$DESCRIPTOR_FILE" && ! -L "$DESCRIPTOR_FILE" && -r "$DESCRIPTOR_FILE" ]] || fail 'Prepared descriptor must be a readable unredirected regular file.' '已冻结描述符必须为可读且未重定向的普通文件。' 1
      head -c 4097 "$DESCRIPTOR_FILE" >"$ZIP_ROOT/descriptor.json" || fail 'Cannot seal prepared descriptor.' '无法固定已准备描述符。' 1
      read_release_descriptor
      ;;
  esac
  if [[ -n "$ZIP_URL" ]]; then download_native_source "$ZIP_URL" "$ZIP_ROOT/source.zip" 67108864
  elif ! head -c 67108865 "$ZIP_FILE" >"$ZIP_ROOT/source.zip"; then fail 'Cannot seal the bounded native ZIP input.' '无法固定有界原生 ZIP 输入。' 1; fi
  ZIP_BYTES="$(wc -c <"$ZIP_ROOT/source.zip" | tr -d '[:space:]')"
  [[ "$ZIP_BYTES" -le 67108864 ]] || fail 'Native ZIP exceeds the 64 MiB input limit.' '原生 ZIP 超过 64 MiB 输入上限。' 1
  if [[ "$PREPARED_INPUT" == 1 ]]; then
    [[ "$ZIP_BYTES" == "$DESCRIPTOR_ZIP_SIZE" && "$(hash_file "$ZIP_ROOT/source.zip")" == "$DESCRIPTOR_ZIP_SHA" ]] || fail 'Release ZIP size/SHA256 does not match its frozen descriptor.' '发布 ZIP 大小/SHA256 与冻结描述符不一致。' 1
  fi
  zip_resource_gate "$ZIP_ROOT/source.zip" "$ZIP_BYTES"
fi
TEMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tenetora-bootstrap.XXXXXXXX")"
TEMP_ID="$(identity "$TEMP_ROOT")"
chmod 700 "$TEMP_ROOT"
mkdir "$TEMP_ROOT/bin"
if [[ "$ZIP_INPUT" == 1 ]]; then
  # Fixed inventory keys only: unzip never receives an extraction destination.
  if ! UNZIP= UNZIPOPT= unzip -p -P '' "$ZIP_ROOT/source.zip" manifest.json 2>/dev/null | head -c 1048577 >"$TEMP_ROOT/manifest.json"; then
    warn 'Choose a verified native ZIP. For an unbuilt source archive, unpack it first.' '请使用已校验的原生 ZIP。未构建的源码压缩包需先解压。'
    developer_source_hint
    fail 'Cannot read the bounded native ZIP manifest.' '无法读取有界原生 ZIP 清单。' 1
  fi
else
if ! dd if="$SOURCE_DIR/manifest.json" of="$TEMP_ROOT/manifest.json" bs=1048577 count=1 2>/dev/null; then fail 'Cannot read the local native manifest.' '无法读取本地原生 manifest。' 1; fi
fi
[[ "$(wc -c <"$TEMP_ROOT/manifest.json" | tr -d '[:space:]')" -le 1048576 ]] || fail 'Native manifest is too large.' '原生 manifest 过大。'
[[ "$(hash_file "$TEMP_ROOT/manifest.json")" == "$EXPECTED_MANIFEST_SHA" ]] || fail 'Native manifest SHA256 mismatch; nothing installed.' '原生 manifest SHA256 不匹配；未安装任何内容。' 1

# Bounded strict JSON/schema reader. No eval, interpreter, or candidate execution.
# All legal schema values are ASCII; escaped ASCII keys still share duplicate detection.
if ! awk '
function bad(message) { failed=1; print "Invalid native manifest: " message > "/dev/stderr"; exit 2 }
function ws() { while (substr(data,pos,1) ~ /[ \t\r\n]/ && pos<=length(data)) pos++ }
function take(c) { ws(); if(substr(data,pos,1)!=c) bad("unexpected JSON token"); pos++ }
function hex(c, n) { n=index("0123456789abcdef",tolower(c)); if(n==0) bad("invalid JSON escape"); return n-1 }
function string( out,c,code,k) {
  take("\""); out=""
  while(pos<=length(data)) {
    c=substr(data,pos++,1)
    if(c=="\"") return out
    if(c=="\\") {
      c=substr(data,pos++,1)
      if(c=="u") { code=0; for(k=0;k<4;k++) code=code*16+hex(substr(data,pos++,1)); if(code<32||code>126) bad("schema string is not printable ASCII"); c=sprintf("%c",code) }
      else if(c!="\""&&c!="\\"&&c!="/") bad("schema string escape is not allowed")
    }
    if(c ~ /[[:cntrl:]]/ || c !~ /^[ -~]$/) bad("schema string is not printable ASCII")
    out=out c; if(length(out)>512) bad("schema string exceeds bound")
  }
  bad("unclosed JSON string")
}
function number( start,v,c) {
  ws(); start=pos; c=substr(data,pos,1); if(c !~ /^[0-9]$/) bad("integer required")
  if(c=="0") pos++; else while(substr(data,pos,1) ~ /^[0-9]$/) pos++
  v=substr(data,start,pos-start); if(length(v)>12) bad("integer exceeds bound"); return v+0
}
function file_object( key,count) {
  take("{"); ws(); count=0
  while(substr(data,pos,1)!="}") {
    key=string(); if(key in file_seen) bad("duplicate file key"); file_seen[key]=1; count++; take(":")
    if(key=="sha256") binary_sha=string(); else if(key=="size") binary_size=number(); else if(key=="mode") binary_mode=number(); else bad("unknown file key")
    ws(); if(substr(data,pos,1)=="}") break; take(","); ws(); if(substr(data,pos,1)=="}") bad("trailing comma")
  }
  take("}"); if(count!=3) bad("incomplete file metadata")
}
function files( key) { take("{"); key=string(); if(key!="bin/tenetora") bad("wrong native binary path"); take(":"); file_object(); take("}") }
function digest(v) { return length(v)==64 && v !~ /[^0-9a-f]/ }
{ data=data $0 "\n"; if(length(data)>1048576) bad("manifest exceeds bound") }
END {
  if(failed) exit 2
  pos=1; take("{"); ws(); count=0
  while(substr(data,pos,1)!="}") {
    key=string(); if(key in seen) bad("duplicate root key"); seen[key]=1; count++; take(":")
    if(key=="format") format=string(); else if(key=="version") version=string(); else if(key=="os") os=string(); else if(key=="arch") arch=string(); else if(key=="source_sha256") source_sha=string(); else if(key=="platform_resource_sha256") platform_sha=string(); else if(key=="files") files(); else bad("unknown root key")
    ws(); if(substr(data,pos,1)=="}") break; take(","); ws(); if(substr(data,pos,1)=="}") bad("trailing comma")
  }
  take("}"); ws(); if(pos<=length(data)) bad("trailing JSON data")
  if(count!=7||format!="tenetora-native-runtime-v1"||version!~/^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/||length(version)>150) bad("unsupported native identity")
  if(os!="darwin"&&os!="linux"&&os!="windows") bad("unsupported OS")
  if(arch!="amd64"&&arch!="arm64") bad("unsupported architecture")
  if(!digest(source_sha)||!digest(platform_sha)||!digest(binary_sha)||binary_size<1||binary_size>67108864||binary_mode!=448) bad("invalid native file metadata")
  print os; print arch; print binary_sha; printf "%.0f\n",binary_size; print version
}' "$TEMP_ROOT/manifest.json" >"$TEMP_ROOT/identity"; then
  fail 'The pinned manifest does not satisfy the native bundle schema; no executable was run.' '已固定的 manifest 不符合原生候选格式；未运行任何可执行文件。' 1
fi
IFS= read -r BUNDLE_OS <"$TEMP_ROOT/identity"
BUNDLE_ARCH="$(awk 'NR==2 {print;exit}' "$TEMP_ROOT/identity")"
BINARY_SHA="$(awk 'NR==3 {print;exit}' "$TEMP_ROOT/identity")"
BINARY_SIZE="$(awk 'NR==4 {print;exit}' "$TEMP_ROOT/identity")"
if [[ "$PREPARED_INPUT" == 1 ]]; then
  BUNDLE_VERSION="$(awk 'NR==5 {print;exit}' "$TEMP_ROOT/identity")"
  [[ "$BUNDLE_VERSION" == "$RELEASE_VERSION" ]] || fail 'Inner manifest version differs from the release descriptor; no executable was run.' '内部清单版本与发布描述符不一致；未运行可执行文件。' 1
fi
[[ "$BUNDLE_OS" == "$HOST_OS" && "$BUNDLE_ARCH" == "$HOST_ARCH" ]] || fail 'Native bundle OS/CPU does not match this machine; no executable was run.' '原生候选的系统/CPU 与当前机器不匹配；未运行任何可执行文件。' 1
if [[ "$ZIP_INPUT" == 1 ]]; then
  if ! UNZIP= UNZIPOPT= unzip -p -P '' "$ZIP_ROOT/source.zip" bin/tenetora 2>/dev/null | head -c 67108865 >"$TEMP_ROOT/bin/tenetora"; then fail 'Cannot read the bounded native ZIP executable.' '无法读取有界原生 ZIP 可执行文件。' 1; fi
else
if ! dd if="$SOURCE_DIR/bin/tenetora" of="$TEMP_ROOT/bin/tenetora" bs=1048576 count=65 2>/dev/null; then fail 'Cannot read the local native executable.' '无法读取本地原生可执行文件。' 1; fi
fi
[[ "$(wc -c <"$TEMP_ROOT/bin/tenetora" | tr -d '[:space:]')" == "$BINARY_SIZE" && "$(hash_file "$TEMP_ROOT/bin/tenetora")" == "$BINARY_SHA" ]] || fail 'Native executable size/SHA256 mismatch; nothing installed.' '原生可执行文件大小/SHA256 不匹配；未安装任何内容。' 1
HEADER="$(od -An -tx1 -N20 "$TEMP_ROOT/bin/tenetora" | tr -d '[:space:]')"
case "$HOST_OS:$HOST_ARCH:$HEADER" in
  darwin:arm64:cffaedfe0c000001*|darwin:amd64:cffaedfe07000001*) ;;
  linux:arm64:7f454c46020101*) [[ "${HEADER:36:4}" == b700 ]] || fail 'Native ELF CPU header mismatch; no executable was run.' '原生 ELF CPU 文件头不匹配；未运行任何可执行文件。' 1 ;;
  linux:amd64:7f454c46020101*) [[ "${HEADER:36:4}" == 3e00 ]] || fail 'Native ELF CPU header mismatch; no executable was run.' '原生 ELF CPU 文件头不匹配；未运行任何可执行文件。' 1 ;;
  *) fail 'Native executable header does not match the selected platform; no executable was run.' '原生可执行文件头与所选平台不匹配；未运行任何可执行文件。' 1 ;;
esac
chmod 700 "$TEMP_ROOT/bin/tenetora"
# Keep the staged bundle inventory exact for the shared Go verifier.
rm "$TEMP_ROOT/identity"
SOURCE_ARGS=(--source-dir "$TEMP_ROOT" --sha256 "$EXPECTED_MANIFEST_SHA")
if [[ "$ZIP_INPUT" == 1 ]]; then SOURCE_ARGS=(--zip-file "$ZIP_ROOT/source.zip" --sha256 "$EXPECTED_MANIFEST_SHA"); fi
if [[ "$PREPARED_INPUT" == 1 ]]; then
  SOURCE_ARGS=(--release-descriptor-file "$ZIP_ROOT/descriptor.json" --zip-file "$ZIP_ROOT/source.zip" --json)
  [[ "$CHANNEL_EXPLICIT" == 0 ]] || SOURCE_ARGS+=(--channel "$CHANNEL")
  [[ -z "$EXTRA_MANIFEST_SHA" ]] || SOURCE_ARGS+=(--sha256 "$EXTRA_MANIFEST_SHA")
fi

# Match filepath.Abs/Clean lexically before exporting the selected home or
# constructing its launcher. Do not resolve nonexistent prefixes or return the
# result through command substitution, which strips trailing newline bytes.
normalize_runtime_home() {
  local remaining component final_component depth=0 index
  local -a components=()
  case "$RUNTIME_HOME" in
    '~') RUNTIME_HOME="$HOME" ;;
    '~/'*) RUNTIME_HOME="$HOME/${RUNTIME_HOME#\~/}" ;;
  esac
  case "$RUNTIME_HOME" in /*) ;; *) RUNTIME_HOME="$PWD/$RUNTIME_HOME" ;; esac
  remaining="$RUNTIME_HOME"
  while :; do
    final_component=0
    if [[ "$remaining" == */* ]]; then
      component="${remaining%%/*}"
      remaining="${remaining#*/}"
    else
      component="$remaining"
      remaining=""
      final_component=1
    fi
    case "$component" in
      ''|.) ;;
      ..)
        if ((depth > 0)); then
          depth=$((depth-1))
          unset 'components[depth]'
        fi
        ;;
      *) components[$depth]="$component"; depth=$((depth+1)) ;;
    esac
    [[ "$final_component" == 0 ]] || break
  done
  RUNTIME_HOME=""
  for ((index=0; index<depth; index++)); do
    RUNTIME_HOME="$RUNTIME_HOME/${components[$index]}"
  done
  [[ -n "$RUNTIME_HOME" ]] || RUNTIME_HOME=/
}
normalize_runtime_home
case "$RUNTIME_HOME" in
  *[$'\001'-$'\037'$'\177']*) fail 'Runtime home contains unsupported control characters; no target was written.' '运行时目录包含不受支持的控制字符；未写入任何目标。' ;;
esac
[[ "$RUNTIME_HOME" != / ]] || fail 'Unsafe runtime home after path normalization.' '路径规范化后的运行时目录不安全。'
export TENETORA_HOME="$RUNTIME_HOME"
if [[ -z "${TENETORA_REGISTRY_HOME:-}" ]]; then export TENETORA_REGISTRY_HOME="$RUNTIME_HOME"; fi
export TENETORA_LANG="$LANGUAGE"
ARGS=(--tools "$TOOLS" --scope "$SCOPE" --path "$PROJECT_PATH" --mode "$MODE" --codex-hooks "$CODEX_HOOKS" --progress "$PROGRESS")
[[ "$FORCE" == 0 ]] || ARGS+=(--force)
[[ "$TAKEOVER_LEGACY" == 0 ]] || ARGS+=(--takeover-legacy)
if [[ "$TAKEOVER_LEGACY" == 1 && "$REQUIRE_FULL" == 0 ]]; then ARGS+=(--allow-skills-only); fi
[[ "$ALLOW_SKILLS_ONLY" == 0 ]] || ARGS+=(--allow-skills-only)
[[ "$REQUIRE_FULL" == 0 ]] || ARGS+=(--require-full)
[[ "$ALLOW_TRACKED_CODEX_HOOKS" == 0 ]] || ARGS+=(--allow-tracked-codex-hooks)
[[ "$PRUNE_SHADOWED" == 0 ]] || ARGS+=(--prune-shadowed)
[[ "$NO_PRUNE_SHADOWED" == 0 ]] || ARGS+=(--no-prune-shadowed)
[[ "$VERBOSE" == 0 ]] || ARGS+=(--verbose)
text 'Verifying native source (no target writes)' '正在校验原生来源（不写入目标）'
if ! run_native "$TEMP_ROOT/bin/tenetora" setup --runtime-only "${SOURCE_ARGS[@]}" --home "$RUNTIME_HOME" --dry-run --lang "$LANGUAGE"; then
  fail 'Native source verification failed; runtime and host installation were not applied.' '原生来源校验失败；未应用运行时或宿主安装。' 1
fi
FRESH_PROBE_STATUS=3
FRESH_PROBE_OUTPUT=/dev/null
if [[ "$SOURCE_KIND" == index || "$SOURCE_KIND" == mirror ]]; then
  FRESH_PROBE_OUTPUT="$ZIP_ROOT/fresh-probe"
fi
if [[ "$RUNTIME_ONLY" == 0 && "$DRY_RUN" == 0 ]]; then
  if run_native "$TEMP_ROOT/bin/tenetora" install --fresh-machine-probe "${ARGS[@]}" >"$FRESH_PROBE_OUTPUT"; then
    FRESH_PROBE_STATUS=0
  else
    FRESH_PROBE_STATUS=$?
    case "$FRESH_PROBE_STATUS" in
      3|4) ;;
      *) fail 'Native installation routing found a pending or invalid machine operation.' '原生安装存在待恢复或无效的机器事务。' 1 ;;
    esac
  fi
fi
if [[ "$RUNTIME_ONLY" == 0 && "$FRESH_PROBE_STATUS" != 4 ]]; then
  text 'Native preflight (read-only)' '原生预检（只读）'
  if ! run_native "$TEMP_ROOT/bin/tenetora" install --dry-run "${ARGS[@]}"; then
    fail 'Native preflight failed; runtime and host installation were not applied.' '原生预检失败；未应用运行时或宿主安装。' 1
  fi
fi
if [[ "$DRY_RUN" == 1 ]]; then
  text 'Dry-run complete; runtime/PATH/host surfaces were not changed.' '只读计划完成；未改变运行时、PATH 或宿主安装面。'
  exit 0
fi
if [[ "$RUNTIME_ONLY" == 0 ]]; then
  if [[ "$FRESH_PROBE_STATUS" == 0 || "$FRESH_PROBE_STATUS" == 4 ]]; then
    FRESH_ARGS=(--source-dir "$TEMP_ROOT" --sha256 "$EXPECTED_MANIFEST_SHA")
    if [[ "$FRESH_PROBE_STATUS" == 4 && ( "$SOURCE_KIND" == index || "$SOURCE_KIND" == mirror ) ]] &&
      IFS= read -r recovery_protocol <"$FRESH_PROBE_OUTPUT" && [[ "$recovery_protocol" == tenetora-fresh-index-recovery-v1 ]]; then
      FRESH_ARGS+=(--fresh-recovery-index "$RELEASE_BASE" --fresh-recovery-channel "$CHANNEL")
    fi
    [[ "$LANGUAGE_EXPLICIT" == 0 ]] || FRESH_ARGS+=(--lang "$LANGUAGE")
    if [[ "$INSTALL_CLI" == 1 ]]; then
      FRESH_ARGS+=(--configure-path)
      [[ -z "$USER_SHELL" ]] || FRESH_ARGS+=(--shell "$USER_SHELL")
    fi
    if ! TENETORA_BOOTSTRAP_LOG=1 run_native "$TEMP_ROOT/bin/tenetora" install "${FRESH_ARGS[@]}" "${ARGS[@]}"; then
      fail 'Fresh machine installation did not complete. Read the retained stage and recovery status above before retrying.' '整机初装尚未完成。重试前请查看上方保留的阶段和恢复状态。' 1
    fi
    text "Installed CLI: $RUNTIME_HOME/bin/tenetora" "已安装 CLI：$RUNTIME_HOME/bin/tenetora"
    exit 0
  fi
  case "$TOOLS" in agents|codex|claude|cursor|opencode|pi|zcode|dsh) ;; *) fail 'This selection has no supported coordinated plan. Choose one supported tool for standalone installation.' '当前选择缺少可执行的整机计划。独立安装须选择一个受支持的单工具。' ;; esac
fi
if [[ "$INSTALL_CLI" == 0 && "$LANGUAGE_EXPLICIT" == 1 ]]; then
  ARGS+=(--lang "$LANGUAGE")
fi
if [[ "$RUNTIME_ONLY" == 0 && "$SCOPE" == both ]]; then
  if ! TENETORA_BOOTSTRAP_LOG=1 run_native "$TEMP_ROOT/bin/tenetora" install --sha256 "$EXPECTED_MANIFEST_SHA" "${ARGS[@]}"; then
    fail 'Coordinated installation did not complete. Check the active runtime and the Go result above before retrying.' '双范围安装尚未完成。重试前请核对当前运行时和上方 Go 结果。' 1
  fi
else
  text 'Installing verified native runtime' '正在安装已校验的原生运行时'
  if ! TENETORA_BOOTSTRAP_KEEP_CURRENT="$((1 - RUNTIME_ONLY))" TENETORA_BOOTSTRAP_RUNTIME_LOG="$RUNTIME_ONLY" run_native "$TEMP_ROOT/bin/tenetora" setup --runtime-only "${SOURCE_ARGS[@]}" --home "$RUNTIME_HOME" --lang "$LANGUAGE"; then
    fail 'Native runtime installation failed. Existing legacy, foreign or modified installations are preserved; use an explicit supported reinstallation path.' '原生运行时安装失败。既有旧版、外来或已修改安装保持原样；请使用明确受支持的重装路径。' 1
  fi
fi
LAUNCHER="$RUNTIME_HOME/bin/tenetora"
if [[ "$RUNTIME_ONLY" == 0 && "$SCOPE" != both ]]; then
  if ! TENETORA_BOOTSTRAP_LOG=1 run_native "$LAUNCHER" install "${ARGS[@]}"; then
    fail 'Host installation failed; the verified runtime remains installed. Read the Go result above for committed/durable/recovery facts before retrying.' '宿主安装失败；已校验的运行时仍已安装。重试前请阅读上方 Go 结果中的提交、持久化和恢复事实。' 1
  fi
fi
text "Installed CLI: $LAUNCHER" "已安装 CLI：$LAUNCHER"
if [[ "$INSTALL_CLI" == 1 ]]; then
  text 'Configuring user PATH through the installed Go CLI' '正在通过已安装的 Go CLI 配置用户 PATH'
  PATH_ARGS=(setup --configure-path --home "$RUNTIME_HOME")
  [[ -z "$USER_SHELL" ]] || PATH_ARGS+=(--shell "$USER_SHELL")
  [[ "$LANGUAGE_EXPLICIT" == 0 ]] || PATH_ARGS+=(--lang "$LANGUAGE")
  if ! TENETORA_BOOTSTRAP_SAVE_INSTALL_LANGUAGE=1 run_native "$LAUNCHER" "${PATH_ARGS[@]}"; then
    fail 'User PATH configuration failed; the native runtime and any completed host installation remain installed. Read the Go PATH result and recovery facts above; overall installation did not complete.' '用户 PATH 配置失败；原生运行时和已完成的宿主安装仍然保留。请阅读上方 Go PATH 结果和恢复事实；整体安装尚未完成。' 1
  fi
else
  text 'User PATH exposure skipped by --no-cli; the native runtime remains required for host integration.' '已按 --no-cli 跳过用户 PATH 配置；宿主集成仍需要原生运行时。'
fi
CURRENT_COMMAND="$(command -v tenetora || true)"
if [[ -n "$CURRENT_COMMAND" && "$CURRENT_COMMAND" != "$LAUNCHER" ]]; then
  warn "Another same-name command remains at $CURRENT_COMMAND; it was not executed, removed or replaced." "其他同名命令仍位于 $CURRENT_COMMAND；未运行、删除或替换它。"
fi
text 'Use the absolute launcher above until you open a new shell or reload its profile and refresh its command cache.' '在新开终端或重新加载配置并刷新命令缓存前，请使用上方绝对路径入口。'
