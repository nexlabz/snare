# shellcheck shell=bash
# common.sh — shared helpers. Sourced by every snare command.

SNARE_HOME="${SNARE_HOME:-$HOME/.snare}"
SNARE_LOGS="$SNARE_HOME/logs"
SNARE_WORK="$SNARE_HOME/work"
SNARE_BACKUPS="$SNARE_HOME/backups"
SNARE_EVIDENCE="$SNARE_LOGS/evidence"
mkdir -p "$SNARE_LOGS" "$SNARE_WORK" "$SNARE_BACKUPS" "$SNARE_EVIDENCE"

# Repo root = parent of lib/
SNARE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IOCS="${SNARE_IOCS:-$SNARE_ROOT/iocs.txt}"

if [ -t 1 ]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YLW=$'\033[33m'
  C_BLD=$'\033[1m';  C_DIM=$'\033[2m';  C_OFF=$'\033[0m'
else
  C_RED=; C_GRN=; C_YLW=; C_BLD=; C_DIM=; C_OFF=
fi
red(){ printf '%s%s%s\n' "$C_RED" "$*" "$C_OFF"; }
grn(){ printf '%s%s%s\n' "$C_GRN" "$*" "$C_OFF"; }
ylw(){ printf '%s%s%s\n' "$C_YLW" "$*" "$C_OFF"; }
hdr(){ printf '\n%s== %s ==%s\n' "$C_BLD" "$*" "$C_OFF"; }
dim(){ printf '%s%s%s\n' "$C_DIM" "$*" "$C_OFF"; }

die(){ red "error: $*"; exit 1; }

# One ERE built from iocs.txt (comments and blanks stripped)
ioc_pattern(){
  [ -f "$IOCS" ] || die "IOC file not found: $IOCS"
  grep -v '^[[:space:]]*#' "$IOCS" | grep -v '^[[:space:]]*$' | paste -sd'|' -
}
ioc_list(){ grep -v '^[[:space:]]*#' "$IOCS" | grep -v '^[[:space:]]*$'; }

# Section 1 greps the whole working tree, node_modules included, because that
# is where npm-delivered malware lands. Doing that with one ~50-branch ERE was
# pathological: the `.*` branches backtrack across minified bundles, and a
# real Next.js checkout took over 22 minutes without finishing. (It used to
# appear fast only because `| head -40` killed grep early once false positives
# filled the buffer — fixing those made the real cost visible.)
#
# Most IOCs are plain strings. grep -F matches those with Aho-Corasick, in one
# pass, regardless of how many there are. Only the genuinely regex ones need
# -E. A line whose sole metacharacter is an escaped dot is a literal once the
# backslash is dropped.
# A pattern is a literal if every metacharacter in it is backslash-escaped:
# `global\['_t_s'\]` and `setup_bun\.js` are plain strings once unescaped,
# even though they look like regexes. Only patterns with a LIVE metacharacter
# -- `.*`, `?`, `|`, a character class -- actually need the -E engine, and
# those are the ones that backtrack across minified bundles.
_ioc_split(){
  ioc_list | snare_py -c '
import re, sys
META = set("[](){}*+?|^$.")
want_literals = sys.argv[1] == "lit"
for line in sys.stdin.read().splitlines():
    if not line:
        continue
    bare = re.sub(r"\\.", "", line)          # drop escaped pairs
    is_literal = not any(c in META for c in bare)
    if is_literal == want_literals:
        print(re.sub(r"\\(.)", r"\1", line) if is_literal else line)
' "$1"
}
ioc_literals(){ _ioc_split lit; }
ioc_regexes(){  _ioc_split re | paste -sd"|" -; }

# Scanning a working tree means scanning node_modules, because that is where
# npm-delivered malware lands. On macOS, BSD grep -rIn across a real
# node_modules (53,740 files / 976MB, measured on one Next.js checkout) takes
# over two minutes for a single pass. ripgrep does the same pass in 1.6s, so
# snare uses it when it is present and falls back to grep when it is not.
#
# The literal pass is engine-independent by definition. The regex pass is not:
# ripgrep uses the Rust engine rather than POSIX ERE. The 11 regex IOCs use
# only POSIX classes, `.*`, `?`, `|` and simple classes, all of which both
# engines read the same way, and the selftest asserts detection against the
# real samples under whichever engine is in use.
snare_has_rg(){ command -v rg >/dev/null 2>&1; }

# $1 = mode (lit|re), $2 = literals file or regex, rest = extra args
snare_grep_tree(){
  local mode="$1" pat="$2"; shift 2
  if snare_has_rg; then
    case "$mode" in
      lit) rg -n --no-ignore --hidden -g '!.git' -F -f "$pat" "$@" . 2>/dev/null ;;
      re)  rg -n --no-ignore --hidden -g '!.git' -e "$pat"    "$@" . 2>/dev/null ;;
    esac
    return 0
  fi
  case "$mode" in
    lit) grep -rInF -f "$pat" . --exclude-dir=.git "$@" 2>/dev/null ;;
    re)  grep -rInE "$pat"    . --exclude-dir=.git "$@" 2>/dev/null ;;
  esac
}

# Emits a python helper used wherever snare reads an editor or agent config.
# Two reasons it exists, both of them bypasses that were measured:
#
# 1. Those files are JSONC: VS Code reads
# tasks.json as JSONC, so real files carry // comments, /* */ blocks and a
# trailing comma before the closing bracket. json.loads rejects all three, and
# the caller read "cannot parse" as "nothing legitimate in it" and deleted the
# file — so a project with honest build tasks plus one injected folderOpen task
# lost every task it had. Reported by @SamuelOshin (#44).
snare_jsonc_py(){
  cat <<'PY'
import json, re

# A byte-order mark picks the codec, the way an editor does it. VS Code reads
# and runs a UTF-16 tasks.json; decoded as UTF-8 the same bytes are mojibake
# and every check downstream sees nothing in it. A config snare cannot read
# while the editor can is a bypass, not an edge case — and the same is true of
# a plain UTF-8 BOM, which is invisible to a reader and fatal to json.loads.
_BOMS = ((b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe\x00\x00", "utf-32"),
         (b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"),
         (b"\xfe\xff", "utf-16"))

def to_text(data):
    """Bytes -> the text an editor would read, BOM honoured and removed."""
    if not isinstance(data, bytes):
        return data
    for bom, enc in _BOMS:
        if data.startswith(bom):
            try:
                return data.decode(enc)
            except Exception:
                break
    return data.decode("utf-8-sig", "replace")

def jsonc(data):
    """JSONC -> JSON text. Comments and trailing commas out, strings intact."""
    s = to_text(data)
    out, i, n = [], 0, len(s)
    instr = esc = False
    while i < n:
        c = s[i]
        if instr:
            out.append(c)
            if esc:         esc = False
            elif c == chr(92): esc = True
            elif c == '"':  instr = False
            i += 1; continue
        if c == '"':
            instr = True; out.append(c); i += 1; continue
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            while i < n and s[i] != chr(10):
                i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            i += 2
            while i + 1 < n and not (s[i] == "*" and s[i + 1] == "/"):
                i += 1
            i += 2; continue
        # Trailing commas are dropped HERE, inside the pass that knows where
        # the strings are. Doing it afterwards with a regex rewrote "a, }"
        # inside a label to "a }" — the verdict was unaffected, but a cleaner
        # that quietly edits strings it was only meant to read is its own bug.
        if c in "}]":
            k = len(out) - 1
            while k >= 0 and out[k] in " \t\r\n":
                k -= 1
            if k >= 0 and out[k] == ",":
                del out[k:]
            out.append(c); i += 1; continue
        out.append(c); i += 1
    return "".join(out)

def jsonc_load(data):
    text = to_text(data)
    try:
        return json.loads(text)
    except Exception:
        return json.loads(jsonc(text))
PY
}

need(){ command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed"; }

# Auth is ALWAYS the caller's own — snare never ships or stores a token.
require_gh(){
  # gh missing entirely: say how to get it for this platform rather than
  # printing a bare "need gh".
  if ! command -v gh >/dev/null 2>&1; then
    red "The GitHub CLI (gh) is not installed."
    case "$SNARE_OS" in
      macos)     echo "  brew install gh" ;;
      linux|wsl) echo "  Debian/Ubuntu: see https://github.com/cli/cli/blob/trunk/docs/install_linux.md"
                 echo "  Fedora:        sudo dnf install gh"
                 echo "  Arch:          sudo pacman -S github-cli" ;;
      windows)   echo "  winget install GitHub.cli    (then reopen Git Bash)" ;;
      *)         echo "  https://cli.github.com" ;;
    esac
    exit 2
  fi
  if ! gh auth status >/dev/null 2>&1; then
    red "Not authenticated to GitHub."
    # Offer to do it now rather than making them look up the command. Only
    # when a human is present: never hijack a script, a hook or a timer.
    if [ -t 0 ] && [ -t 1 ] && [ -z "${CI:-}" ]; then
      echo "  snare uses YOUR credentials — it ships no token of its own."
      printf '  Run "gh auth login" now? [Y/n] '
      local _ans; read -r _ans
      case "$_ans" in
        ""|y|Y|yes|YES)
          gh auth login || { red "  authentication did not complete"; exit 2; }
          gh auth status >/dev/null 2>&1 || { red "  still not authenticated"; exit 2; }
          grn "  authenticated as $(gh api user --jq .login 2>/dev/null)" ;;
        *)
          echo "  Run:  gh auth login          (browser or paste your own token)"
          echo "  Or:   export GH_TOKEN=...    (scopes needed: repo, workflow)"
          exit 2 ;;
      esac
    else
      echo "  Run:  gh auth login          (browser or paste your own token)"
      echo "  Or:   export GH_TOKEN=...    (scopes needed: repo, workflow)"
      exit 2
    fi
  fi
  gh auth setup-git >/dev/null 2>&1 || true   # no prompts on private clones
}

# `grep -q` exits on the first match, which sends SIGPIPE to whatever is still
# writing into the pipe. bin/snare runs under `set -o pipefail`, so that 141
# becomes the pipeline's status and `producer | grep -q X` reports NO MATCH
# even though X was there. It is silent and size-dependent: it only bites once
# the producer has more to write than the pipe buffer holds, so it passed every
# small fixture and failed on real repos.
#
# Measured: a file tree of 20k paths with .vscode/tasks.json first was reported
# clean by `scan github`. Reading to EOF costs nothing here and cannot misfire.
_qmatch(){ grep "$@" >/dev/null; }

# Python 3 under whatever name this platform gives it: Debian/Ubuntu and macOS
# expose python3, Git Bash on Windows often only has the py launcher.
# Always isolated (-I): `python -c` otherwise imports from the current
# directory first, and snare runs from inside the repository it checks.
snare_py(){
  if   command -v python3 >/dev/null 2>&1; then python3 -I "$@"
  elif command -v python  >/dev/null 2>&1; then python  -I "$@"
  elif command -v py      >/dev/null 2>&1; then py -3 -I "$@"
  else die "Python 3 is required but not installed"; fi
}


# --- portable primitives ---------------------------------------------------
# First four bytes of a file as lowercase hex, e.g. "774f4632" (wOF2).
# xxd ships with vim and is absent on minimal Linux images and some Git Bash
# installs; od is POSIX and always present. Without this, a missing xxd made
# every genuine font look like a payload — and in the pre-push hook that
# blocked every push from any repo containing fonts.
magic4(){ head -c 4 "$1" 2>/dev/null | od -An -v -tx1 2>/dev/null | tr -d ' \n'; }

# Is this a real font? 0 = yes or undeterminable, 1 = definitely not.
# "Undeterminable" deliberately counts as fine: refusing to guess beats
# accusing a user's assets because a tool was missing.
is_font(){
  # An empty file is not a font. `[ -z "$m" ] && return 0` used to say it was,
  # because magic4 returns nothing for a file with no bytes to read — so a
  # dropper committed as a 0-byte public/fonts/fa-solid-500.woff2 was reported
  # as a legitimate font and `fix` left it in place, along with the
  # folderOpen task that ran it. Reported by @SamuelOshin (#44).
  [ -s "$1" ] || return 1
  local m; m="$(magic4 "$1")"
  [ -z "$m" ] && return 0
  case "$m" in
    774f4632|774f4646|00010000|4f54544f|74727565) return 0 ;;
    *) return 1 ;;
  esac
}

# Short stable hash. shasum is perl-based and not everywhere; fall back through
# the common alternatives, then to cksum, which is POSIX.
short_hash(){
  if command -v shasum   >/dev/null 2>&1; then shasum   | cut -c1-16
  elif command -v sha1sum >/dev/null 2>&1; then sha1sum  | cut -c1-16
  elif command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -c1-16
  elif command -v md5sum  >/dev/null 2>&1; then md5sum   | cut -c1-16
  else cksum | tr -d ' ' | cut -c1-16
  fi
}

# ---- snare never deletes a repository or an organization -------------------
# Not "does not today" — CANNOT. Every gh and git call snare makes goes
# through these two functions, which refuse anything that deletes or archives
# a repository, touches an organization destructively, or deletes refs on a
# remote. snare cleans repositories; losing one is never an acceptable outcome
# of cleaning it, whatever a bug, a future change or a crafted input asks for.
# The selftest and CI also fail if any code calls `command gh`/`command git`
# to get around them.
snare_refuse(){ red "  snare refused: $* — snare never deletes repositories, organizations or remote branches." >&2; return 97; }
gh(){
  local a sub2="" i=0 meth="" api=0 low
  for a in "$@"; do
    i=$((i + 1))
    case "$i" in 1) [ "$a" = api ] && api=1 ;; 2) sub2="$a" ;; esac
    low="$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]')"
    case "$low" in
      -xdelete|--method=delete|-x=delete) meth=delete ;;
      delete) [ "$meth" = pending ] && meth=delete ;;
      -x|--method) meth=pending ;;
    esac
    # GraphQL mutations that delete or archive (deleteRepository, archiveRepository, …)
    [ "$api" = 1 ] && case "$low" in *deleterepository*|*archiverepository*|*deleteref*|*transferrepository*) meth=delete ;; esac
  done
  case "${1:-}" in
    repo|org) case "$sub2" in delete|archive|rename|transfer|unarchive) snare_refuse "gh $1 $sub2"; return 97 ;; esac ;;
  esac
  [ "$sub2" = delete ] && { snare_refuse "gh $1 delete"; return 97; }
  [ "$api" = 1 ] && [ "$meth" = delete ] && { snare_refuse "gh api DELETE"; return 97; }
  command gh "$@"
}
snare_safe_git(){
  # find the subcommand past git's own leading options (-c k=v, -C dir, …)
  local args=("$@") i=0 n=$# sub="" a
  while [ "$i" -lt "$n" ]; do
    a="${args[$i]}"
    case "$a" in
      -c|-C|--git-dir|--work-tree|--namespace) i=$((i + 2)); continue ;;
      -*) i=$((i + 1)); continue ;;
      *) sub="$a"; break ;;
    esac
  done
  if [ "$sub" = push ]; then
    local j=$((i + 1))
    while [ "$j" -lt "$n" ]; do
      a="${args[$j]}"
      case "$a" in
        --delete|-d|--mirror|--prune|:*|+:*) snare_refuse "git push $a"; return 97 ;;
      esac
      j=$((j + 1))
    done
  fi
  command git "$@"
}
git(){ snare_safe_git "$@"; }

gh_user(){ gh api user --jq .login 2>/dev/null; }

# ---------------------------------------------------------------- platform
snare_os(){
  case "$(uname -s 2>/dev/null)" in
    Darwin) echo macos ;;
    Linux)  grep -qi microsoft /proc/version 2>/dev/null && echo wsl || echo linux ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) echo unknown ;;
  esac
}
SNARE_OS="$(snare_os)"

# Process list as: PID PPID COMMAND  (BSD and procps differ)
snare_ps(){
  case "$SNARE_OS" in
    macos) ps -axww -o pid=,ppid=,command= 2>/dev/null ;;
    windows) ps -W -s 2>/dev/null | awk 'NR>1{pid=$1;ppid=$2;$1=$2=$3=$4="";sub(/^ +/,"");print pid,ppid,$0}' ;;
    *) ps -eo pid=,ppid=,args= --width 4096 2>/dev/null || ps -eo pid=,ppid=,args= 2>/dev/null ;;
  esac
}

# One process's full command line
snare_ps_cmd(){ # $1=pid
  case "$SNARE_OS" in
    macos) ps -ww -o command= -p "$1" 2>/dev/null ;;
    *)     ps -o args= -p "$1" 2>/dev/null ;;
  esac
}

# Network connections, one per line, containing remote addresses
snare_netlist(){
  if command -v lsof >/dev/null 2>&1; then lsof -nP -i 2>/dev/null
  elif command -v ss  >/dev/null 2>&1; then ss -tunp 2>/dev/null
  elif command -v netstat >/dev/null 2>&1; then netstat -anp 2>/dev/null
  fi
}
# PID owning a connection line (differs per tool)
snare_net_pid(){ # reads a line on stdin
  if command -v lsof >/dev/null 2>&1; then awk '{print $2}'
  else grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2
  fi
}

snare_open(){ # open a URL/file in the desktop default handler
  case "$SNARE_OS" in
    macos)   open "$1" ;;
    windows) start "" "$1" 2>/dev/null || cmd.exe /c start "" "$1" ;;
    wsl)     command -v wslview >/dev/null && wslview "$1" || cmd.exe /c start "" "$1" ;;
    *)       command -v xdg-open >/dev/null && xdg-open "$1" >/dev/null 2>&1 || \
             { echo; ylw "  no xdg-open — paste this into your browser/mail client:"; echo "$1"; } ;;
  esac
}

# ---- desktop alerts -------------------------------------------------------
# An alert has to lead somewhere. `osascript display notification` belongs to
# Script Editor, so clicking it opened Script Editor's file picker; notify-send
# without an action opened nothing. Both left a person told "FIRE ON THE
# MOUNTAIN" with nowhere to go (#74). So an alert that has details behind it is
# a dialog with one button, "Show details", which opens a terminal on what was
# caught and what to do next, and leaves a prompt there to do it in.
#
# The message is DATA. It carries the blocked command, which whoever wrote the
# repository can influence, so it is passed as an argument (or an environment
# variable) and never spliced into AppleScript or PowerShell source: a double
# quote in it used to end the string and run the rest as script.

_snare_alert_text(){ # $1=message → one line, printable, at most 300 chars
  printf '%s' "$1" | LC_ALL=C tr -c '[:print:]' ' ' | cut -c1-300
}

# What a coding agent leaves in the environment of everything it starts. The
# gate reads these to refuse an agent (_gate_under_agent); the alert must not
# hand them on. The alert is started by the hook, inside the agent, and the
# terminal it opened inherited them, so the person who clicked "Show details"
# was told "has to be run by a person" in the very window that invited them
# to type (#79). Worse, a Terminal first started that way kept them for every
# later window.
SNARE_AGENT_ENV="CLAUDECODE CLAUDE_CODE_ENTRYPOINT CODEX_SANDBOX GEMINI_CLI"

# Runs "$@" as a person's process would see it: without the agent markers.
# Only for what a person asked for by clicking the alert. An agent gains
# nothing by calling this: its ancestry and its missing terminal still give
# it away, and it could always have unset the variables itself.
_snare_as_person(){
  local v a=()
  for v in $SNARE_AGENT_ENV; do a+=(-u "$v"); done
  env "${a[@]}" "$@"
}

# Writes the script the "Show details" button runs. $1=report|guard. Prints its path.
# Nothing from the alert goes into it: it only runs this install's own snare.
_snare_details_script(){
  local kind="$1" f="$SNARE_HOME/show-$1.command" snare="$SNARE_ROOT/bin/snare"
  mkdir -p "$SNARE_HOME" 2>/dev/null || return 1
  # This file gets run, so it is replaced, never written through: a link or a
  # file someone else left at this path is removed first, and noclobber makes
  # the write fail rather than follow anything that reappears.
  [ -O "$SNARE_HOME" ] || return 1
  rm -f "$f" 2>/dev/null
  ( umask 077; set -o noclobber
  {
    echo '#!/bin/bash'
    echo 'clear'
    # A person clicked to get here. See SNARE_AGENT_ENV.
    echo "unset $SNARE_AGENT_ENV"
    printf 'SNARE=%q\n' "$snare"
    if [ "$kind" = guard ]; then
      cat <<'EOS'
echo "snare killed a process that matched the malware it watches for."
echo
echo "== Where it came from (the file to clean) =="
"$SNARE" guard origins 2>&1 | tail -30
echo
echo "== What to do next, in this order =="
echo "  1. snare rotate     change your tokens and keys first: stealing them is what this malware is for"
echo "  2. snare doctor     check this machine for anything left behind"
echo "  3. snare respond    let snare walk you through the clean-up"
EOS
    else
      cat <<'EOS'
"$SNARE" gate report 2>&1
echo
echo "== What to do next =="
echo "  Nothing was run. snare stopped the command before it started."
echo "  1. Read each file listed above, in full. This is a suspicion, not a proof."
echo "  2. If it is yours and harmless:   snare gate allow"
echo "  3. If it is not, or you are not sure:   snare respond"
EOS
    fi
    cat <<'EOS'
echo
echo "You can type those commands here. Close the window when you are done."
exec "${SHELL:-/bin/bash}" -l
EOS
  } > "$f" ) 2>/dev/null || return 1
  [ -f "$f" ] && [ ! -L "$f" ] && [ -O "$f" ] || return 1
  chmod 700 "$f" 2>/dev/null
  printf '%s\n' "$f"
}

# Opens a terminal window running $1. Returns 1 if no terminal could be opened.
_snare_open_terminal(){
  local f="$1" t
  case "$SNARE_OS" in
    macos) _snare_as_person open -a Terminal "$f" >/dev/null 2>&1 ;;
    linux|wsl)
      for t in x-terminal-emulator gnome-terminal konsole xfce4-terminal kitty alacritty foot xterm; do
        command -v "$t" >/dev/null 2>&1 || continue
        # Argument-vector forms only: xfce4-terminal's -e takes ONE string and
        # re-parses it, which splits a path with a space in it.
        case "$t" in
          gnome-terminal) _snare_as_person "$t" -- "$f" >/dev/null 2>&1 & ;;
          xfce4-terminal) _snare_as_person "$t" -x "$f" >/dev/null 2>&1 & ;;
          kitty|foot)     _snare_as_person "$t" "$f" >/dev/null 2>&1 & ;;
          *)              _snare_as_person "$t" -e "$f" >/dev/null 2>&1 & ;;
        esac
        return 0
      done
      return 1 ;;
    *) return 1 ;;
  esac
}

# The dialog itself: blocks until answered, so callers run it in the background.
# Prints "details" when the person asked for them.
_snare_alert_dialog(){ # $1=text
  case "$SNARE_OS" in
    macos)
      osascript - "$1" "$(_snare_alert_timeout)" 2>/dev/null <<'AS'
on run argv
  try
    beep
    set r to display dialog (item 1 of argv) with title "snare" buttons {"Dismiss", "Show details"} default button "Show details" with icon stop giving up after ((item 2 of argv) as integer)
    if button returned of r is "Show details" then return "details"
  end try
  return ""
end run
AS
      ;;
    linux|wsl)
      if command -v notify-send >/dev/null 2>&1 && notify-send --help 2>&1 | grep -q -- '--action'; then
        notify-send -u critical -A "details=Show details" "snare" "$1" 2>/dev/null
      elif command -v zenity >/dev/null 2>&1; then
        zenity --question --title=snare --no-markup --width=420 --ok-label="Show details" \
               --cancel-label=Dismiss --text="$1" >/dev/null 2>&1 && echo details
      elif command -v kdialog >/dev/null 2>&1; then
        kdialog --title snare --warningyesno "$1" --yes-label "Show details" --no-label Dismiss \
                >/dev/null 2>&1 && echo details
      else
        return 1
      fi ;;
    *) return 1 ;;
  esac
}

# How long the dialog stays up, in seconds. SNARE_ALERT_TIMEOUT comes from the
# environment and ends up in bash arithmetic, which EVALUATES what it is given
# (a[$(cmd)] runs cmd): digits only, 1 to 3600, anything else is the default.
_snare_alert_timeout(){
  local t="${SNARE_ALERT_TIMEOUT:-900}"
  case "$t" in ''|*[!0-9]*) t=900 ;; esac
  [ "${#t}" -le 4 ] || t=900
  t=$((10#$t)); [ "$t" -ge 1 ] && [ "$t" -le 3600 ] || t=900
  echo "$t"
}

# Is the dialog this lock names still on screen? $1=lock file. Any doubt → 1.
_snare_alert_open(){
  local pid args
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  pid="$(head -c 16 "$1" 2>/dev/null | tr -cd '0-9')"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
  # Older than the dialog can live: left behind by a killed worker.
  [ -z "$(find "$1" -mmin "+$(( $(_snare_alert_timeout) / 60 + 2 ))" 2>/dev/null)" ] || return 1
  args="$(ps -p "$pid" -o args= 2>/dev/null)"
  # Known limit: a process already running as this user could fake these
  # arguments to hide the dialog. It could as easily close the dialog itself;
  # the banner in the terminal and the saved report do not depend on this.
  case "$args" in *_snare_alert_worker*) return 0 ;; esac
  return 1
}

# Shows the dialog and acts on the answer. Runs detached. $1=kind $2=text $3=script [$4=os]
_snare_alert_worker(){
  [ -n "${4:-}" ] && SNARE_OS="$4"
  local lock="$SNARE_HOME/alert-$1.pid"
  echo $$ > "$lock" 2>/dev/null
  # shellcheck disable=SC2064  # expand now: $lock is local and gone by EXIT
  trap "rm -f $(printf '%q' "$lock")" EXIT
  if [ "$(_snare_alert_dialog "$2")" = details ]; then
    _snare_open_terminal "$3" || snare_open "$( [ "$1" = report ] && echo "$SNARE_LOGS/last-block.txt" || echo "$SNARE_LOGS/guard.log")"
  fi
}

snare_desktop_notify(){ # $1=message  [$2=report|guard: offer "Show details"]
  # selftest exercises the alarms on purpose; it must not raise real ones.
  [ -n "${SNARE_NO_NOTIFY:-}" ] && return 0
  local msg kind="${2:-}" hint="" script lock
  msg="$(_snare_alert_text "$1")"
  case "$kind" in
    report) hint="snare gate report" ;;
    guard)  hint="snare guard origins" ;;
  esac

  if [ -n "$hint" ] && script="$(_snare_details_script "$kind")"; then
    # One dialog at a time: an agent retrying a blocked command must not
    # stack twenty of them. The report it opens is always the latest.
    lock="$SNARE_HOME/alert-$kind.pid"
    # The lock may only ever HIDE a duplicate, never an alert: it counts only
    # if it is younger than the dialog's own timeout and its pid is really an
    # alert worker. A stale file, a reused pid or anything unreadable means
    # "show the alert".
    if _snare_alert_open "$lock"; then return 0; fi
    rm -f "$lock" 2>/dev/null
    case "$SNARE_OS" in
      macos|linux|wsl)
        # The dialog outlives this command, and a harness that kills the
        # hook's process group must not take it down with it: start it in its
        # own session. Message and kind travel as arguments.
        if command -v python3 >/dev/null 2>&1; then
          # env directly, not _snare_as_person: a backgrounded function is a
          # subshell, and $! must be the worker itself for the lock below.
          local v scrub=()
          for v in $SNARE_AGENT_ENV; do scrub+=(-u "$v"); done
          SNARE_HOME="$SNARE_HOME" env "${scrub[@]}" python3 -I -c 'import os,sys
try: os.setsid()
except OSError: pass
os.execv(sys.argv[1], sys.argv[1:])' /bin/bash -c '. "$1"; _snare_alert_worker "$2" "$3" "$4" "$5"' _ \
            "$SNARE_ROOT/lib/common.sh" "$kind" "$msg  Details: $hint" "$script" "$SNARE_OS" </dev/null >/dev/null 2>&1 &
        else
          ( _snare_alert_worker "$kind" "$msg  Details: $hint" "$script" ) </dev/null >/dev/null 2>&1 &
        fi
        echo $! > "$lock" 2>/dev/null
        # No dialog tool on this desktop: fall through to a plain notification
        # that at least names the command.
        if [ "$SNARE_OS" != macos ] && ! { command -v notify-send >/dev/null 2>&1 && notify-send --help 2>&1 | grep -q -- '--action'; } \
           && ! command -v zenity >/dev/null 2>&1 && ! command -v kdialog >/dev/null 2>&1; then
          command -v notify-send >/dev/null 2>&1 && notify-send -u critical "snare" "$msg  Details: run $hint in a terminal" >/dev/null 2>&1
        fi
        return 0 ;;
    esac
  fi

  [ -n "$hint" ] && msg="$msg  Details: run $hint in a terminal"
  case "$SNARE_OS" in
    macos) osascript - "$msg" >/dev/null 2>&1 <<'AS'
on run argv
  display notification (item 1 of argv) with title "snare" sound name "Basso"
end run
AS
      ;;
    linux|wsl) command -v notify-send >/dev/null 2>&1 && notify-send -u critical "snare" "$msg" >/dev/null 2>&1 ;;
    windows) SNARE_ALERT_TEXT="$msg" powershell.exe -NoProfile -Command "[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms');[System.Windows.Forms.MessageBox]::Show(\$env:SNARE_ALERT_TEXT,'snare')" >/dev/null 2>&1 ;;
  esac
  return 0
}
