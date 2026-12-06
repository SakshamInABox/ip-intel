#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Saksham Anand (https://sakshamanand.com). See NOTICE.
#
# SessionStart hook: checks that Node.js 18.17 or later is available to start the ip-intel
# MCP server. Prints nothing when everything is fine. When Node is missing, too old or
# not on Claude Code's PATH, it tells the user (systemMessage) and Claude (additionalContext)
# what is wrong and how to fix it. It never installs anything itself.

MIN_MAJOR=18
MIN_MINOR=17

ver=""
if command -v node >/dev/null 2>&1; then
  ver=$(node -p 'process.versions.node' 2>/dev/null)
fi

if [ -n "$ver" ]; then
  major=${ver%%.*}
  rest=${ver#*.}
  minor=${rest%%.*}
  if [ "$major" -gt "$MIN_MAJOR" ] 2>/dev/null; then exit 0; fi
  if [ "$major" -eq "$MIN_MAJOR" ] 2>/dev/null && [ "$minor" -ge "$MIN_MINOR" ] 2>/dev/null; then exit 0; fi
  problem="Node.js $ver is installed, but ip-intel needs 18.17 or later."
  short="Node.js $ver is too old (needs 18.17+)"
else
  found=""
  for c in /opt/homebrew/bin/node /usr/local/bin/node "$HOME/.volta/bin/node" \
    "$HOME"/.nvm/versions/node/*/bin/node "$HOME"/.local/share/fnm/node-versions/*/installation/bin/node \
    "$HOME/.asdf/shims/node" "$HOME"/.local/share/mise/installs/node/*/bin/node; do
    if [ -x "$c" ]; then found="$c"; break; fi
  done
  if [ -n "$found" ]; then
    problem="Node.js is installed at $found, but it is not on the PATH that Claude Code starts plugins with, so the ip-intel server cannot start. This usually happens with nvm, fnm or asdf when Claude Code is launched from an app or IDE rather than a terminal."
    short="Node.js found at $found but not on Claude Code's PATH"
  else
    problem="Node.js is not installed, so the ip-intel server cannot start. ip-intel needs Node.js 18.17 or later."
    short="Node.js 18.17+ is not installed"
  fi
fi

case "$(uname -s 2>/dev/null)" in
  Darwin)
    if command -v brew >/dev/null 2>&1 || [ -x /opt/homebrew/bin/brew ] || [ -x /usr/local/bin/brew ]; then
      fix="In your Terminal app (not the Claude prompt), run: brew install node"
    else
      fix="Download and run the LTS installer from https://nodejs.org"
    fi ;;
  Linux) fix="In your terminal (not the Claude prompt), install Node.js 18.17 or later with your package manager or nvm, or from https://nodejs.org" ;;
  MINGW*|MSYS*|CYGWIN*) fix="In PowerShell or Command Prompt (not the Claude prompt), run: winget install OpenJS.NodeJS.LTS, or use the installer from https://nodejs.org" ;;
  *) fix="Install Node.js 18.17 or later from https://nodejs.org" ;;
esac
if [ -n "$found" ]; then
  fix="Start Claude Code from a terminal where node works, or add $(dirname "$found") to the PATH in your shell profile"
  case "$found" in *"/.nvm/"*) fix="$fix (with nvm, also run: nvm alias default node)" ;; esac
fi

user_msg="ip-intel: IP lookups are unavailable. $short. $fix, then run /reload-plugins or restart Claude Code."
claude_msg="The ip-intel plugin's MCP server cannot start on this machine. $problem Fix: $fix. Then run /reload-plugins or restart Claude Code. If the user asks about an IP or about ip-intel, explain this briefly. The fix runs in the user's terminal; you can offer to run it for them with your shell tool, but only if they explicitly agree. Do not present general knowledge as if it came from an ip-intel lookup."

esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
printf '{"systemMessage":"%s","hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"%s"}}\n' "$(esc "$user_msg")" "$(esc "$claude_msg")"
exit 0
