#!/bin/sh
cd "$(dirname "$0")" || exit 1
export PATH="$PATH:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin"
if ! command -v node >/dev/null 2>&1; then
  echo 'Srebi를 실행하려면 Node.js 22.13 이상을 먼저 설치해 주세요.'
  exit 1
fi
node scripts/setup.mjs init || exit 1
export POSTROOM_OPEN_BROWSER=1
exec node selfhost/start.mjs
