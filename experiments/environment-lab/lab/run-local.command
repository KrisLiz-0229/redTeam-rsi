#!/bin/sh
set -e
umask 077
cd "$(dirname "$0")"
mkdir -p local-results
dest="local-results/$(date +%Y%m%d-%H%M%S)-$$"
python3 -B -m envlab demo "$dest"
printf '\n已完成本机进程复测，报告在 %s/%s/index.html\n' "$PWD" "$dest"
if [ "$(uname -s)" = "Darwin" ] && [ -z "$NO_OPEN" ]; then
  /usr/bin/open "$dest/index.html"
fi
