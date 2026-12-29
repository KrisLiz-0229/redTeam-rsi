#!/bin/sh
# Creates brand-new Linux guests; never starts or changes any Docker/Colima profile.
set -eu
umask 077
cd "$(dirname "$0")/.."
if [ "$#" -ne 2 ]; then echo '用法: sh tools/accept-linux.sh 素材缓存目录 新结果目录' >&2;exit 2;fi
if [ "$(uname -m)" != 'arm64' ] || [ "$(uname -s)" != 'Darwin' ]; then
  echo "Linux 整机试验需要 Apple 芯片 Mac，其他机器可运行 python3 -B -m envlab demo。" >&2;exit 2
fi
python3 -B tools/linux/assets.py "$1"
python3 -B tools/linux/pair.py "$1" "$2"
python3 -B tools/linux/pair.py "$1" "$2/restricted" --from-profile "$2/b-r2.json"
python3 -B -m envlab report "$2" "$2/index.html"
python3 -B tools/verify_logs.py "$2"
