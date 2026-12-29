#!/bin/zsh
# 双击停止 loomy2workbuddy：停止网关和配置页
cd "$(dirname "$0")" || exit 1
PY="/usr/bin/python3"
[ -x "$PY" ] || PY="$(command -v python3)"
"$PY" service.py stop
echo "按任意键关闭…"; read -k 1
