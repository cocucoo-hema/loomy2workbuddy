#!/bin/zsh
# 双击启动 loomy2workbuddy：后台常驻网关(17890) + 配置页(17891)，并自动打开页面
cd "$(dirname "$0")" || exit 1
PY="/usr/bin/python3"
[ -x "$PY" ] || PY="$(command -v python3)"
if [ -z "$PY" ]; then
  echo "未找到 python3，请先安装 Python 3.9+。"
  echo "按任意键关闭…"; read -k 1
  exit 1
fi
"$PY" service.py start
code=$?
if [ $code -ne 0 ]; then
  echo
  echo "启动失败（退出码 $code），请查看 logs/gateway.out 或 logs/page.log"
  echo "按任意键关闭…"; read -k 1
fi
