#!/bin/bash
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR" || exit 1

echo "========================================================================"
echo "URL Checker — Установка и диагностика Deep Engine (Native Host)"
echo "========================================================================"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
  echo "❌ python3 не найден. Установите Python 3.11+ и повторите запуск."
  echo ""
  read -r -p "Нажмите Enter, чтобы закрыть окно..."
  exit 1
fi

python3 install_native_host.py "$@"
INSTALL_RC=$?

echo ""
echo "Запуск самодиагностики (--doctor)..."
echo ""

python3 install_native_host.py --doctor "$@"
DOCTOR_RC=$?

echo ""
FINAL_RC=0
if [ "$INSTALL_RC" -eq 0 ] && [ "$DOCTOR_RC" -eq 0 ]; then
  echo "✅ Готово! Вернитесь в Chrome и нажмите «Проверить подключение»."
else
  echo "⚠️  Завершено с кодами: install=$INSTALL_RC, doctor=$DOCTOR_RC."
  if [ "$INSTALL_RC" -ne 0 ]; then
    FINAL_RC="$INSTALL_RC"
  else
    FINAL_RC="$DOCTOR_RC"
  fi
fi
echo ""
read -r -p "Нажмите Enter, чтобы закрыть окно..."
exit "$FINAL_RC"
