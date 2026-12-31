#!/bin/bash

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR" || exit 1

clear
echo "======================================"
echo "      CYBERSHIELD AI - LOCAL MODE"
echo "======================================"
echo ""

# Check required files
if [ ! -x ".venv/bin/python" ]; then
  echo "❌ Python virtual environment not found."
  echo "Expected: $PROJECT_DIR/.venv"
  read -p "Press Enter to close..."
  exit 1
fi

if [ ! -d "frontend" ]; then
  echo "❌ frontend folder not found."
  read -p "Press Enter to close..."
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "❌ npm not found."
  read -p "Press Enter to close..."
  exit 1
fi

# Make sure frontend uses local FastAPI
printf 'VITE_API_URL=http://127.0.0.1:8000\n' > frontend/.env.local

mkdir -p logs

cleanup() {
  echo ""
  echo "🛑 Stopping CyberShield AI..."
  [ -n "$BACKEND_PID" ] && kill "$BACKEND_PID" 2>/dev/null
  [ -n "$FRONTEND_PID" ] && kill "$FRONTEND_PID" 2>/dev/null
  wait 2>/dev/null
  echo "✅ CyberShield stopped."
}

trap cleanup EXIT INT TERM

echo "▶ Starting FastAPI backend..."
".venv/bin/python" -m uvicorn main:app \
  --host 127.0.0.1 \
  --port 8000 \
  --reload \
  > "$PROJECT_DIR/logs/backend.log" 2>&1 &

BACKEND_PID=$!

echo "▶ Starting React frontend..."
(
  cd frontend || exit 1
  npm run dev -- --host 127.0.0.1 --port 5173
) > "$PROJECT_DIR/logs/frontend.log" 2>&1 &

FRONTEND_PID=$!

echo ""
echo "⏳ Waiting for CyberShield services..."

BACKEND_READY=0
FRONTEND_READY=0

for i in {1..30}; do

  if /usr/bin/curl -s --connect-timeout 1 \
    http://127.0.0.1:8000/ >/dev/null 2>&1; then
    BACKEND_READY=1
  fi

  if /usr/bin/curl -s --connect-timeout 1 \
    http://127.0.0.1:5173/ >/dev/null 2>&1; then
    FRONTEND_READY=1
  fi

  if [ "$BACKEND_READY" -eq 1 ] && [ "$FRONTEND_READY" -eq 1 ]; then
    break
  fi

  sleep 1
done

echo ""

if [ "$BACKEND_READY" -eq 1 ]; then
  echo "✅ Backend : http://127.0.0.1:8000"
else
  echo "❌ Backend failed to start."
  echo "Check: logs/backend.log"
fi

if [ "$FRONTEND_READY" -eq 1 ]; then
  echo "✅ Frontend: http://127.0.0.1:5173"
else
  echo "❌ Frontend failed to start."
  echo "Check: logs/frontend.log"
fi

echo ""

if [ "$FRONTEND_READY" -eq 1 ]; then
  echo "🛡️ Opening CyberShield AI..."
  open "http://127.0.0.1:5173/"
fi

echo ""
echo "======================================"
echo " CyberShield AI is running"
echo " Press CONTROL + C to stop everything"
echo "======================================"

wait
