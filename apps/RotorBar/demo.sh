#!/bin/sh
# Try RotorBar without any setup: a stand-in for the rotor CLI serves fixtures/inbox.json and accepts every action,
# so nothing real is read or changed. Good for screenshots. Quit the demo from its Quit button.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
APP="${1:-$HERE/build/RotorBar.app}"
[ -d "$APP" ] || { echo "build the app first: ./build.sh"; exit 1; }
FAKE=$(mktemp -d)/rotor
cat > "$FAKE" <<SH
#!/bin/sh
# demo stand-in for rotor: never reads stdin values, never touches anything
case "\$1 \$2" in
  "inbox --json") cat "$HERE/fixtures/inbox.json" ;;
  "inbox submit") cat >/dev/null; echo '{"ok": true, "message": "Got it (demo: nothing was changed)."}' ;;
  "inbox "*)      echo '{"ok": true, "message": "Done (demo: nothing was changed)."}' ;;
  *)              exit 0 ;;
esac
SH
chmod 700 "$FAKE"
pkill -x RotorBar 2>/dev/null || true
open -n --env ROTOR_BIN="$FAKE" "$APP"
echo "RotorBar demo running from $APP (look for the key icon in the menu bar)"
