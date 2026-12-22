#!/bin/sh
# VulnDetection - complete uninstall for Linux (.deb) and macOS.
# Published with each release under two names (same file):
#   Linux:  sh VulnDetection-uninstall-linux.sh
#   macOS:  sh VulnDetection-uninstall-mac.command
# Removes, after asking: any lab containers the app launched, the desktop app,
# and the app's data folder (generated packs, captures, saved key).
# Set VD_ASSUME=yes/no to answer every question in advance, and VD_DRY_RUN=1 to
# only print what would be removed.

NAME="VulnDetection"

ask() {
  case "${VD_ASSUME:-}" in
    yes) echo "$1 yes"; return 0 ;;
    no) echo "$1 no"; return 1 ;;
  esac
  printf '%s [y/N] ' "$1"
  read -r answer
  case "$answer" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

step() {
  if [ "${VD_DRY_RUN:-}" = "1" ]; then echo "  (preview) would run: $*"; else "$@"; fi
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

echo
if [ "${VD_DRY_RUN:-}" = "1" ]; then echo "$NAME - uninstall (preview, nothing is changed)"; else echo "$NAME - uninstall"; fi
echo

# 1. Lab containers the app launched (compose projects named dc-<cve>-<lab>).
if command -v docker >/dev/null 2>&1; then
  labs=$(docker ps -a --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep -c '^dc-')
  if [ "${labs:-0}" != "0" ]; then
    echo "Found $labs lab container(s) started by the app."
    if ask "Stop and remove them?"; then
      docker ps -a --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | sort -u | grep '^dc-' | while read -r proj; do
        step docker compose -p "$proj" down -v --remove-orphans
      done
      echo "Lab containers removed."
    fi
  fi
else
  echo "Docker was not found: no lab containers to remove."
fi

# 2. The desktop app.
if [ "$(uname -s)" = "Darwin" ]; then
  data="$HOME/Library/Application Support/$NAME"
  [ "${VD_DRY_RUN:-}" = "1" ] || osascript -e "quit app \"$NAME\"" >/dev/null 2>&1
  if [ -d "/Applications/$NAME.app" ]; then
    if [ "${VD_DRY_RUN:-}" = "1" ]; then step rm -rf "/Applications/$NAME.app"; else rm -rf "/Applications/$NAME.app" 2>/dev/null || as_root rm -rf "/Applications/$NAME.app"; fi
    echo "Desktop app removed."
  else
    echo "The desktop app is not in /Applications."
  fi
else
  data="${XDG_CONFIG_HOME:-$HOME/.config}/$NAME"
  [ "${VD_DRY_RUN:-}" = "1" ] || pkill -x vulndetection >/dev/null 2>&1
  if dpkg -s vuln-detection-desktop >/dev/null 2>&1; then
    echo "Uninstalling the desktop app..."
    if [ "${VD_DRY_RUN:-}" = "1" ]; then
      step as_root apt-get remove -y vuln-detection-desktop
    elif as_root apt-get remove -y vuln-detection-desktop >/dev/null 2>&1; then
      echo "Desktop app removed."
    else
      echo "The package could not be removed. Try: sudo apt remove vuln-detection-desktop"
    fi
  else
    echo "The desktop app is not installed."
  fi
fi

# 3. The app's data folder (the Python environment, generated packs, captures,
#    the activity log and the encrypted API key).
if [ -d "$data" ]; then
  if ask "Delete the app's data folder ($data)? This erases generated packs, captures and the saved key."; then
    step rm -rf "$data"
    echo "Data removed."
  else
    echo "Data kept in $data."
  fi
fi

echo
echo "Done. Shared Docker images the PoC runner pulled (python, gcc) are left in place; remove them with 'docker image prune' if you want."
