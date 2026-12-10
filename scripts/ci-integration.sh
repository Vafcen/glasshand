#!/usr/bin/env bash
# Run the integration and regression tests in an isolated environment (QUALITY.md section 2).
#
# Usage: scripts/ci-integration.sh [start [--gnome] [extra pytest args]]
#   --gnome: under a real gnome-shell instead of openbox, only tests/integration/test_gnome_session.py
#            (needs also: gnome-shell, gnome-text-editor, gnome-calculator)
# Needs: sudo, xvfb, openbox, dbus, dbus-bin, at-spi2-core, gsettings-desktop-schemas, libglib2.0-bin,
# dconf-gsettings-backend, coreutils (stdbuf), x11-utils, x11-xserver-utils, x11-xkb-utils,
# python3-gi, gir1.2-gtk-3.0, gir1.2-gtk-4.0 (GTK test apps, system Python), uv, and an
# already synced project environment (the run itself has no network).
#
# The script re-executes itself in stages:
#   (user)  -> sudo unshare -n          : network namespace with no interfaces
#   (root)  -> setpriv                  : drop back to the original unprivileged user
#   (user)  -> dbus-run-session         : fresh session bus, temp XDG dirs
#   (inner) -> Xvfb, RandR monitors, openbox, at-spi-bus-launcher, pytest
set -euo pipefail

TEST_DISPLAY=":99"
SELF="$(readlink -f "${BASH_SOURCE[0]}")"
REPO="$(dirname "$(dirname "$SELF")")"
stage="${1:-start}"

wait_for() {
    # wait_for <description> <command...>: poll for up to ~15 s.
    local what="$1"
    shift
    for _ in $(seq 1 150); do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    echo "timed out waiting for ${what}" >&2
    return 1
}

case "$stage" in
start)
    # Never run the environment under a real session's bus or display.
    cd "$REPO"
    shift || true
    exec sudo env "PATH=$PATH" "HOME=$HOME" \
        unshare --net -- "$SELF" netns "$(id -u)" "$(id -g)" "$@"
    ;;
netns)
    # Root, inside the empty network namespace (loopback stays down on purpose).
    uid="$2"
    gid="$3"
    shift 3
    exec setpriv --reuid="$uid" --regid="$gid" --clear-groups -- "$SELF" session "$@"
    ;;
session)
    shift
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    mkdir -p "$work/config" "$work/state" "$work/runtime"
    chmod 700 "$work/runtime"
    # Start from a minimal environment so nothing of the caller's desktop leaks in.
    exec env -i \
        "PATH=$PATH" "HOME=$HOME" "LANG=C.UTF-8" \
        "XDG_CONFIG_HOME=$work/config" "XDG_STATE_HOME=$work/state" \
        "XDG_RUNTIME_DIR=$work/runtime" "GLASSHAND_ISOLATED_SESSION=1" \
        dbus-run-session -- "$SELF" inner "$@"
    ;;
inner)
    shift
    pids=()
    # shellcheck disable=SC2329  # invoked through the EXIT trap
    cleanup() {
        local pid
        for pid in "${pids[@]}"; do
            kill "$pid" 2>/dev/null || true
        done
    }
    trap cleanup EXIT

    export DISPLAY="$TEST_DISPLAY"
    gnome=""
    if [[ "${1:-}" == "--gnome" ]]; then
        gnome=1
        shift
        set -- tests/integration/test_gnome_session.py "$@"
    fi

    # -noreset: without it Xvfb resets whenever its last client disconnects, which wipes the
    # RandR monitors set below (each xrandr call is a short-lived client).
    Xvfb "$TEST_DISPLAY" -screen 0 2560x2520x24 -nolisten tcp -noreset &
    pids+=("$!")
    wait_for "Xvfb" xrandr --query

    # The user's two-monitor layout (name prefixed with * marks the primary monitor).
    # DP-0 takes Xvfb's only output ("screen"); otherwise the server keeps an automatic
    # full-root monitor for that output next to the two user-defined ones.
    xrandr --setmonitor "*DP-0" 2560/597x1440/336+0+0 screen
    xrandr --setmonitor DP-3 1920/444x1080/249+315+1440 none
    xrandr --listmonitors

    if [[ -n "$gnome" ]]; then
        gnome-shell --x11 >"$REPO/gnome-shell.log" 2>&1 &
    else
        openbox &
    fi
    pids+=("$!")
    wait_for "the window manager" xprop -root _NET_SUPPORTING_WM_CHECK

    if [[ -z "$gnome" ]]; then # gnome-shell starts it
        /usr/libexec/at-spi-bus-launcher --launch-immediately &
        pids+=("$!")
    fi
    wait_for "the AT-SPI bus" dbus-send --session --print-reply \
        --dest=org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus.GetNameOwner string:org.a11y.Bus

    # Tests read GLASSHAND_TEST_DISPLAY only; DISPLAY is removed so it cannot be used.
    # --no-sync: the namespace has no network, the environment was synced beforehand.
    cd "$REPO"
    status=0
    env -u DISPLAY "GLASSHAND_TEST_DISPLAY=$TEST_DISPLAY" "GLASSHAND_GNOME=$gnome" \
        uv run --no-sync pytest -m "integration or regression" --no-cov "$@" || status=$?
    exit "$status"
    ;;
*)
    echo "unknown stage: $stage" >&2
    exit 2
    ;;
esac
