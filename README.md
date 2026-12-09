# Glasshand

Glasshand is a local MCP server (stdio, no network ports) that lets an AI agent operate your X11 desktop: list windows, take screenshots, click, scroll, drag, press keys and type, and launch allowlisted apps. Every action goes through an application allowlist, rate limits, an emergency stop and an audit log.

It is built never to repeat two historical failures of an earlier tool:

1. **Stuck keys**: background keyboard input left keys pressed and locked the keyboard. Glasshand runs a guardian process that journals every pressed key, releases them on stop, crash or timeout, and only sends input to the focused, allowlisted window.
2. **Orca / gnome-shell crash**: the earlier tool flipped GNOME's accessibility toggle, which started the Orca screen reader and ended the session. Glasshand never touches accessibility settings, gsettings, dconf or Orca (CI scans the source for them).

## Status

Phase 2 is done: guardian + worker processes, the tools `status`, `windows`, `screenshot`, `act` and `launch`, emergency stop, `release` and `stop` commands. Phase 3 (AT-SPI text view with the `view` tool, password-field detection) is in progress and phase 4 (packaging, real-desktop trial) are pending.

**Not yet recommended on a real desktop.** Use it only after the manual nested-session checklist in [docs/QUALITY.md](docs/QUALITY.md) section 6 passes.

## Requirements

- An **X11** session (not Wayland). The server needs the X extensions XTEST, XInputExtension 2, RANDR and X-Resource.
- Python 3.12+ and [uv](https://docs.astral.sh/uv/).
- No extra system packages at runtime: the X client is pure Python (`python-xlib`). Screen-lock detection uses the session D-Bus (`org.gnome.ScreenSaver`, read-only; if the service does not exist it is treated as "not locked").
- `DISPLAY` must name a local display such as `:0`; hosts (TCP) are refused.

## Install and develop

From a clone:

```
uv sync
uv run ruff check
uv run ruff format --check
uv run mypy --strict src tests
uv run pytest
```

There is no `glasshand` executable yet; run the CLI as `uv run python -m glasshand <command>` (from the clone), or with the clone's interpreter: `/path/to/clone/.venv/bin/python -m glasshand <command>`.

The integration and regression tests need Xvfb and a D-Bus session, so they run isolated through `scripts/ci-integration.sh`. It needs `sudo` and the apt packages listed at the top of the script, and re-executes itself in a network namespace without interfaces, a fresh session bus and its own Xvfb display `:99` with temporary XDG directories:

```
scripts/ci-integration.sh
```

Do not run it on a machine where you cannot use `sudo unshare -n`.

## Configuration

Path: `$XDG_CONFIG_HOME/glasshand/config.toml` (default `~/.config/glasshand/config.toml`; a relative `XDG_CONFIG_HOME` is ignored). There is no default allowlist: without the file the server refuses to start. Glasshand only reads the file; no tool can modify it.

The loader refuses to start unless:

- the config directory is owned by you and not group- or world-writable;
- the file is a regular file (a symlink is refused), owned by you, with mode exactly `0600`, and at most 1 MiB of valid UTF-8 TOML;
- every key is known and has the right type (unknown keys are errors).

```
mkdir -p ~/.config/glasshand && chmod 700 ~/.config/glasshand
install -m 600 /dev/null ~/.config/glasshand/config.toml
```

Minimal example allowlisting gedit:

```toml
[hotkeys]
# Emergency-stop chords; both are grabbed. Start is refused only if both grabs fail.
stop = ["ctrl+alt+shift+Pause", "ctrl+alt+shift+End"]

[apps.gedit]                     # the name is what the agent passes to `launch`
wm_class = "gedit"               # WM_CLASS of its windows
exe = "/usr/bin/gedit"           # absolute path of the process that owns the window
launch = ["/usr/bin/gedit"]      # argv for `launch`; no shell; launch[0] must be absolute
type_without_a11y = true         # allow typing without accessibility checks (see below)

[limits]                         # optional; values can only be lowered, never raised
act_per_s = 5
type_chars_per_s = 20

[policy]                         # optional; can only add to the built-in forbidden chords
extra_forbidden_chords = ["ctrl+alt+t"]
```

A window is allowed only if its WM_CLASS, its executable and its process (via X-Resource) all match an `[apps.*]` entry.

**`type_without_a11y`** (default `false`). Typing must never go into a password field. Phase 2 has no accessibility (AT-SPI) view, so it cannot tell what kind of field has the focus, and `type` steps are refused with `A11Y_UNAVAILABLE` for an app unless you set this flag for it. Setting it means you accept the risk for that app, so use it only for apps without password fields, like a plain text editor. Key chords (`key`) and pointer steps do not need it. Terminals and shells (xterm, gnome-terminal, kitty, bash and so on) can never have the flag; the config is rejected.

**Limits** (all optional; the default is also the ceiling, a larger value is an error): `act_per_s` (10), `act_burst` (20), `steps_per_batch` (50), `type_chars_per_s` (30), `clicks_per_s` (20), `screenshots_per_s` (2), `views_per_s` (4), `launches_per_s` (0.2), and the timeouts in seconds `x_request_timeout_s` (1), `atspi_call_timeout_s` (1.5), `view_timeout_s` (5), `screenshot_timeout_s` (3), `act_timeout_s` (30), `wait_step_timeout_s` (10), `launch_timeout_s` (15), `key_held_timeout_s` (1.5).

## MCP client setup

The client runs `glasshand serve`. The server reads `DISPLAY` from its environment, so make sure the client passes it (most do).

Claude Code:

```
claude mcp add glasshand -- uv run --project /path/to/glasshand python -m glasshand serve
```

Other clients (JSON):

```json
{
  "mcpServers": {
    "glasshand": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/glasshand", "python", "-m", "glasshand", "serve"],
      "env": { "DISPLAY": ":0" }
    }
  }
}
```

`XDG_RUNTIME_DIR` must also be set to an absolute path (it is in a normal desktop session); it holds the stop file and the held-keys journal.

## Using it

| Tool | What it does | Example |
|---|---|---|
| `status` | monitors, focused window, stop and user-activity flags, startup warnings | `{}` |
| `windows` | list allowed windows (`all: true` also lists the others, without titles) | `{"all": true}` |
| `view` | text view of a window's accessibility tree with element ids `e<n>` (`window`, `root`, `max_nodes`, `query`, `offset`); falls back to the window list without AT-SPI | `{"query": "save"}` |
| `screenshot` | PNG of a monitor, window or region; returns an id `s<n>` whose pixels `act` coordinates use | `{"window": "w2", "max_side": 1024}` |
| `act` | run 1-50 steps, stop at the first error, report what changed | `{"steps": [{"click": [200, 300]}, {"type": "hello"}, {"key": "ctrl+s"}]}` |
| `launch` | start an allowlisted app by name, return its window | `{"app": "gedit"}` |

`act` steps: `click` (`button`, `count`), `type`, `key`, `scroll` (`at`, `amount`), `drag`, `focus`, `wait`; `click`, `scroll.at` and `drag` take `[x, y]` or an element id from `view`. Options: `return` (`changes`, `none`, `view`, `screenshot`), `settle_ms`.

`launch` starts the configured argv exactly as written (nothing is added) with a rebuilt environment: only a fixed set of variables plus `DISPLAY` pass through, `NO_AT_BRIDGE` is never passed on, and `GNOME_ACCESSIBILITY=1`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1` and `ACCESSIBILITY_ENABLED=1` are set. That makes GTK3 and Qt apps register on the AT-SPI bus without any desktop setting; only the child process is affected. For Chromium or Electron apps, put `--force-renderer-accessibility` in the app's `launch` list yourself if you want it.

Errors arrive as one line, `error <CODE>: <message>` (inside `act`: `error STEP i/n CODE: message · done: k`). Codes an agent may see:

| Code | Meaning |
|---|---|
| `STOPPED` | emergency stop active; nothing works until you restart the bridge |
| `USER_ACTIVE` | you used the mouse or keyboard in the last 3 s; retry later |
| `SCREEN_LOCKED` | the screen is locked |
| `APP_NOT_ALLOWED` | the target window is not allowlisted, or another window covers the point |
| `PASSWORD_FIELD` | the target is a sensitive window |
| `FORBIDDEN_KEY` | chord is on the deny list |
| `A11Y_UNAVAILABLE` | typing refused without `type_without_a11y` |
| `FOCUS_CHANGED`, `STALE_ID`, `OFF_SCREEN`, `UNMAPPABLE_CHAR` | focus moved, window gone, point outside every monitor, character not typeable |
| `RATE_LIMITED` | includes retry-after in ms |
| `TIMEOUT`, `INVALID_ARGS`, `INTERNAL` | budget exceeded, bad arguments, bug (details only in the local log) |

## Safety and recovery

**Emergency stop.** Any of these stops the bridge at once: press **Ctrl+Alt+Shift+Pause** or **Ctrl+Alt+Shift+End** (the hotkeys from `[hotkeys] stop`), or run

```
uv run python -m glasshand stop
```

The guardian releases every key and mouse button, and every later action fails with `STOPPED`. Physical keyboard or mouse use also pauses the agent (`USER_ACTIVE`).

**A stop is latched until restart.** Removing the stop file alone does not clear it. To resume: delete `$XDG_RUNTIME_DIR/glasshand/STOP` (usually `/run/user/1000/glasshand/STOP`; `glasshand stop` prints the exact path), then restart the MCP server (reconnect the MCP client). Restart without deleting the file and it stops again at once.

**Stuck keys.** If a key or button seems stuck, switch to a TTY (Ctrl+Alt+F3) or log in over SSH and run:

```
DISPLAY=:0 uv run --project /path/to/glasshand python -m glasshand release
```

(or `DISPLAY=:0 /path/to/glasshand/.venv/bin/python -m glasshand release`; add `XDG_RUNTIME_DIR=/run/user/$(id -u)` over SSH). It releases the keys in the journal mirror, every modifier and mouse buttons 1-3. Releasing a key that is not down is harmless. The same cleanup runs on every bridge start.

**Audit log.** Every tool call and every `act` step is appended as JSON lines to `$XDG_STATE_HOME/glasshand/audit.jsonl` (default `~/.local/state/glasshand/audit.jsonl`; rotated at 10 MB, 5 files kept). Stops, forced releases and policy denials have level `security`. Typed text is recorded only as its length and character classes, and window titles are never recorded.

**Accessibility.** Glasshand never changes GNOME accessibility settings and never starts or touches Orca.

## Documents

- [docs/DESIGN.md](docs/DESIGN.md): architecture, tool API, errors, rate limits, configuration.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): assets, threats and mitigations.
- [docs/QUALITY.md](docs/QUALITY.md): tests, CI, branch policy, nested-session checklist.
- [docs/PHASES.md](docs/PHASES.md): the plan for phases 2 to 4.

## License

MIT, see [LICENSE](LICENSE).
