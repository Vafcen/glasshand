# Glasshand

Glasshand is a local MCP server (stdio, no network ports) that lets an AI agent operate your X11 desktop: list windows, read a window's text, take screenshots, click, scroll, drag, press keys and type, and launch allowlisted apps. Every action goes through an application allowlist, password-field detection, rate limits, an emergency stop and an audit log.

It is built never to repeat two failures of an earlier tool:

1. **Stuck keys.** Background keyboard input left keys pressed and locked the keyboard. Glasshand runs a guardian process that journals every pressed key and releases them on stop, crash or timeout. Input goes only to the focused, allowlisted window.
2. **Orca / gnome-shell crash.** The earlier tool flipped GNOME's accessibility toggle, which started the Orca screen reader and ended the session. Glasshand never touches accessibility settings, gsettings, dconf or Orca. CI scans the source for them.

## Status

Version 0.1.0. Phases 1 to 3 are done: guardian and worker, emergency stop, the six tools below, the accessibility text view with element ids, `type into`, `wait until` and password-field detection. Phase 4 (security review and first release) is in progress.

**Not yet recommended on a real desktop.** Use it only after the nested-session checklist in the [user guide](docs/USER_GUIDE.md#12-nested-session-xephyr-checklist) passes, and then follow the [real-desktop trial protocol](docs/USER_GUIDE.md#11-real-desktop-trial-protocol).

## Requirements

- An **X11** session (not Wayland) with the extensions XTEST, XInputExtension 2, RANDR and X-Resource.
- Python 3.12+ and [uv](https://docs.astral.sh/uv/).
- No other system packages at runtime. The X client is pure Python.
- `DISPLAY` must name a local display such as `:0`. A host name (TCP) is refused.

## Quick start

1. From a clone, install it with the tested dependency versions, and put the `glasshand` command on your `PATH`:

   ```
   uv sync --locked --no-dev --no-editable
   ln -s "$PWD/.venv/bin/glasshand" ~/.local/bin/glasshand
   glasshand --version
   ```

2. Write the allowlist, `~/.config/glasshand/config.toml`, with mode `0600`. There is no default allowlist, and without the file the server refuses to start. Minimal example:

   ```toml
   [apps.text-editor]
   wm_class = "gnome-text-editor"
   exe = "/usr/bin/gnome-text-editor"
   launch = ["/usr/bin/gnome-text-editor"]
   ```

   `glasshand doctor` checks your setup and prints the `wm_class` and `exe` of every open window.

3. Add the server to your MCP client. For Claude Code:

   ```
   claude mcp add glasshand -- glasshand serve
   ```

4. **Test the emergency-stop hotkey before the agent does anything**: Ctrl+Alt+Shift+Pause, or Ctrl+Alt+Shift+End. The guide has the steps.

Everything else is in the **[user guide](docs/USER_GUIDE.md)**: the allowlist, connecting a client, the first session, stopping, resuming and stuck keys, the audit log, accessibility, known limits and troubleshooting.

## Tools

| Tool | What it does | Example |
|---|---|---|
| `status` | monitors, focused window, stop and user-activity flags, accessibility state, start-up warnings | `{}` |
| `windows` | list allowed windows (`all: true` also lists the others, without titles) | `{"all": true}` |
| `view` | text view of a window's accessibility tree with element ids `e<n>`; without AT-SPI it falls back to the window list | `{"query": "save"}` |
| `screenshot` | PNG of a monitor, window or region; returns an id `s<n>` whose pixels `act` coordinates use | `{"window": "w2", "max_side": 1024}` |
| `act` | run 1-50 steps, stop at the first error, report what changed | `{"steps": [{"click": "e12"}, {"type": "hello", "into": "e7"}, {"key": "ctrl+s"}]}` |
| `launch` | start an allowlisted app by name, return its window | `{"app": "text-editor"}` |

`act` steps: `click`, `type` (optionally `into` an element), `key`, `scroll`, `drag`, `focus`, `wait` (a time, or `until` an element or query appears). Points are `[x, y]` or an element id from `view`. Options: `return` (`changes`, `none`, `view`, `screenshot`) and `settle_ms`.

Errors arrive as one line, `error <CODE>: <message>`. The codes and what to do about them are in the [troubleshooting section](docs/USER_GUIDE.md#10-troubleshooting).

## Develop

```
uv sync
uv run ruff check
uv run ruff format --check
uv run mypy --strict src tests
uv run pytest
```

`pytest` skips the integration tests. They need Xvfb and a D-Bus session and run in CI through `scripts/ci-integration.sh`, which needs `sudo unshare -n`. Do not run it on a machine where you cannot use that.

## Documents

- [docs/USER_GUIDE.md](docs/USER_GUIDE.md): install, allowlist, safety, recovery, limits, troubleshooting, trial protocol.
- [docs/DESIGN.md](docs/DESIGN.md): architecture, tool API, errors, rate limits, configuration.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): assets, threats and mitigations.
- [docs/QUALITY.md](docs/QUALITY.md): tests, CI, branch policy, nested-session checklist.
- [docs/PHASES.md](docs/PHASES.md): the plan for phases 2 to 4.

## License

MIT, see [LICENSE](LICENSE).
