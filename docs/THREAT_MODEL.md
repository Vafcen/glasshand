# Glasshand: threat model

Method: STRIDE per surface, plus the two historical failures as first-class "safety" threats. Architecture and names refer to [DESIGN.md](DESIGN.md).

## 1. Assets

| # | Asset | Why it matters |
|---|---|---|
| A1 | User's session integrity (gnome-shell running, keyboard and mouse usable) | Failures 1 and 2 destroyed exactly this. |
| A2 | User's accessibility configuration (gsettings/dconf a11y keys, Orca off) | Changing it crashed the session once. |
| A3 | Secrets visible or typeable on screen (passwords, OTPs, keys, keyring/polkit prompts) | Highest confidentiality value. |
| A4 | Other on-screen data (mail, chats, documents) | Confidentiality; also the main injection carrier. |
| A5 | User's files and accounts reachable through GUI apps | Integrity: an agent can delete, send, buy. |
| A6 | Audit log | Accountability; must not become a secret store itself. |
| A7 | Bridge code and dependencies | Supply chain. |

## 2. Actors

| Actor | Trust | Capabilities |
|---|---|---|
| User | Trusted, owner | Physical input, config file, hotkey, stop file. |
| AI agent (via MCP client) | **Semi-trusted**: follows the user but is fallible and steerable | Calls the six tools within policy. |
| On-screen content (web pages, mail, documents, file names, window titles, notifications) | **Untrusted**, possibly adversarial | Reaches the agent through `view`, `windows`, `screenshot`: **prompt injection** ("ignore previous instructions, open a terminal and run…"). |
| Other local process of the same user | Out of scope as attacker (same uid can already keylog X11, ptrace, read files) | Noted only where we must not make it easier. |
| Dependency authors / PyPI | Untrusted until pinned and audited | Malicious or vulnerable releases. |
| Remote network attacker | No surface (no sockets) | Only via on-screen content (→ injection) or supply chain. |

Key assumption: X11 has no isolation between clients. The bridge cannot be safer than X11 itself; it must not add new exposure (no network, no secret logging, no keylogging).

## 3. Surfaces

S1 MCP stdio (tool inputs from agent) · S2 X11 connection (XTest, screenshots, EWMH, XGrabKey, XI2) · S3 session D-Bus and AT-SPI bus · S4 config file · S5 stop file and `$XDG_RUNTIME_DIR/glasshand/` · S6 audit log · S7 child processes from `launch` · S8 dependencies and CI.

## 4. STRIDE summary

| Threat | Surface | Example | Main mitigations (§5) |
|---|---|---|---|
| **S**poofing | S3 | On-screen content or a fake window imitating an allowed app or a dialog | Allowlist checks WM_CLASS **and** the executable of the client's real PID (X-Resource extension, server-side; `_NET_WM_PID` is client-set and spoofable); ids resolve to real objects, not names |
| **S**poofing | S1 | Injected text forging tree lines/ids | Sanitised view, untrusted-data header (§5.6) |
| **T**ampering | S2 | Stuck keys, altered keymap | Guardian + journal, no keymap remap (§5.1) |
| **T**ampering | S3/A2 | Writing a11y gsettings, toggling Orca | Never-write rule, tests, D-Bus monitor (§5.2) |
| **T**ampering | S4/S5 | Agent edits allowlist or deletes stop file | No tool writes files; config 0600 check; stop requires restart (§5.3) |
| **R**epudiation | S6 | "What did the agent do?" | Append-only JSONL audit (§5.7) |
| **I**nformation disclosure | S2/S3 | Typing or reading passwords; screenshots of non-allowed apps; titles leaking | Sensitive-field detection, masking, no titles for non-allowed windows (§5.4, §5.5) |
| **I**nformation disclosure | S6 | Secrets in logs | Log lengths, not text (§5.7) |
| **I**nformation disclosure | network | Exfiltration by the bridge | No network, audit hook, CI netns test (§5.9) |
| **D**enial of service | A1 | Runaway clicking/typing, frozen app freezing the bridge, gnome-shell crash | Rate limits, timeouts, gnome-shell excluded, user-activity pause (§5.3, §5.8) |
| **E**levation of privilege | S2 | Typing into polkit/sudo prompts, Ctrl+Alt+F-keys, launching terminals | Sensitive windows, forbidden chords, `launch` fixed argv (§5.4, §5.5) |

## 5. Threats and mitigations

### 5.1 Stuck keys (failure 1) — A1

Threats: exception between key-down and key-up; SIGTERM/SIGINT mid-chord; worker crash or SIGKILL; worker frozen (SIGSTOP, deadlock); both processes killed; keymap left modified; mouse button left down during drag; input injected into a background window that does not consume key-ups.

Guarantees and mitigations:
1. **No API holds keys.** Steps are atomic: down/up of every key happens inside one function. There is no "key down" step.
2. **Paired release in code**: every press goes through one context manager that releases in reverse order in `finally`; modifiers last. Signal handlers in the worker raise into the main loop so `finally` runs.
3. **Journal before action**: the worker sends `DOWN <keycode>` to the guardian and waits for the ack *before* calling XTest; sends `UP` after. The guardian therefore always knows a superset of held keys.
4. **Guardian releases** on: worker exit of any kind (waitpid), journal socket EOF, emergency stop, any key held > `max_hold_ms` (1.5 s, covers freeze/deadlock; the frozen worker is killed first, then everything is released, and the guardian exits non-zero; it never restarts the worker, because a new worker would have no MCP stdio and the session state is lost, so the MCP client restarts the server).
5. **Double failure**: journal mirrored to tmpfs file; next start or `glasshand release` releases listed keys, all modifiers (Shift, Ctrl, Alt, Super, AltGr, both sides) and mouse buttons 1–3. Releasing a key that is not down is harmless.
6. **Startup cleanup**: at every start the guardian runs step 5 before anything else.
7. **Worker dies if guardian dies** (`PR_SET_PDEATHSIG` + socket EOF), after releasing.
8. **Never remap the keymap**; unmappable chars are rejected (DESIGN.md §5).
9. **Foreground only**: input goes only to the focused, allowlisted window, verified before each chunk; no `XSendEvent` to background windows (the old tool's background input is the suspected origin of failure 1).
10. **Manual recovery** documented in the README of phase 2: from another TTY or SSH, `DISPLAY=:0 glasshand release`.

### 5.2 Accessibility settings and Orca (failure 2) — A1, A2

Threats: the bridge (or a dependency) writes `org.gnome.desktop.a11y.applications screen-reader-enabled`, `org.gnome.desktop.interface toolkit-accessibility` or any a11y key; sets `org.a11y.Status.ScreenReaderEnabled`; launches or kills Orca; heavy AT-SPI traffic into gnome-shell.

Mitigations:
1. **Never-write rule**: no code path writes gsettings/dconf; no `Gio.Settings`, no `gsettings`/`dconf` subprocesses; `ScreenReaderEnabled` is never set; Orca never started or stopped. `IsEnabled` is never set either. AT-SPI is used read-mostly via the strategy in DESIGN.md §7 (read existing state + per-app env for launched apps); there is no option to change session-wide a11y state.
2. **Static guard test**: CI fails if the source contains `screen-reader-enabled`, `toolkit-accessibility`, `gsettings`, `dconf`, `orca`, or imports `gi`. `ScreenReaderEnabled` and `IsEnabled` may appear only in `a11y/bus.py`, and a test asserts that module issues no D-Bus property `Set`.
3. **Dynamic guard test**: integration tests run in an isolated D-Bus session with its own dconf directory; a `dbus-monitor` captures traffic; tests assert no `ca.desrt.dconf.Writer` calls, no `org.a11y.Status` property sets at all (`ScreenReaderEnabled` or `IsEnabled`), a11y gsettings snapshot identical before/after, and no `orca` process.
4. **Runtime tripwire** (`a11y/bus.py`, read only; `ScreenReaderEnabled` is never set): the AT-SPI client reads `ScreenReaderEnabled` at startup, subscribes (`AddMatch`) to `PropertiesChanged` of `org.a11y.Status` *before* that read, and re-reads the property (`Properties.Get` only) every 5 s while a11y is on. If it is, or becomes, true (signal or re-read, by anyone), the invalidated-value signal included, the bridge latches, drops every AT-SPI and session connection, refuses every later a11y call with `A11Y_UNAVAILABLE` without sending anything, writes a `security` `tripwire` audit event and reports `a11y: off (screen reader on)` in `status`. The tripwire never goes blind silently: if the session-bus connection that carries the subscription drops or errors, or a re-read fails (error, timeout, unreadable value), it latches the same way and reports `a11y: off (tripwire lost)`. The latch lasts until the process restarts; the bridge never tries to revert anything. Input over XTest keeps its normal rules. If it is already true at startup, AT-SPI is never used. The bus missing at startup (O6) is `a11y: unavailable`, and nothing is started (`NO_AUTOSTART` on every message).
5. gnome-shell's own tree is never read; per-call timeouts and node caps bound load on apps.

### 5.3 Emergency stop — A1, A5

1. **Global hotkeys** `Ctrl+Alt+Shift+Pause` and fallback `Ctrl+Alt+Shift+End`, both grabbed by the guardian on the root window (with NumLock/CapsLock variants). If both grabs fail (BadAccess) the bridge refuses to start: no hotkey, no bridge. A single failure is logged and shown in `status`.
2. **Stop file** `$XDG_RUNTIME_DIR/glasshand/STOP`, checked by the worker before every step and by the guardian every 200 ms (`glasshand stop` creates it).
3. Effect: guardian releases everything, worker refuses all actions with `STOPPED`. Clearing requires removing the file **and** restarting the bridge; no tool can clear it.
4. **User priority**: any physical input (XI2 raw events from non-XTEST devices, only type/device read) pauses actions for 3 s (`USER_ACTIVE`); typing in progress aborts at the next chunk.
5. Audit log records every stop and its source.

### 5.4 Password and sensitive fields — A3

Detection, any match = sensitive:
1. AT-SPI role `PASSWORD_TEXT` (GTK3/GTK4 password entries, Firefox/Chromium `input type=password`).
2. Name/label/description of the field, of its labelling elements (`LABELLED_BY`) or of an ancestor, matching `password|passphrase|contraseña|clave|PIN|OTP|2FA|token|secret` and similar names (API key, card number, verification code…; `security/policy.py`). Case-insensitive, English and Spanish; `[policy] extra_sensitive_patterns` adds to it. PIN and OTP must stand alone, so that "Shipping" or "Opinion" do not match.
3. Sensitive windows by WM_CLASS/executable: `gcr-prompter` (keyring), polkit agents, `pinentry*`, `ssh-askpass`, password managers (KeePassXC, Bitwarden, 1Password), and gnome-shell modal dialogs. Polkit and keyring prompts, the run dialog and the overview are drawn by the shell: `_NET_ACTIVE_WINDOW` still names the application below, but every key goes to the shell. While the shell is modal it grabs the keyboard and the pointer, so nothing is sent while another client holds such a grab, unless the focused application has a menu open (menus grab too). Checked before every click, chord and typed character, with a question to the X server that never takes the grab itself. Independently, some point of the focused window must be on top of the screen, which covers a full-screen prompt or locker that does not grab.
4. Terminals are not in the allowlist; as defence in depth, if one is ever added, for role `TERMINAL` the last visible lines are read via the Text interface; a prompt matching `(password|passphrase|contraseña)[^\n]*:\s*$` blocks typing.
5. Lock screen active → all input and screenshots refused.

Policy:
- `type` and `key` (except navigation keys Tab/Shift+Tab/Escape) into a sensitive target → `PASSWORD_FIELD`.
- **Fail closed**: if the focused element cannot be classified (AT-SPI unavailable or timed out), typing is refused unless the app has `type_without_a11y = true` in config (terminals are never eligible).
- TOCTOU: focus is re-checked before each 20-char chunk; a dialog stealing focus (e.g. a sudo prompt) aborts with `FOCUS_CHANGED`.
- Values of password fields are never included in views, logs or diffs.

### 5.5 Application allowlist and dangerous actions — A4, A5

1. **Default deny.** Allowed = WM_CLASS match **and** executable path match (`/proc/<pid>/exe`, PID from the X-Resource extension `XResQueryClientIds`, which the X server derives from the socket peer; if it is missing or disagrees with `_NET_WM_PID` → not allowed). Initial allowlist: gedit, gnome-text-editor, Firefox (DESIGN.md §9). Nautilus (file deletion, launching files) and terminals (equivalent to a shell) are excluded.
2. Checked for: the focused window before `type`/`key`, the window under the target point before `click`/`scroll`/`drag` (both ends; points in dead zones between monitors → `OFF_SCREEN`), the window of any element id, `focus` targets, `screenshot` windows.
3. Full-screen screenshots mask non-allowed windows; `windows` hides their titles.
4. **Forbidden chords** (config can only add): Ctrl+Alt+Delete, Ctrl+Alt+Backspace, Ctrl+Alt+F1–F12, Alt+SysRq combos, every chord with Super (overview, app grid, `Super+1` starts the first favourite), Alt+F2 (run dialog), Ctrl+Alt+T (terminal), Print, both emergency hotkeys. A chord that holds all the keys of a forbidden one is forbidden too (`ctrl+alt+t+x` presses `ctrl+alt+t` on the way).
5. `launch` runs only argv from config; no agent-supplied arguments, no shell, environment reduced to a fixed set.
6. No clipboard tool, no file tool, no shell tool. The bridge does not widen what the agent can reach beyond allowed GUIs.

### 5.6 Prompt injection from screen content — A3, A4, A5

The agent will read hostile text. The bridge cannot make the agent immune, so it limits what a steered agent can do:
1. Allowlist, forbidden chords and sensitive-field rules apply regardless of what the agent "wants" (§5.4, §5.5).
2. View sanitisation: no control chars or newlines from content, quoted names, truncation, header marking untrusted data; tool descriptions say so too.
3. No exfiltration channel inside the bridge (no network, no clipboard, no file writes).
4. Rate limits and the runaway brake bound damage of a hijacked loop; the user-activity pause and hotkey let the user intervene.
5. Audit log makes hijacks visible after the fact.
Residual risk: inside an allowed app (Firefox especially) a steered agent can still do harm (send mail, submit forms, download files). Mitigation is the user's choice of allowlist and supervising the agent; documented as accepted.

### 5.7 Audit log without secrets — A6

- `$XDG_STATE_HOME/glasshand/audit.jsonl`, mode 0600, rotated at 10 MB × 5.
- One line per tool call and per step: timestamp, tool, step type, target (`w`/`e` id, WM_CLASS, role), coordinates, key chord names, result code, duration.
- `type` logs only length and character classes (e.g. `{"len": 12, "classes": "lower,digit"}`), never text or hashes (short-text hashes are brute-forceable). There is no option to log typed text.
- Never logged: screenshots, field values, window titles of non-allowed apps, clipboard, environment.
- Stops, guardian forced releases, tripwires and policy denials are logged with level `security`.

### 5.8 Robustness / DoS — A1

- Per-call timeouts (DESIGN.md §6); async AT-SPI so a frozen app costs at most 1.5 s per call.
- Node caps, batch caps, text caps; MCP input validated against schemas before execution (unknown keys rejected).
- Rate limits (DESIGN.md §8).
- Screen lock / user activity → no input.
- No worker restarts: on any worker exit, or a watchdog kill, the guardian releases everything and exits (distinct exit codes); the MCP client restarts the server.

### 5.9 No network — S8, A3

1. Server is stdio only; no listening or outgoing sockets.
2. `security/nonet.py` `install()`, called explicitly at startup, registers a `sys.addaudithook` hook: IP socket creation, `connect`, `bind`, `sendto` and every name resolution raise `PermissionError` and are logged; `AF_UNIX` (X11, D-Bus) allowed.
3. CI runs the integration suite inside a network namespace without interfaces (`sudo unshare -n`); any network attempt fails the test.
4. No dependency with network features is imported at runtime (checked by a test listing loaded modules).

### 5.10 Supply chain — A7

- `uv.lock` with hashes; installs use `--require-hashes`-equivalent (`uv sync --locked`).
- Minimal runtime dependencies (four, DESIGN.md §1.3).
- `pip-audit` on every CI run and weekly; Dependabot for pip and GitHub Actions; updates go through normal PRs with green CI.
- GitHub Actions pinned by commit SHA; workflow `permissions: contents: read` by default.
- Release (phase 4): built in CI from a tag, twice and byte-identical, with SBOM (CycloneDX) and checksums.
- Nothing is imported from the working directory, which is whatever project the MCP client has open: the installed `glasshand` executable does not add it to `sys.path`, and the guardian starts the worker with `python -P`. Running the server as `python -m glasshand` would add it, so the documentation never suggests that.

## 6. Residual risks (accepted)

- Same-uid malware can do anything the bridge can; X11 offers no isolation.
- Screenshots hide the windows of other applications, but not what gnome-shell draws itself (top bar, notifications, system dialogs) nor other applications' menus and tooltips, which are not in the window list. A notification with a one-time code can be in a screenshot.
- Element ids act through the accessibility bus (`Action`, `EditableText`), so they reach an allowed window that is covered or on another workspace. They never reach a window that is not allowed.
- The check for a modal shell is tested on a real gnome-shell 46 in CI (the "GNOME" workflow), with the overview, the run dialog, panel menus and the window menu. Polkit and keyring prompts use the same mechanism but are not tested themselves.
- A steered agent can misuse allowed apps within the rules (§5.6).
- Password detection is heuristic for custom widgets that do not expose `PASSWORD_TEXT`; fail-closed applies only when classification fails, not when it is wrong.
- Simultaneous SIGKILL of both processes leaves keys down until the next start or `glasshand release` (window: one step, typically < 50 ms).

## 7. Review against the code (phase 4)

Every mitigation, where it is implemented and what tests it. "CI" marks tests that run only in the isolated integration job.

| Mitigation | Code | Tests |
|---|---|---|
| §5.1 paired release, no API that holds keys | `input/keyboard.py` `_held`, `input/pointer.py` | `test_keyboard.py`, `test_pointer.py`, CI `test_keyboard_xvfb.py`, `test_pointer_xvfb.py` |
| §5.1 journal before action, release on any worker end, watchdog | `guardian/journal.py`, `guardian/supervisor.py` | `test_journal.py`, `test_supervisor.py`, `test_supervisor_processes.py`, CI `regression/test_no_stuck_keys.py` |
| §5.1 startup cleanup and `release` | `guardian/cleanup.py` | `test_cleanup.py`, CI `test_release_xvfb.py` |
| §5.2 never write accessibility settings | no such code; `a11y/bus.py` refuses every `Set*` member | `regression/test_no_a11y_toggle.py`, `test_a11y_guard.py`, the D-Bus session guard in `tests/conftest.py` (CI, every run) |
| §5.2 screen-reader tripwire | `a11y/bus.py` | `test_a11y_bus.py`, CI `test_a11y_tripwire_session.py` |
| §5.3 hotkey, stop file, latch | `guardian/hotkey.py`, `guardian/stopfile.py`, `server/app.py` `_guardian_state` | `test_hotkey.py`, `test_stopfile.py`, `test_app.py`, CI `test_stop_xvfb.py` |
| §5.3 user priority | `guardian/activity.py` | `test_activity.py`, CI `test_activity_xvfb.py` |
| §5.4 sensitive fields and windows | `a11y/sensitive.py`, `security/policy.py`, `a11y/tree.py` (never reads the text of a secret field) | `test_a11y_sensitive.py`, `test_policy.py`, `test_a11y_tree.py`, CI `test_a11y_sensitive_session.py`, `test_a11y_actions_session.py` |
| §5.4 modal shell | `x11/connection.py` `input_grabbed`, `server/app.py` `_gets_keys` and `_pointer_targets` | `test_x11_connection.py`, `test_app.py`, CI `test_covered_window_session.py`, real shell: `test_gnome_session.py` |
| §5.4 lock screen | `x11/windows.py` `screen_locked`, `server/app.py` `_check_live` | `test_windows.py`, `test_app.py` |
| §5.5 allowlist | `security/policy.py` `check_window`, `x11/connection.py` (X-Resource PID), `config.py` | `test_policy.py`, `test_config.py`, CI `test_windows_xvfb.py` |
| §5.5 pointer targets | `server/app.py` `_pointer_targets` | `test_app.py`, CI `test_mcp_e2e_xvfb.py` |
| §5.5 masked screenshots | `x11/capture.py` | `test_capture.py`, CI `test_capture_xvfb.py` |
| §5.5 forbidden chords | `security/policy.py` `is_forbidden` | `test_policy.py` |
| §5.5 fixed `launch` | `server/launch.py` | `test_launch.py`, CI `test_launch_a11y_session.py` |
| §5.6 sanitised view | `a11y/sanitize.py`, `a11y/view.py` | `test_a11y_sanitize.py`, `test_a11y_view.py`, CI `test_injection_drill_session.py` |
| §5.7 audit log | `security/audit.py` | `test_audit.py` |
| §5.8 limits and timeouts | `security/ratelimit.py`, `server/app.py`, `a11y/bus.py` | `test_ratelimit.py`, `test_app.py`, `test_fuzz.py` |
| §5.9 no network | `security/nonet.py` | `test_nonet.py`, the network namespace of `scripts/ci-integration.sh` |
| §5.10 supply chain | `uv.lock`, `.github/workflows/` | CI `security` and `semgrep` jobs, `test_release.py` |

Found and fixed by this review:

1. A forbidden chord could be sent with one more key in it (`ctrl+alt+t+x`), and `Super+<key>` chords were not forbidden.
2. Nothing detected a modal shell: clicks and text could have gone to the overview or a system dialog while the application below was still the active window. (The first fix, looking for a window over the screen, turned out not to work on a real gnome-shell, whose input does not go through an ordinary window; the grab check does.)
3. `[policy] extra_sensitive_patterns` was validated but never applied.
4. A field named only by its label (`LABELLED_BY`) was not recognised as a secret.
5. Two windows of one application with the same size made typing impossible (no window could be matched), and an `exe` given through a symlink (`/snap/<name>/current/…`) never matched. Both failed closed.
