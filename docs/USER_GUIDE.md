# Glasshand: user guide

This guide is for the person who owns the desktop. You do not need to read the code. For the design and the threat model, see [DESIGN.md](DESIGN.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

Commands that only read the system are shown as they are. Commands that change something say so.

## Contents

1. [What Glasshand is](#1-what-glasshand-is)
2. [Install](#2-install)
3. [The allowlist](#3-the-allowlist)
4. [Connect an MCP client](#4-connect-an-mcp-client)
5. [Your first session](#5-your-first-session)
6. [Emergency stop, resume and stuck keys](#6-emergency-stop-resume-and-stuck-keys)
7. [The audit log](#7-the-audit-log)
8. [Accessibility](#8-accessibility)
9. [Known limits](#9-known-limits)
10. [Troubleshooting](#10-troubleshooting)
11. [Real-desktop trial protocol](#11-real-desktop-trial-protocol)
12. [Nested-session (Xephyr) checklist](#12-nested-session-xephyr-checklist)

## 1. What Glasshand is

Glasshand is a local MCP server. An AI agent talks to it and, through it, can look at your X11 desktop and operate it: list windows, read a window's text, take screenshots, click, scroll, drag, press keys, type and start apps. It listens on no network port. It talks to its MCP client over stdin and stdout only.

**Safety model, in one paragraph.** The agent can only act on applications you list in a config file (the allowlist). Every other window is refused, masked in screenshots and shown without its title. Typing into password fields, password prompts and password managers is refused. Some key chords (for example Ctrl+Alt+Delete, Ctrl+Alt+F1 to F12, Alt+F2, Ctrl+Alt+T and everything with Super) are always refused. A small separate process, the guardian, watches over the bridge. It releases every key and mouse button if anything goes wrong, and it listens for your emergency-stop hotkey. If you touch the mouse or keyboard, the agent pauses for 3 seconds. Rate limits bound a runaway loop. Everything the agent does is written to an audit log that never contains typed text or window titles. Glasshand never changes any desktop setting and never starts or stops the Orca screen reader.

Glasshand does not make the agent trustworthy. See [section 9](#9-known-limits) for what a misled agent can still do inside an app you allowed.

**Status.** Version 0.1.0. Glasshand has not yet been tried on a real desktop. Run the checks in [section 12](#12-nested-session-xephyr-checklist) and [section 11](#11-real-desktop-trial-protocol) before you rely on it.

## 2. Install

You need:

- An **X11** session. Wayland is not supported. To check, run `echo $XDG_SESSION_TYPE`. It must print `x11`.
- Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).
- The X extensions XTEST, XInputExtension 2, RANDR and X-Resource. Normal X11 desktops have them.

There is nothing else to install. The X client is pure Python.

Get the source with `git clone`, then, from the clone:

```
uv sync --locked --no-dev --no-editable
```

This installs Glasshand and exactly the dependency versions that were tested (each file is checked against its hash) into `.venv` of the clone. To have the `glasshand` command on your `PATH`, link it (`~/.local/bin` must be on your `PATH`):

```
ln -s "$PWD/.venv/bin/glasshand" ~/.local/bin/glasshand
```

Do not use `uv tool install` or `pip install` on the clone: they ignore the tested versions. Do not run it as `python -m glasshand` either: that would let files of the directory you are in stand in for its modules.

Check the install:

```
glasshand --version
```

It prints `glasshand 0.1.0`. The commands are `serve` (what the MCP client runs), `doctor` (checks your setup), `stop`, `release` and `--version`.

## 3. The allowlist

### 3.1 The config file

Path: `$XDG_CONFIG_HOME/glasshand/config.toml`. If `XDG_CONFIG_HOME` is not set (or is not an absolute path), it is `~/.config/glasshand/config.toml`.

There is no default allowlist. Without the file, Glasshand refuses to start. Glasshand only reads this file. No tool can change it.

Glasshand also refuses to start unless:

- the config directory is owned by you and is not group- or world-writable;
- the file is a regular file (not a symlink), owned by you, with mode exactly `0600`;
- the file is valid UTF-8 TOML and at most 1 MiB;
- every key is known and has the right type. Unknown keys are errors.

Create the file without overwriting an existing one (this changes your home directory):

```
mkdir -p ~/.config/glasshand
chmod 700 ~/.config/glasshand
touch ~/.config/glasshand/config.toml
chmod 600 ~/.config/glasshand/config.toml
```

### 3.2 An app entry

Each allowed app is a table `[apps.<name>]`. The name is what the agent passes to `launch`. These three keys are required:

| Key | Meaning |
|---|---|
| `wm_class` | The `WM_CLASS` of the app's windows. Matched without regard to case. |
| `exe` | The absolute path of the program that owns the window. A symlink is resolved when Glasshand starts. |
| `launch` | The command `launch` starts: a list, no shell, `launch[0]` must be an absolute path. The agent can never add arguments. |

A window is allowed only if **all** of these hold:

- its `WM_CLASS` (either of the two strings) matches an entry;
- the executable of its process equals that entry's `exe`;
- the X server reports a process id for the window's client;
- if the window also sets `_NET_WM_PID`, it is the same process id.

The process id comes from the X server (X-Resource), not from the window, so a window cannot claim to be someone else's.

### 3.3 Find the values for an app

Open the app, then run this in a terminal. It only reads: it sends no input and changes nothing.

```
glasshand doctor
```

It checks the config file and the environment, and lists every open window with the two values you need:

```
ok   config: allowed apps: none
ok   XDG_RUNTIME_DIR is set
ok   DBUS_SESSION_BUS_ADDRESS is set
ok   display :0: m1 2560x1440+0+0
windows:
     wm_class = "gnome-text-editor"  exe = "/usr/bin/gnome-text-editor"  not allowed (class_not_allowed)
```

Copy `wm_class` and `exe` as they are, quotes included. Run `glasshand doctor` again afterwards: the window must now say `allowed`.

If `exe` is `unknown`, Glasshand cannot see which program owns the window. This is always so for **Flatpak** apps, which are not supported. If `exe` ends with ` (deleted)`, the app was updated while it was running: close it, open it again and repeat.

### 3.4 Example entries

Typical values for Ubuntu 24.04 and Zorin OS 18. **Check each one with `glasshand doctor`.** They differ between installs.

```toml
[hotkeys]
stop = ["ctrl+alt+shift+Pause", "ctrl+alt+shift+End"]

[apps.text-editor]
wm_class = "gnome-text-editor"
exe = "/usr/bin/gnome-text-editor"
launch = ["/usr/bin/gnome-text-editor", "--new-window"]

[apps.calculator]
wm_class = "gnome-calculator"
exe = "/usr/bin/gnome-calculator"
launch = ["/usr/bin/gnome-calculator"]
```

The `[hotkeys]` table is optional. The two chords above are the default. It is shown so you can see the syntax.

**A web browser.** Add one only after the editor and the calculator work well. Give the agent a separate, signed-out profile, so that it cannot act with your accounts. For Brave (`/home/you` is your home directory):

```toml
[apps.brave]
wm_class = "brave-browser"
exe = "/opt/brave.com/brave/brave"
launch = ["/usr/bin/brave-browser-stable", "--force-renderer-accessibility", "--user-data-dir=/home/you/.config/glasshand-brave"]
```

Glasshand recognises an app, not a profile: it can also operate the windows of your own profile while they are open. Close them during a session with the agent. Reading web pages through accessibility has not been tested yet with real browsers.

**Snaps.** A snap runs from `/snap/<name>/<revision>/...`, and the revision changes at every update. Write `current` instead of the number: Glasshand resolves the link when it starts.

```toml
[apps.firefox]
wm_class = "firefox"
exe = "/snap/firefox/current/usr/lib/firefox/firefox"
launch = ["/snap/bin/firefox"]
```

After a snap update, restart the app and the bridge.

### 3.5 What must stay off the allowlist

Do not add:

- **Terminals and shells** (gnome-terminal, xterm, kitty, tmux and so on). Text typed into a terminal is run as a command. An agent in a terminal can do anything you can do. Glasshand does not stop you from listing a terminal. It only rejects the config if a terminal has `type_without_a11y = true`. Keeping terminals out is your job.
- **File managers** (Nautilus and others). They can delete and move files and open or run anything.
- **Password managers and prompts** (KeePassXC, Bitwarden, 1Password, the keyring prompt, polkit and `pinentry` dialogs). Glasshand refuses to type into or read these even if you list them, but they must not be on the list at all.

Also keep the list short. Everything visible in an allowed window can be sent to the agent, and the agent can act in it.

### 3.6 `type_without_a11y`

An optional boolean on an app entry. The default is `false`. Leave it out.

When Glasshand can read the app's accessibility tree, it checks the focused field before every typed chunk of 20 characters and refuses a password field. The flag has no effect then. It only matters when Glasshand **cannot** read the tree for that window: the app is not on the accessibility bus, the read times out, or accessibility is switched off (see [section 8](#8-accessibility)). Then:

- without the flag, `type` steps, and key steps other than Tab, Shift+Tab and Escape, are refused with `A11Y_UNAVAILABLE`;
- with the flag, they are allowed **with no check at all**. If a password field has the focus at that moment, the agent can type into it.

Since phase 3 detects password fields through accessibility, you normally do not need the flag. The only case for it is a plain editor with no password fields, where `view` shows no tree and you accept that. **Never set it for a browser.** Web pages have password fields. Terminals can never have it.

### 3.7 Limits

An optional `[limits]` table. Values can only be **lowered** from the defaults below. A larger value is an error.

| Key | Default | Meaning |
|---|---|---|
| `act_per_s` | 10 | `act` calls per second |
| `act_burst` | 20 | burst size for `act` calls |
| `steps_per_batch` | 50 | steps in one `act` |
| `type_chars_per_s` | 30 | characters typed per second |
| `clicks_per_s` | 20 | clicks per second |
| `screenshots_per_s` | 2 | screenshots per second |
| `views_per_s` | 4 | `view` calls per second |
| `launches_per_s` | 0.2 | one `launch` per 5 seconds |
| `x_request_timeout_s` | 1 | one X request |
| `atspi_call_timeout_s` | 1.5 | one accessibility call |
| `view_timeout_s` | 5 | one `view` |
| `act_timeout_s` | 30 | one whole `act` |
| `launch_timeout_s` | 15 | wait for a launched app's window |
| `key_held_timeout_s` | 1.5 | a key held down longer than this means the worker is frozen: the guardian kills it and releases everything |

Three limit hits in a row within 10 seconds also pause the bridge for 10 seconds.

### 3.8 Extra rules

```toml
[policy]
extra_forbidden_chords = ["ctrl+q"]
extra_sensitive_patterns = ["mot de passe", "^iban$"]
```

`extra_forbidden_chords` are refused in addition to the built-in list. `extra_sensitive_patterns` are regular expressions (upper and lower case are the same): a field whose name, label or description matches one is treated like a password field. Neither can remove a built-in rule. Your stop-hotkey chords are refused for the agent too.

## 4. Connect an MCP client

The client runs `glasshand serve`. The server needs these in its environment:

- `DISPLAY`, a local display such as `:0`. A host name (TCP) is refused.
- `XDG_RUNTIME_DIR`, an absolute path such as `/run/user/1000` (use `id -u` for your number). It holds the stop file and the held-keys journal.
- `DBUS_SESSION_BUS_ADDRESS`, your session bus. Without it Glasshand cannot ask whether the screen is locked, and it fails closed: every action fails with `SCREEN_LOCKED`.

A client started from a terminal in your desktop session usually has all three. A client started some other way may not.

Use the full path of the executable if your client's `PATH` is short. `command -v glasshand` prints it.

**Claude Code:**

```
claude mcp add glasshand -- glasshand serve
```

**Other clients (JSON):**

```json
{
  "mcpServers": {
    "glasshand": {
      "command": "glasshand",
      "args": ["serve"],
      "env": {
        "DISPLAY": ":0",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"
      }
    }
  }
}
```

Change `1000` to your user id, and check that the bus address matches `echo $DBUS_SESSION_BUS_ADDRESS` in your session.

If a client keeps the server's stderr, that is where Glasshand writes its start-up refusals and its log. There is no other log file.

## 5. Your first session

Do these in order. Do not skip step 3.

1. **Write the config** ([section 3](#3-the-allowlist)). Start with one app, for example the text editor, and run `glasshand doctor` until it shows no `FAIL`.
2. **Connect the client** ([section 4](#4-connect-an-mcp-client)) and ask the agent to call `status`. A healthy answer looks like this:

   ```
   glasshand 0.1.0 · m1* 2560x1440+0+0 · focus w2 "gnome-text-editor" on m1 (allowed) · stopped: no · user active: no · a11y: on
   ```

   The monitors, focus and a11y part depend on your desktop. If the server did not start, the client shows why. See [section 10](#10-troubleshooting). Any extra `warning:` at the end of the line must be understood before you continue. A line such as `warning: stop hotkey 'ctrl+alt+shift+End' not grabbed: ...` means that one chord does not work.

3. **Test the emergency stop first, before the agent does anything.** Have the agent call `status` and check `stopped: no`. Press **Ctrl+Alt+Shift+Pause** (or the chord you configured). Call `status` again. It must say `stopped: yes`. Ask the agent for any `act`. It must fail with `STOPPED`. Then restart the bridge ([section 6](#6-emergency-stop-resume-and-stuck-keys)). Repeat with the second chord (**Ctrl+Alt+Shift+End**) and with `glasshand stop`. If a chord does nothing, your desktop or another program is using it. Choose another chord in `[hotkeys]` and test again. **Do not continue until a hotkey works.**

4. **Give the agent a small, safe job.** Save your own work first. Use a new, empty document. For example: "launch the text editor, type one sentence, and tell me what you see." Keep a hand near the hotkey.

5. **Stay off the mouse and keyboard while the agent works.** Any physical input pauses the agent for 3 seconds and its next step fails with `USER_ACTIVE`. That is by design. It lets you take over at any moment.

6. **Look at the audit log afterwards** ([section 7](#7-the-audit-log)).

7. Add apps one at a time. Test each.

Remember that what is on screen in an allowed window, including titles and text, is sent to your MCP client and its AI model.

## 6. Emergency stop, resume and stuck keys

### Stop

Any of these stops the bridge at once:

- press **Ctrl+Alt+Shift+Pause** or **Ctrl+Alt+Shift+End** (or the chords in `[hotkeys] stop`);
- run `glasshand stop` from a terminal of your session (it needs the same `XDG_RUNTIME_DIR` as the server). It creates `$XDG_RUNTIME_DIR/glasshand/STOP` and prints the exact path. The guardian looks for this file every 200 ms.

The guardian releases every key and mouse button. From then on every action fails with `STOPPED`. `status` still answers and shows `stopped: yes`.

### Resume

A stop is **latched**. It does not clear by itself, and removing the file alone does not clear it.

1. If you used `glasshand stop`, delete the stop file (the path is what `glasshand stop` printed, usually `/run/user/1000/glasshand/STOP`). A hotkey stop makes no file.
2. Restart the bridge: disconnect and reconnect the server in your MCP client, or restart the client.

If you restart without deleting the file, the bridge stops again at once.

### Stuck keys

If a key or mouse button seems stuck, switch to a text console (Ctrl+Alt+F3) or log in over SSH, and run:

```
DISPLAY=:0 XDG_RUNTIME_DIR=/run/user/$(id -u) glasshand release
```

You can also give the display as `glasshand release --display :0`. The command releases every key listed in the journal mirror, every modifier key and mouse buttons 1 to 3. Releasing a key that is not down is harmless. It prints `released N keys and M buttons, K failures`. It exits with 0 when nothing failed, 1 when something failed and 2 when no display was given.

The same cleanup runs every time the bridge starts.

### What `glasshand serve` returns when it ends

These matter if your client shows the exit status.

| Code | Meaning |
|---|---|
| 0 | the worker ended normally, or was stopped by a signal the guardian passed on |
| 1 | the start was refused (bad `DISPLAY`, bad config, no X connection, both hotkeys failed) |
| 2 | the worker failed |
| 3 | a key was held longer than `key_held_timeout_s`: the worker was killed and everything released |
| 4 | the guardian could not release the held keys. Run `glasshand release` |

The worker is never restarted. The MCP client has to start the server again.

## 7. The audit log

Path: `$XDG_STATE_HOME/glasshand/audit.jsonl`, by default `~/.local/state/glasshand/audit.jsonl`. It is a JSON-lines file with mode 0600. At 10 MB it rotates to `audit.jsonl.1`, up to `audit.jsonl.5`. The oldest is deleted.

Every tool call and every `act` step is one line. Typed text is recorded only as its length and character classes (`lower`, `upper`, `digit`, `space`, `punct`, `other`). Window titles of any window, field contents, screenshots and the clipboard are never recorded. Stops, forced releases, policy denials and tripwires have `"level":"security"`.

A line looks like this:

```
{"ts":"2026-12-09T10:15:02.114Z","level":"info","tool":"act","step":"type","typed":{"len":11,"classes":"lower,space"},"target":{"w":"w2","class":"gnome-text-editor"},"result":"OK","ms":412}
```

`result` is `OK` or an error code.

Useful `jq` lines:

```
# the last 20 records
tail -n 20 ~/.local/state/glasshand/audit.jsonl | jq -c .

# everything security-related
jq -c 'select(.level == "security")' ~/.local/state/glasshand/audit.jsonl

# how often each result happened
jq -r .result ~/.local/state/glasshand/audit.jsonl | sort | uniq -c | sort -rn
```

## 8. Accessibility

Glasshand reads the accessibility tree of apps to give the agent a cheap text view (`view`), to click by element id, to type into a named field and to detect password fields.

**Glasshand never changes any accessibility setting.** It does not write gsettings or dconf. It does not set `ScreenReaderEnabled` or `IsEnabled`. It does not start or stop Orca. A test in the repository scans the source for these names to make sure of this.

### Which apps show a tree

Whether an app registers on the accessibility bus depends on its toolkit:

- GTK4 and Qt6 apps register by default.
- GTK3 apps, Firefox and Chromium-based apps register when the session's accessibility flag is on, or when they were started with the right environment.

Apps you start with `launch` get that environment for that one process: `GNOME_ACCESSIBILITY=1`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, `ACCESSIBILITY_ENABLED=1`, and `NO_AT_BRIDGE` is removed. Nothing session-wide changes. `launch` starts exactly the argv in your config and adds nothing to it. For a Chromium or Electron app, add `--force-renderer-accessibility` to that app's `launch` list yourself if you want it.

### When `view` is empty

`view` then answers with `accessibility unavailable; use screenshot`, or `(accessibility tree not available)`. What to do:

1. Ask for `status` and read the `a11y:` part (below).
2. If it says `a11y: on`, the app is probably not on the bus. Close it and start it again with `launch`.
3. For a Chromium or Electron app, add `--force-renderer-accessibility` to its `launch` list.
4. If it still shows nothing, the agent can use `screenshot` and pixel coordinates. Typing then follows [section 3.6](#36-type_without_a11y).

### `status` and the a11y part

| Text | Meaning |
|---|---|
| `a11y: on` | Glasshand is connected to the accessibility bus. |
| `a11y: unavailable` | There is no accessibility bus. Nothing was started. |
| `a11y: off (screen reader on)` | The screen reader was turned on, by you or something else. See below. |
| `a11y: off (tripwire lost)` | Glasshand lost sight of the screen-reader setting and shut accessibility off to be safe. |

### The screen-reader tripwire

A screen reader running together with an automation tool once crashed the GNOME session. So Glasshand watches the `ScreenReaderEnabled` setting, read only. If it is on at start, or turns on while Glasshand runs, Glasshand stops all accessibility traffic at once, writes a `security` audit record and reports `a11y: off (screen reader on)`. The state stays until you restart the bridge. Glasshand does not turn the screen reader off. If you did not mean to run one, turn it off yourself in GNOME settings, then restart the bridge.

While accessibility is off, `view` gives only the window list, element ids, `type into` and `wait until` fail with `A11Y_UNAVAILABLE`, and typing follows [section 3.6](#36-type_without_a11y). Mouse and key input over X keeps working under the usual rules.

## 9. Known limits

- **X11 only.** Wayland is not supported.
- **Characters that cannot be typed.** Glasshand never changes your keyboard layout. A character with no key in your current layout is refused with `UNMAPPABLE_CHAR` before any key is pressed. The clipboard is not used. One `type` step takes 1 to 2000 characters.
- **Password detection is a heuristic.** A field is refused if its accessibility role is a password entry, or if its name, description or the name of a parent contains words such as password, passphrase, contraseña, PIN, OTP, 2FA, token, secret, API key, CVV or card number. Anything that cannot be classified counts as sensitive. But a custom field that looks like a normal text field, has an ordinary name and does not report itself as a password entry can pass. A field that is named only by a separate label next to it is recognised when the app tells the accessibility bus about that label, and not otherwise.
- **The agent can still do harm inside an allowed app.** Anything you can do in an allowed browser, the agent can do: send a message, submit a form, buy something, download a file, log out, open any site you are signed in to. Dialogs of an allowed app count as the app, so a Save As dialog lets the agent write files. Prompt injection from a web page or document can steer the agent. The allowlist, the forbidden chords and the password rules still apply, but nothing stops a steered agent from misusing a legitimate app. Choose the list with this in mind and watch the agent.
- **What is on screen reaches the agent and its provider.** Text views, window titles of allowed windows and screenshots of allowed windows are sent to your MCP client. Windows that are not allowed are masked in full-screen screenshots, and `windows` hides their titles. **What the desktop itself draws is not masked**: the top bar, notifications, and other apps' menus and tooltips. Turn on Do Not Disturb while the agent works, so that a message or a one-time code does not end up in a screenshot.
- **X11 does not isolate programs of one user from each other.** Glasshand opens no network access and keeps no secrets, but it cannot be safer than X11. Another program of yours can already read your keystrokes.
- **A click needs the allowed window on top.** A click, scroll or drag is refused unless the window on top at that point is the allowed one. A menu, tooltip or notification that covers the point makes the step fail with `APP_NOT_ALLOWED`.
- **Open context menus.** While an app's menu is open, keys other than Tab and Escape are usually refused (`PASSWORD_FIELD`, reason `unknown`): the app does not say what has the focus. The agent clicks the menu item instead.
- **No Super key.** Every chord with the Super key is refused, so the agent cannot use desktop shortcuts.
- **Layouts with another alphabet** (for example Cyrillic): use a Latin layout while the agent works. Ctrl and Alt shortcuts with non-Latin letters are refused.
- **Two processes killed at once** (for example by the out-of-memory killer) can leave a key down until the next start or until you run `glasshand release`.

## 10. Troubleshooting

### Errors the agent sees

Each error is one line: `error <CODE>: <message>`. Inside `act` it is `error STEP i/n CODE: message · done: k`, where `k` steps finished.

| Code | Usual cause | What to do |
|---|---|---|
| `STOPPED` | Emergency stop is active. | [Resume](#resume). |
| `USER_ACTIVE` | You used the mouse or keyboard in the last 3 seconds. | Wait and retry. Keep your hands off. |
| `SCREEN_LOCKED` | The screen is locked, or Glasshand cannot reach the session bus and fails closed. | Unlock. If the screen is not locked, check `DBUS_SESSION_BUS_ADDRESS` in the server's environment ([section 4](#4-connect-an-mcp-client)). |
| `APP_NOT_ALLOWED` | The window is not on the allowlist, no window has focus, the app name given to `launch` is not in the config, or something covers the window or the point (another window, the overview, a system dialog). | Run `glasshand doctor` ([section 3.3](#33-find-the-values-for-an-app)). Look for a window or a system dialog on top. |
| `PASSWORD_FIELD` | The target is a password field, a sensitive window (keyring or polkit prompt, `pinentry`, a password manager) or could not be classified while accessibility was working. | Do not work around it. Type secrets yourself. |
| `FORBIDDEN_KEY` | The chord is on the deny list (or contains a chord that is), or in `extra_forbidden_chords`. | Use another way. |
| `A11Y_UNAVAILABLE` | Typing or a key press without a readable accessibility tree and without `type_without_a11y`, or an element id or `wait until` while accessibility is off. | See [section 8](#8-accessibility) and [section 3.6](#36-type_without_a11y). |
| `FOCUS_CHANGED` | Focus moved to another window while typing. | Retry. Find out what took the focus. |
| `STALE_ID` | The window or element no longer exists. | Ask for a new `windows` or `view`. |
| `OFF_SCREEN` | The point is on no monitor (a dead zone of the root window). | Use a point on a monitor. |
| `UNMAPPABLE_CHAR` | A character has no key in your layout. | Change the text. |
| `RATE_LIMITED` | A limit was hit. The message has the retry-after in ms. | Slow down. Three hits in a row pause the bridge for 10 seconds. |
| `TIMEOUT` | A budget ran out: `act` (30 s), a `wait` (10 s), or `launch` (15 s without a new window). | Check the app. Retry. |
| `INVALID_ARGS` | A bad argument, or an element that is not visible or is disabled. | Fix the call. |
| `INTERNAL` | A bug. Details are only in the server's stderr, never sent to the agent. | Look in the client's server log. Report it. |

### The server does not start

The server writes one line to stderr and exits with code 1.

| Message | Cause |
|---|---|
| `DISPLAY must name a local X display such as ':0'` | `DISPLAY` is unset or is a host name. |
| `refusing to start: config file not found: create ...` | No config file. |
| `refusing to start: config file ... must have mode 0600, found ...` | Run `chmod 600` on the file. |
| `refusing to start: config directory ... must not be group- or world-writable` | Run `chmod 700` on the directory. |
| `refusing to start: ... unknown key(s) in ...` | A misspelled key. |
| `refusing to start: ... exceeds the default ...; limits can only be lowered` | A limit is above its default. |
| `refusing to start: ... is a terminal; type_without_a11y is never allowed for terminals` | Remove the flag, and the terminal from the list. |
| `refusing to start: XDG_RUNTIME_DIR is not set to an absolute path` | Set it in the client's server environment. |
| `refusing to start: no emergency-stop hotkey could be grabbed: ...` | No stop chord could be grabbed (another program holds them, or a key is not on your keyboard). Choose other chords. |
| `refusing to start: X display ... has no XTEST extension` | The X server lacks XTEST. |

### An app's window shows `[not allowed]`

Ask for `windows` with `{"all": true}`. A window that is not allowed shows no title and no reason. Run `glasshand doctor` with the app open. The reason is at the end of the window's line:

| Reason | Meaning |
|---|---|
| `class_not_allowed` | No entry has this `wm_class`. |
| `exe_mismatch` | An entry has this `wm_class` but another `exe`. Also if `exe` is `unknown` (a Flatpak app) or ends in ` (deleted)`. |
| `xres_pid_missing` | The X server does not know which process owns the window. |
| `pid_mismatch` | The window claims to belong to another process. It is refused. |

### Something is stuck

Keys: see [Stuck keys](#stuck-keys). The audit log tells you what the agent did last ([section 7](#7-the-audit-log)).

## 11. Real-desktop trial protocol

This is the first trial of Glasshand on your real desktop. It checks the two things that went wrong before: stuck keys and a changed accessibility setting. The `gsettings` commands below only **read**. You run them yourself. Glasshand never runs them.

Pass criteria: no stuck keys, gnome-shell kept running, accessibility settings unchanged.

Do this only after the nested-session checklist ([section 12](#12-nested-session-xephyr-checklist)) has passed.

### Before

- [ ] Save and close your own work. Close apps you do not need.
- [ ] The config lists two or three harmless apps, for example the text editor and the calculator, and `glasshand doctor` says `allowed` for each of them.
- [ ] Do Not Disturb is on.
- [ ] Make a folder for the records: `mkdir -p ~/glasshand-trial`
- [ ] Save the accessibility and interface settings:

  ```
  for s in $(gsettings list-schemas | grep -E '^org\.gnome\.desktop\.(a11y|interface)'); do
    gsettings list-recursively "$s"
  done | sort > ~/glasshand-trial/before.txt
  ```

- [ ] Note that Orca is not running, and the gnome-shell process id:

  ```
  pgrep -x orca || echo "orca not running"
  pgrep -x gnome-shell
  ```

  Write the gnome-shell number down.

- [ ] Connect the client. `status` shows `stopped: no`, no `warning:`, and a monitor entry for **each** of your monitors.
- [ ] **Test the hotkey first** ([section 5](#5-your-first-session), step 3): both chords and `glasshand stop`. Restart the bridge afterwards.

### During (30 minutes)

- [ ] Run a mixed session: `launch` each allowed app, `view`, `screenshot`, click, type, key chords, scroll. Use both monitors.
- [ ] Ask the agent to try one forbidden thing, for example a password field or Ctrl+Alt+T. It must be refused.
- [ ] Touch the mouse once during a step. It must fail with `USER_ACTIVE`.
- [ ] With an allowed app focused, ask the agent to wait 5 seconds and then type. Meanwhile open the Activities overview with the mouse and leave it open. The typing must be refused with `APP_NOT_ALLOWED`, and must work again once the overview is closed.
- [ ] Note anything odd: a key that seemed to stay down, a frozen window, a desktop flicker.

### After

- [ ] Save the settings again and compare:

  ```
  for s in $(gsettings list-schemas | grep -E '^org\.gnome\.desktop\.(a11y|interface)'); do
    gsettings list-recursively "$s"
  done | sort > ~/glasshand-trial/after.txt
  diff ~/glasshand-trial/before.txt ~/glasshand-trial/after.txt && echo "unchanged"
  ```

  It must print `unchanged` and nothing else.

- [ ] Orca is still not running, and gnome-shell has the same process id as before:

  ```
  pgrep -x orca || echo "orca not running"
  pgrep -x gnome-shell
  ```

- [ ] Shift, Ctrl, Alt, Super and the mouse buttons all behave normally. If anything felt stuck, run `glasshand release` and write down that it happened.
- [ ] The audit log has no `security` records except the ones you caused:

  ```
  jq -c 'select(.level == "security")' ~/.local/state/glasshand/audit.jsonl
  ```

- [ ] Keep `before.txt`, `after.txt` and your notes with the result.

## 12. Nested-session (Xephyr) checklist

This runs Glasshand in a second, fully isolated X session inside a window, so a mistake cannot reach your real desktop. Items 1, 2, 8, 9 (without the browser) and 10 are also tested automatically on a real gnome-shell by the "GNOME" workflow of the repository; run it, or do them by hand here. It needs the `xserver-xephyr` package, which you install.

**The nested session must have its own D-Bus session bus and its own settings database.** Never start a second gnome-shell on your real session bus. It could take over the names of your real shell and break your session. The commands below take care of this. Do not shorten them.

### Setup

Create the directories and a config for the nested session first. Glasshand refuses to start without a config, and the nested session has its own config directory:

```
export NEST_CONFIG=$(mktemp -d)
export NEST_RUNTIME=$(mktemp -d)
export NEST_STATE=$(mktemp -d)
mkdir -p "$NEST_CONFIG/glasshand"
chmod 700 "$NEST_CONFIG/glasshand"
install -m 600 /dev/null "$NEST_CONFIG/glasshand/config.toml"
```

Write your allowlist into `$NEST_CONFIG/glasshand/config.toml`. Then start the nested X server and the session:

```
Xephyr :2 -screen 1600x900 -nolisten tcp &
env -i HOME=$HOME PATH=$PATH DISPLAY=:2 \
  XDG_CONFIG_HOME=$NEST_CONFIG XDG_RUNTIME_DIR=$NEST_RUNTIME XDG_STATE_HOME=$NEST_STATE \
  dbus-run-session -- bash -c 'gnome-shell --x11 & sleep 5; exec bash'
```

The shell you get is inside the nested session. Start your MCP client **from that shell**, so that the bridge uses display `:2`, the nested bus and the nested directories.

If gnome-shell does not start nested on X11, use `mutter --x11` or `metacity` instead. Then mark the GNOME-specific items below as "not verified".

### Checklist

Write down the result of each item.

- [ ] **1. Start.** The bridge starts. The hotkeys are grabbed inside Xephyr (no `warning:` in `status`). `status` is correct.
- [ ] **2. Stop.** Both the hotkey and `glasshand stop` stop the bridge at once. Actions fail with `STOPPED` afterwards. (Press the hotkey with the Xephyr window focused. Run `glasshand stop` in the nested shell.)
- [ ] **3. User activity.** Move the mouse and press a key inside the Xephyr window. The next agent step fails with `USER_ACTIVE`.
- [ ] **4. A killed worker leaves no stuck keys.** While the agent types a long text, find the worker (`pgrep -f 'glasshand worker'`) and run `kill -9 <pid>` with that number. Check that no key is stuck in Xephyr **and** none in your real session.
- [ ] **5. Accessibility untouched.** After 30 minutes of mixed `view` and `act`, the nested settings are unchanged (compare a `gsettings list-recursively` dump of the same schemas as in [section 11](#11-real-desktop-trial-protocol), run in the nested shell, before and after). Orca is not running. gnome-shell is still alive.
- [ ] **6. Password refusals.** Typing into a password field of an allowed app and into a polkit-style prompt is refused. Typing into a terminal and into Nautilus is refused as not allowed.
- [ ] **7. Masking.** Windows that are not allowed are black in screenshots.
- [ ] **8. Two monitors.** If you have two monitors: start Xephyr with a screen as large as your whole layout (for example `Xephyr :2 -screen 2560x2520 -nolisten tcp`) and define the monitors with `xrandr --setmonitor` against display `:2` (see `man xrandr`). Clicks on the second monitor land in the right place. A click in a dead zone fails with `OFF_SCREEN`.
- [ ] **9. Real apps.** The text editor, the calculator and, if you listed one, the browser: `view` returns a usable tree, and typical tasks cost about what [DESIGN.md](DESIGN.md) estimates. Note the token counts.
- [ ] **10. System dialogs.** With an allowed app focused, open the overview, then the run dialog (Alt+F2). Each time the agent's `type` and `key` steps are refused with `APP_NOT_ALLOWED`, and they work again once it is closed.

When everything passes, go on to [section 11](#11-real-desktop-trial-protocol). Keep the allowlist short, stay at the desk and test the hotkey first.
