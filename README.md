# puente-x11

A local, secure bridge that lets an AI agent operate a Linux desktop running X11: screenshots, clicks, keyboard, and reading the UI through accessibility.

Status: **phase 1, design and threat model.** There is no code yet.

## Principles

- Local only: MCP server over stdio, no network ports.
- Text before images: the trimmed accessibility tree is the default view; screenshots are downscaled and on demand.
- Secure by design: emergency stop, application allowlist, never types into password fields, every action is logged, and every pressed key is released immediately.
- Nothing is merged without green tests: CI with a virtual desktop (Xvfb), static analysis and dependency auditing.

## Phases

1. Design and threat model (`docs/`).
2. Basic version: screenshot, click and keyboard via XTest, with CI and tests in Xvfb.
3. Accessibility (AT-SPI) without turning on the screen reader.
4. Security review and first tagged release.

## Documents

- [docs/DESIGN.md](docs/DESIGN.md): architecture, MCP tool API, text view, batches, errors.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): assets, actors, threats and mitigations.
- [docs/QUALITY.md](docs/QUALITY.md): tests, CI and branch policy.
- [docs/PHASES.md](docs/PHASES.md): plan for phases 2 to 4 with acceptance criteria.

## License

MIT, see [LICENSE](LICENSE).
