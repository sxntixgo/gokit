# gokit

Small shared Go packages for the homestack apps. Not a framework: each package is a piece the
apps used to copy by hand, so a fix (or a security review) happens once.

| Package | What |
|---|---|
| `oidc` | OpenID Connect sign-in: discovery, PKCE, state, code exchange, userinfo, optional ID-token verification |
| `healthcheck` | The `healthcheck` subcommand Docker runs inside the container |
| `env` | Reading settings from the environment |

Standard library only. Each app keeps its own sessions, users and migrations.
