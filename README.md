# gokit

Small shared Go packages for the homestack apps. Not a framework: each package is a piece the
apps used to copy by hand, so a fix (or a security review) happens once.

| Package | What |
|---|---|
| `oidc` | OpenID Connect sign-in: discovery, PKCE, state, code exchange, userinfo, optional ID-token verification |
| `session` | Server-side sessions behind an opaque cookie or bearer token; `sqlstore` keeps them in Postgres/SQLite |
| `healthcheck` | The `healthcheck` subcommand Docker runs inside the container |
| `env` | Reading settings from the environment |

Standard library only. Each app keeps its own sessions, users and migrations.

## oidc — signing in with OpenID Connect

```go
p := oidc.New(oidc.Config{Issuer: "https://idp.example", ClientID: "myapp",
    ClientSecret: os.Getenv("OIDC_SECRET"), RedirectURL: "https://app.example.com/callback"})

f, _ := oidc.NewFlow("/dashboard")                    // state + nonce + PKCE verifier
sealed, _ := oidc.SealFlow(f, cookieKey) // cookieKey: >= 32 random bytes; store in a FlowCookie, not a session
http.SetCookie(w, oidc.FlowCookie("login_flow", sealed, "/callback", true, 10*time.Minute))
url, _ := p.AuthCodeURL(r.Context(), f, nil)          // redirect the browser here

// In the callback: open the cookie, compare state, exchange the code.
f, err := oidc.OpenFlow(c.Value, cookieKey, 10*time.Minute)
if err != nil || !oidc.SameState(f.State, r.URL.Query().Get("state")) {
    http.Error(w, "login failed", http.StatusForbidden); return // wrap oidc.ErrState
}
tok, err := p.Exchange(r.Context(), code, f.Verifier)
claims, err := p.VerifyIDToken(r.Context(), tok.IDToken, f.Nonce)
email, err := oidc.VerifiedEmail(claims)              // then create your own session
```

## session — server-side sessions

A random token goes to the client (HttpOnly cookie, or `Authorization: Bearer` for phone
apps); only its SHA-256 hash is stored, so a database dump never leaks a usable session.
Idle sessions slide with use and always die at `AbsoluteTTL` from creation:

```go
st := sqlstore.New(db, sqlstore.Postgres, "sessions") // any session.Store works
m := session.New(session.Config{Store: st})           // defaults: 30d idle, 90d absolute

// After the password or OIDC check passes; device labels the row ("chrome on linux").
// Start sets the HttpOnly cookie and returns the token for bearer clients:
token, _, _ := m.Start(r.Context(), w, userID, "chrome on linux")
_ = token // a browser needs none of this; hand it over only to an API client

// Wrap anything that needs a login; handlers ask the context:
protected := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    s, ok := session.FromContext(r.Context())
    if !ok {
        http.Error(w, "please sign in", http.StatusUnauthorized)
        return
    }
    fmt.Fprint(w, "hello ", s.UserID)
}))

_, _, _ = m.Rotate(r.Context(), w, r) // at login or privilege change: fresh token, same user/data
_ = m.End(r.Context(), w, r)          // this device only; EndUser(ctx, userID) signs out everywhere
```

A phone app cannot hold a cookie jar per request, so add `AllowBearer: true` and hand it the
token from `Start`; clients then send `Authorization: Bearer <token>` (the cookie still wins
if both arrive). Store small per-session bytes — an OIDC refresh state, say — with
`st.SetData(ctx, s.ID, blob)`.

### session/sqlstore — sessions in Postgres or SQLite

```go
db.Exec(sqlstore.Schema(sqlstore.Postgres, "sessions")) // paste into your migration; New never creates tables
st := sqlstore.New(db, sqlstore.Postgres, "sessions")   // SQLite: sqlstore.SQLite keeps unix-second INTEGERs

// Load prunes lazily; sweep the rest hourly so the table cannot grow forever:
for now := range time.Tick(time.Hour) {
    _, _ = st.DeleteExpired(context.Background(), now)   // also on startup
}
```

Writing your own store? `sessiontest.Conformance(t, newStore)` runs the suite any backend
must pass.

## healthcheck — the container's HEALTHCHECK command

One-line probe so Docker reports the container unhealthy when the API stops answering:

```go
// cmd/myapi/main.go — invoked as `myapi healthcheck` by the Dockerfile.
if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
    os.Exit(healthcheck.Probe("http://127.0.0.1:8080/healthz", "", 2*time.Second, os.Stderr))
}
// Dockerfile: HEALTHCHECK CMD ["/usr/local/bin/myapi", "healthcheck"]
```

Pass a non-empty `host` to set the request's Host header when the server routes by name
behind a socket. Exit code is 0 on HTTP 200, 1 otherwise (with one line on stderr).

## env — reading settings

Every function takes a `getenv func(string) string`, so tests pass a map lookup:

```go
getenv := os.Getenv
if err := env.Require(getenv, "DATABASE_URL", "OIDC_SECRET"); err != nil { /* lists all missing */ }
addr := env.String(getenv, "LISTEN_ADDR", ":8080")
port, err := env.Int(getenv, "PORT", 8080)
debug, err := env.Bool(getenv, "DEBUG", false)        // 1/0 yes/no on/off, any casing
ttl, err := env.Duration(getenv, "CACHE_TTL", time.Hour)
hosts := env.List(getenv, "ALLOWED_HOSTS")            // comma-separated, trimmed
```

## License

MIT, see [LICENSE](LICENSE).
