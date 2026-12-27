# gokit

Small shared Go packages for the homestack apps. Not a framework: each package is a piece the
apps used to copy by hand, so a fix (or a security review) happens once.

| Package | What |
|---|---|
| `oidc` | OpenID Connect sign-in: discovery, PKCE, state, code exchange, userinfo, optional ID-token verification |
| `session` | Server-side sessions behind an opaque cookie or bearer token; `sqlstore` keeps them in Postgres/SQLite |
| `audit` | Who signed in, from where, when sessions came and went — and what each user changed; `sqlaudit` keeps the trail in Postgres/SQLite |
| `ssoconfig` | SSO settings an admin edits in-app (issuer, client, button label) with the secret sealed at rest; `sqlsso` keeps them in Postgres/SQLite |
| `accounts` | Users and admins, accounts that wait for an admin, the registration switch; `Local` adds passwords and `sqlaccounts` keeps them in SQLite |
| `setup` | First-run onboarding: create the first local admin in the browser, guarded by a one-time code printed to the log |
| `feedback` | The server side of an app's Feedback button: forwards what a signed-in person wrote, and up to three screenshots, to the todo app with the app's feedback-only key; `Manager` and `sqlfeedback` keep the address, key and On/Off switch an admin sets in the app |
| `healthcheck` | The `healthcheck` subcommand Docker runs inside the container |
| `env` | Reading settings from the environment |

Standard library only. Each app keeps its own sessions, users and migrations.

## feedback — the Feedback button

The browser posts `message`, `page` and up to three PNG/JPEG `pictures` (5 MB each) to the app;
the handler checks them, adds who sent it, the app's name and version and the browser, and passes
it on to a todo app's `POST /api/v1/feedback` with an API token that has only the
`feedback:write` scope. The key stays on the server; the feedback becomes a task in the key
owner's list named `List` (Feedback when empty), or in the one list the key is limited to in todo. `GET` answers `{"enabled": bool}` so the page knows whether to show
the button, and one person may send 10 an hour (`PerHour`).

```go
mux.Handle("/api/feedback", requireSameOrigin(feedback.Handler(feedback.Config{
    URL: os.Getenv("FEEDBACK_URL"), Key: os.Getenv("FEEDBACK_KEY"), App: "books", Version: version,
    Who: func(r *http.Request) (string, bool) {
        u, ok := currentUser(r)
        return u.Name + " <" + u.Email + ">", ok
    },
})))
```

### Settings in the app

An admin sets the address, the key, the receiving list and an On/Off switch in the app (Settings,
Feedback); the environment (`FEEDBACK_URL`, `FEEDBACK_KEY`, `FEEDBACK_LIST`) is only the start. `sqlfeedback` keeps them in one row, the key sealed with the app's
secret. Off is enforced by the handler, not only by hiding the button. A table made before the
list column needs `sqlfeedback.AddList(table)` in a migration.

```go
db.ExecContext(ctx, sqlfeedback.Schema(sqlstore.Postgres, "feedback_settings")) // in a migration
mgr, err := feedback.NewManager(ctx, feedback.ManagerConfig{
    Store: sqlfeedback.New(db, sqlstore.Postgres, "feedback_settings", sealer),
    Env: feedback.Settings{URL: os.Getenv("FEEDBACK_URL"), Key: os.Getenv("FEEDBACK_KEY"),
        List: os.Getenv("FEEDBACK_LIST")},
    Audit: sink, // one feedback.settings.changed event per save, field names only
})
mux.Handle("/api/feedback", feedback.Handler(feedback.Config{Settings: mgr.Current, App: "books", Who: who}))
mux.Handle("/api/admin/feedback", feedback.AdminHandler(mgr, adminID)) // GET the view, PUT a Patch
```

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

## audit — who did what, from where

`session.Manager` records session life and death on its own once you hand it a sink; only
sign-in outcomes need a line of app code, because only the login handler knows what was
typed and whether it passed:

```go
tr := sqlaudit.New(db, sqlstore.Postgres, "audit_log") // any audit.Sink works — audit.NewSlog(nil) logs to your slog default instead
m := session.New(session.Config{Store: st, Audit: tr, ClientIP: realIP}) // behind a proxy: your trusted-proxy answer

// In the login handler, after checking the password (or the OIDC callback):
ip, ua := audit.RequestInfo(r, realIP(r))
onFail := func(reason string) {
    audit.Activity(r.Context(), tr, audit.Event{Type: audit.SignInFailed, Login: form.Login,
        IP: ip, UserAgent: ua, Reason: reason, Method: "password"}) // never returns an error: a dead trail must not block logins
    http.Error(w, "wrong user or password", http.StatusUnauthorized)
}
s, err := users.ByLogin(r.Context(), form.Login)
if err != nil { onFail("no_such_user"); return }
if !users.CheckPassword(s.PasswordHash, form.Password) { onFail("bad_password"); return }
token, sess, _ := m.Start(r.Context(), w, s.ID, "chrome on linux") // records session.start itself
audit.Activity(r.Context(), tr, audit.Event{Type: audit.SignInOK, UserID: s.ID, Login: form.Login,
    Method: "password", SessionID: sess.ID[:12], IP: ip, UserAgent: ua})
_ = token
```

Events carry the session hash's first 12 chars — never a token — and cap themselves on the
way in (login 254 chars, user-agent 256, `Detail` at most 8 keys of 200 chars). `Multi(sinkA,
sinkB)` records to several sinks; every one runs even if an earlier one fails.

What changes what: a middleware wrapper logs one `activity` event per mutating request —
method, route pattern, status, who:

```go
h := audit.Middleware(audit.MiddlewareConfig{
    Sink: tr,
    Who: func(r *http.Request) (string, string, string) { // the middleware must not import session
        s, ok := session.FromContext(r.Context())
        if !ok {
            return "", "", ""
        }
        return s.UserID, s.ID[:12], "cookie"
    },
    ClientIP: realIP,
    Skip:     func(r *http.Request) bool { return r.URL.Path == "/healthz" },
})(protected) // default records POST/PUT/PATCH/DELETE; reads stay out of the trail
```

Handlers add their own facts with `audit.Activity` (`Action: "task.delete"`,
`Target: "task:123"`, a couple of `Detail` keys). Without a pattern the middleware guesses the
route from the path (digit-only and UUID-like segments become `{id}`); routers that know the
real pattern can supply it — for go-chi, `audit.RouteFromMux = func(r *http.Request) string {
return chi.RouteContext(r.Context()).RoutePattern() }`.

### audit/sqlaudit — the trail in Postgres or SQLite

```go
db.Exec(sqlaudit.Schema(sqlstore.Postgres, "audit_log")) // + indexes on (user_id, time), (target, time), (time)
tr := sqlaudit.New(db, sqlstore.Postgres, "audit_log")   // same Dialect as session/sqlstore; SQLite works too

recent := tr.ListUser(ctx, userID, []string{audit.SignInFailed}, 20) // newest first; types nil = all
who   := tr.ListTarget(ctx, "task:123", 50)                          // who changed this?
page  := tr.List(ctx, audit.Filter{Types: []string{audit.SignInFailed}, Since: dayAgo, Limit: 50}) // any mix of filters
_, _ = tr.DeleteBefore(ctx, time.Now().AddDate(0, -6, 0))            // retention sweep (180 days is a sane default)
```

An admin's activity screen is one handler. It answers `GET ?user=&type=a,b&since=&until=&limit=&offset=`
(RFC 3339 times, 50 per page, at most 200) with `{"events": [...], "more": bool, "until": "…"}`, newest
first; send `until` back with the next offset so new events don't shift the pages. It checks no
permission: mount it behind your admin guard and refuse API tokens there. `names` (may be nil) turns
the page's user ids into display names.

```go
mux.Handle("GET /api/admin/activity", requireAdmin(audit.ListHandler(tr, userNames)))
```

Writing your own sink against a database? `audittest.Conformance(t, newStore)` runs the
suite (round trip, filters, limits, retention).

## ssoconfig — SSO settings the admin edits in-app

SSO fixed in environment variables means every issuer change needs a redeploy. `ssoconfig`
keeps those settings in the database instead — which IdP, which client, what the button says.
Env configuration (`Config.Env`) is the start: it is used, and `View().Source` is `"env"`, until
an admin saves in the app; from then on the saved settings win. An app whose only door is SSO sets
`Required` (it can't be turned off) and offers `EnvOnly` as the way back in after a bad save:

```go
sealer, err := ssoconfig.NewSealer([]byte(appSecret)) // ≥ 32 bytes; derives the storage key
store := sqlsso.New(db, sqlstore.Postgres, "sso_settings", sealer)
mgr, err := ssoconfig.New(ctx, ssoconfig.Config{
    Store: store, RedirectURL: "https://app.example.com/auth/sso/callback", Audit: tr,
})
// A changed app secret is not an error here: SSO starts off and mgr.View().SecretUnreadable
// tells the admin page to ask for the client secret again.

// The login page: lock-free reads, safe at any request rate while admins save.
if p := mgr.Provider(); p != nil { // nil ⇒ no SSO yet; render only the password form
    url, _ := p.AuthCodeURL(r.Context(), flow, oidc.ExtraParams{})
    template(w, tmplLogin, page{SSOURL: url, ButtonLabel: mgr.ButtonLabel()})
}

// The admin screen: View never carries the secret — HasSecret says whether one is stored.
if r.Method == http.MethodPost {
    v, err := mgr.Update(r.Context(), sess.UserID, ssoconfig.Patch{ // pointer fields: nil = unchanged
        Enabled: &on, Issuer: ptr(form.Issuer), ClientID: ptr(form.ClientID),
        ClientSecret: secretOrNil(form.Secret), // nil keeps the stored one; "" is refused
    })
    // A failing *ValidationError names the field to highlight; errors wrapping
    // oidc.ErrDiscovery mean the IdP answered nothing — and changed nothing:
    // enabling probes discovery first, and a failed save keeps the working provider.
}

// mgr.Test(ctx, issuer) discovers without saving — wire it to a "check" button.
```

An app with a JSON API gets those requests ready-made: `mgr.Handler(actor)` answers `GET` and
`PUT` on one path and `POST` on `…/test`. It checks no permission: mount it behind the admin guard.

Every successful save audits one `sso.settings.changed` event whose `Detail["fields"]` lists
the field *names* that changed — no value ever reaches the trail, only booleans and names
there or in `View`. The client secret is sealed at rest by the Sealer (AES-256-GCM under a key
derived from the app secret); rotate the app secret and the stored secret cannot be opened:
`ssoconfig.New` still succeeds (password sign-in must keep working so an admin can get in),
with SSO off and `View.SecretUnreadable` set until an admin saves a new client secret.

### ssoconfig/sqlsso — one row in Postgres or SQLite

```go
db.Exec(sqlsso.Schema(sqlstore.Postgres, "sso_settings")) // same Dialect as session/sqlstore
store := sqlsso.New(db, sqlstore.Postgres, "sso_settings", sealer) // secret sealed on Save
```

Writing your own store? `ssotest.Conformance(t, newStore)` runs the load/save contract a
`Manager` relies on (fresh state, round trip, replace-on-save).

## setup — first-run admin

A fresh install has no admin to sign in as and nobody who could create one. `setup` parks the app
on its `/setup` page until someone with shell access reads the one-time code printed at startup and
types it into the form next to a login and password:

```go
gate, err := setup.New(ctx, setup.Config{
    Needed: func(ctx context.Context) (bool, error) { // the app's own query
        var n int
        err := db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE is_admin`).Scan(&n)
        return n == 0, err
    },
    Create: createFirstAdmin, // ONE transaction that re-checks "no admin" and returns setup.ErrDone if one appeared
    Allow:  []string{"/static/", "/healthz"}, // still served while the gate is up
})
h := gate.Middleware(mux) // wrap the whole app
mux.Handle("/setup", setupPage(gate)) // your own form; serve 404 once gate.Done()
mux.HandleFunc("GET /api/setup/status", gate.HandleStatus)     // {"setup_required": true|false}
mux.HandleFunc("POST /api/setup/complete", gate.HandleComplete) // {code,login,password} → 201 {"user_id"}
```

The code is twelve crypto-random Crockford-base32 characters shown as `XXXX-XXXX-XXXX`; it lives only
in memory, reaches the log exactly once per generation (`setup: no admin yet — open /setup and enter
code …`), and is compared case-insensitively in constant time. While pending the middleware answers
503 `setup_required` under `/api/` — except its own two endpoints — and redirects page GETs 303 to
`/setup`; once done it is a pass-through without a DB query, because completion sticks forever.

Five wrong codes rotate the code (the line prints again for someone with shell access) and every
attempt answers 429 for a minute; each miss audits `setup.bad_code`. Success audits `setup.completed`
(UserID, Login, IP — the password appears in no event, error or log line), flips the status to false,
and retires `/api/setup/complete` with a 404. Password rules are the app's: reject inside Create with
an `*InputError` and its message reaches the browser as a 400; if another process created an admin
meanwhile, Create returns `ErrDone` and the endpoint answers 409. An app that bootstraps its admin from
env sees `Needed` false at startup — nothing is printed, nothing is blocked.

## rolemap — roles from Authentik groups

The identity provider's groups claim decides who may sign in over SSO and with which role. The
convention is `<app>-admins` → `admin`, `<app>-users` → `user`; rules are in priority order, so
someone in both groups is an admin.

```go
m, err := rolemap.FromEnv("learn", os.Getenv) // LEARN_SSO_GROUPS="learn-admins=admin,learn-teachers=teacher,learn-users=student"
// at the SSO callback, on every sign-in:
role, err := m.Resolve(userinfo)
if errors.Is(err, rolemap.ErrNoGroup) { /* refuse; err's text is safe to show */ }
// create the account if it does not exist yet; set its role every time.
```

Membership is the invitation: the app creates the account on the first SSO sign-in, and
leaving a group takes effect at the next sign-in. Local password accounts never pass through
here. `<APP>_SSO_GROUPS_CLAIM` changes the claim (default `groups`); a malformed
`<APP>_SSO_GROUPS` is an error at startup.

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

## accounts — who may use the app

Every app has the same two roles, `user` and `admin`, and the same two ways in:

- **With single sign-on**, the provider's groups decide who gets in and as what (`rolemap`), at
  every sign-in. Nobody can register.
- **Without it**, people register and wait until an admin accepts them. An admin can turn
  registration off.

An app with its own users table implements `accounts.Store` (check it with
`accountstest.Conformance`), and asks before it creates or lets in an account:

```go
m := accounts.New(accounts.Config{Store: store, SSO: ssoIsOn, EndSessions: endAll, Audit: trail})

if err := m.CanRegister(ctx); err != nil { /* ErrClosed or ErrClosedBySSO: show it */ }
if err := accounts.MaySignIn(a.Status); err != nil { /* after the password was right: ErrWaiting or ErrOff */ }

mux.Handle("/api/admin/accounts", adminOnly(m.Handler("/api/admin/accounts", whoAsks))) // and "/api/admin/accounts/"
```

Nobody changes their own account there, so an active admin always remains.

An app that kept no passwords uses `sqlaccounts` for the table and `Local` for the rest:

```go
db.Exec(sqlaccounts.Schema("accounts"))    // in a migration
db.Exec(sqlaccounts.SchemaSSO("accounts")) // in the next one: verified e-mails and linked subjects
m := accounts.New(accounts.Config{Store: sqlaccounts.New(db, "accounts"), SSO: ssoIsOn})
local := accounts.NewLocal(m)

a, err := local.SignIn(ctx, login, password, ip)      // ErrWrong, ErrTooMany, ErrWaiting, ErrOff
a, err = local.Register(ctx, login, password, ip)     // waits for an admin
a, err = local.FromSSO(ctx, accounts.SSOUser{Subject: sub, Email: verifiedEmail, Login: login, Name: name}, role) // at the SSO callback
err = local.StartGate(ctx)                            // the first admin, while there is no other way in; again after SSO is turned off

// Or let it serve /sign-in, /register and /setup itself; the app draws the page and starts the session:
mux.Handle("/", local.Gated(local.Pages(accounts.PagesConfig{Render: draw, Start: startSession, SSOPath: "/auth/login"}), isHealthz))
```

At the SSO callback the account is the one the subject is linked to, else the one with that
**verified** e-mail (so a new identity provider, or the person made again there, finds the same
account), else a new one. A user name never matches. Use `a.ID`, not the subject, as the person's key.
