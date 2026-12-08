# Reference

## Options

| Option | Default | Purpose |
| :-- | :-- | :-- |
| `serverSetup` | required unless `NODE_ENV` is `development` or `test` | The server setup from `npx @serenity-kit/opaque@1 create-server-setup`; one made by 0.9 also works (see [Security notes](#security-notes)). Without it, development and test generate a per-process key (accounts do not survive a restart); any other environment throws when the plugin initialises. |
| `OPAQUE_SERVER_KEY` | none | Deprecated name for `serverSetup`, read only when `serverSetup` is not set. |
| `sendResetPassword` | none | Delivers the reset email. `url` goes through the plugin's redirect endpoint and lands on `redirectTo?token=...`. |
| `resetPasswordTokenExpiresIn` | `3600` | Reset token lifetime in seconds. |
| `onExistingUserSignUp` | none | Called when a sign-up targets an existing email. The HTTP response is identical either way. |
| `onSessionKey` | none | `({ user, session, sessionKey }, ctx)`, called after a successful sign-in with the server's copy of the session key, the same value the client returns as `sessionKey`. The plugin never stores the key, so this is the only server-side access to it. Not called by the other flows. |
| `requireEmailVerification` | `emailAndPassword.requireEmailVerification` | Block sign-in until the email is verified. Verification emails are sent on sign-up when `emailVerification.sendOnSignUp` is true, or is unset and verification is required, and on a blocked sign-in when `emailVerification.sendOnSignIn` is true. |
| `challengeExpiresIn` | `120` | Seconds a challenge stays valid between the two steps. Each one can be completed exactly once. |
| `timingSafeResponseMs` | off | Minimum response time for the three endpoints whose work depends on whether an account exists. See [Security notes](#security-notes). |
| `rateLimit` | see [Endpoints](#endpoints) | `{ window, max }` applied to every `/opaque/*` endpoint in place of the defaults. |
| `disableSignUp` | `emailAndPassword.disableSignUp` | Refuse OPAQUE sign-up with `SIGN_UP_DISABLED`. Closing core's sign-up closes this one too; pass `false` to keep OPAQUE sign-up open while core's is closed. |
| `insecureCreateSessionOnRegister` | `false` | Issue a session straight from sign-up. Makes sign-up an account-existence oracle. Ignored while email verification is required, like core's `autoSignIn`. |

`onExistingUserSignUp`, `onSessionKey`, `sendResetPassword` and Better Auth's `sendVerificationEmail` never change the response: an error they throw is logged.

The client plugin, `opaqueClient(options)`, takes three:

| Option | Default | Purpose |
| :-- | :-- | :-- |
| `serverPublicKey` | none | Pins the server's OPAQUE public key; a handshake with any other key fails with `SERVER_KEY_MISMATCH`. |
| `minPasswordLength` | `8` | Shortest password accepted when one is set (sign-up, change, set, reset). The server never sees the password, so this is the only length rule there is, and only as strong as the client that runs it. |
| `keyStretching` | `"memory-constrained"` | How the client stretches the password with Argon2id before every handshake: `"memory-constrained"`, `"rfc-recommended"` (RFC 9807's parameters; much slower and memory-hungry), or `{ "argon2id-custom": { iterations, memory, parallelism } }`. **Every registration record is derived under this setting, so it must be identical on every client of the app, and changing it after users have registered locks them out until they reset their password.** Leaving it unset behaves exactly as earlier releases did. |

## Client actions

Every action except `requestPasswordReset` makes two requests but behaves as one call:

* Transport options such as `headers` go on every request, and so does a header set in `onRequest`.
* `onRequest` fires once. `onResponse`, `onSuccess` and `onError` fire once with the final outcome, so a wrong password fires `onError`, never `onSuccess`. For failures decided on the client (wrong password, pinned-key mismatch, `REQUEST_FAILED`) they receive a stand-in `Response` carrying the error status. A response returned from `onResponse` is ignored.
* Hooks set globally in `createAuthClient({ fetchOptions })` still fire per request, because Better Auth installs them as a fetch plugin: a wrong-password sign-in reaches them as a successful challenge.
* With `throw: true` (per call, in the first argument's `fetchOptions`, or global) a failure throws `OpaqueFetchError`, exported from `better-auth-opaque/client` and the root. It has the same shape as better-fetch's `BetterFetchError` (`status`, `statusText`, `error`) but is not an instance of it. Success still returns `{ data, error: null }`, whereas core actions return the bare data under `throw: true`.


## Endpoints

All endpoints live under `/api/auth/opaque/` and are rate limited per IP and path: the reset-password request to 3 per 60 seconds, each `*/challenge` endpoint to 3 per 10 seconds, everything else to 5 per 10 seconds. Better Auth reads the client IP from `x-forwarded-for` (or `advanced.ipAddress.ipAddressHeaders`); when it finds no usable IP, as with a multi-hop header and no `advanced.ipAddress.trustedProxies`, every client shares one bucket per path, so any three reset requests within 60 seconds block reset requests for everyone until the window ends. The header is only as trustworthy as whatever sets it: serve the app behind a proxy that overwrites it, or a client can pick a new bucket with every request. The `rateLimit` option replaces all three with one rule; Better Auth's `rateLimit.customRules` override both. Like every Better Auth limit, they apply only while Better Auth's rate limiter is enabled, which by default is in production only. The two-step flows are driven by the client plugin; call them directly only if you are writing your own client.

| Flow | Method | Path | Auth |
| :-- | :-- | :-- | :-- |
| Sign up | `POST` | `/opaque/sign-up/challenge` | none |
| Sign up | `POST` | `/opaque/sign-up/complete` | none |
| Sign in | `POST` | `/opaque/sign-in/challenge` | none |
| Sign in | `POST` | `/opaque/sign-in/complete` | none |
| Change password | `POST` | `/opaque/change-password/challenge` | fresh session |
| Change password | `POST` | `/opaque/change-password/complete` | fresh session |
| Verify password | `POST` | `/opaque/verify-password/challenge` | session, any age |
| Verify password | `POST` | `/opaque/verify-password/complete` | session, any age |
| Set password | `POST` | `/opaque/set-password/challenge` | fresh session |
| Set password | `POST` | `/opaque/set-password/complete` | fresh session |
| Reset password | `POST` | `/opaque/reset-password/request` | none |
| Reset password | `GET` | `/opaque/reset-password/:token` | none (redirects to `callbackURL?token=` or `callbackURL?error=INVALID_TOKEN`) |
| Reset password | `POST` | `/opaque/reset-password/challenge` | reset token |
| Reset password | `POST` | `/opaque/reset-password/complete` | reset token |

A fresh session is one created less than `session.freshAge` seconds ago (Better Auth's `freshSessionMiddleware`, default one day); an older one gets 403 `SESSION_NOT_FRESH`.

`/opaque/sign-in/challenge` takes exactly one of `email` and `username`; the latter needs Better Auth's `username` plugin.

`/opaque/sign-in/complete` returns `{ redirect: false, token, user }` and never a redirect, even with a `callbackURL`, which only feeds the link in a verification email.

The `state` value each challenge returns is an encrypted, purpose-bound, single-use blob. The complete step must present it within `challengeExpiresIn` seconds. Each challenge also writes one row to Better Auth's `verification` table, which the complete step consumes; every challenge first deletes expired `verification` rows (unless `verification.disableCleanup` is set), so rows left by abandoned challenges do not accumulate.

## Error codes

Every failure from the plugin carries a `code`. The plugin's codes are available as `OPAQUE_ERROR_CODES` from the package and are inferred onto `authClient.$ERROR_CODES` for typing. Codes marked *client* are decided by the client plugin without a server response.

| Code | Status | Meaning |
| :-- | :-- | :-- |
| `INVALID_EMAIL_OR_PASSWORD` | 401 | Wrong password, or no account with that email. Usually *client*: a wrong password never reaches the server. |
| `INVALID_USERNAME_OR_PASSWORD` | 401 | As `INVALID_EMAIL_OR_PASSWORD`, for a sign-in by username. |
| `USERNAME_UNSUPPORTED` | 400 | A sign-in by username without Better Auth's `username` plugin. If the plugin is installed but this plugin could not find the parts of it that it uses (it warns at startup), also a sign-up with a `username` or `displayUsername`. |
| `INVALID_PASSWORD` | 401 | Wrong current password during a change or a verify. Usually *client*, like the above. |
| `PASSWORD_TOO_SHORT` | 400 | *Client*: a new password is shorter than `minPasswordLength`. No request is sent. |
| `INVALID_LOGIN_STATE` | 400 | The challenge expired, was already used, or belongs to another flow. Start over. A change- or verify-password challenge also fails this way once the password has changed since it was issued. |
| `INVALID_REGISTRATION_RECORD` | 400 | The client sent a record the server could not use. |
| `INVALID_REQUEST` | 400 | A registration or login request had the right size but did not decode as an OPAQUE message. Answered the same whether or not the email exists. |
| `INVALID_TOKEN` | 400 | Reset token unknown, expired, already used, or issued before the password was last changed, set or reset. |
| `EMAIL_NOT_VERIFIED` | 403 | Sign-in blocked until the email is verified. |
| `SIGN_UP_DISABLED` | 400 | Sign-up is closed by `disableSignUp`. |
| `TWO_FACTOR_UNSUPPORTED` | 403 | The user has two-factor enabled but the plugin could not find the `twoFactor` plugin's sign-in hook, so it refused the sign-in instead of skipping the second factor. |
| `EMAIL_MISMATCH` | 400 | Sign-up complete sent a different email from its challenge. |
| `USER_MISMATCH` | 401 | Change, set or verify password completed with a challenge issued to another user, or the user no longer exists. |
| `NO_OPAQUE_ACCOUNT` | 400 | The signed-in user has no OPAQUE password. Use `setPassword`. |
| `OPAQUE_ACCOUNT_EXISTS` | 400 | `setPassword` on an account that already has one. Use `changePassword`. |
| `RESET_PASSWORD_NOT_CONFIGURED` | 400 | `sendResetPassword` is missing from the plugin options. |
| `FAILED_TO_CREATE_USER` | 422 | The user insert failed, for example on a `unique` additional field. |
| `FAILED_TO_CREATE_SESSION` | 500 | The session insert failed after sign-in, a password change, or sign-up with `insecureCreateSessionOnRegister`. |
| `SERVER_KEY_MISMATCH` | 400 | *Client*: the server's key does not match the pinned `serverPublicKey`. |
| `REQUEST_FAILED` | 500 | *Client*: a server reply arrived without the data the step needs. |
| `CHALLENGE_FAILED` | | Still defined for compatibility; no longer produced. |

Failures from Better Auth itself carry core's codes, such as `SESSION_NOT_FRESH`, and a rejected username at sign-up carries the username plugin's own. A rate-limited request gets a 429 with a message and no code.

## Security notes

These add to the [Security](../README.md#security) section of the README.

**2.x accounts and enumeration.** The challenge for an account still on a 2.x record depends on the casing of the typed email, while an unknown email and a 3.x account answer the same in any casing. Two challenges with the same login request can therefore tell a 2.x account apart until its password is changed or reset.

**Server keys from 0.9.** 2.x and the 3.0.0 pre-releases used `@serenity-kit/opaque` 0.9, whose server setup holds the OPRF seed, the server's private key and the private key of a fake client that answers for unknown emails. 1.x keeps that fake client's public key instead and cannot read most 0.9 setups. When the configured value does not parse, the plugin derives the fake client's public key from it at startup and uses the result in memory only; the configured value is never rewritten, so moving back to a 0.9-based release keeps working too. The OPRF seed and server key carry over as they are, so every record, export key and the server public key stay the same. About one 0.9 setup in eight already parses as a 1.x one and is used as given. Its last 32 bytes then serve as the fake client's public key: a point whose private key nobody knows, which works just as well, because that key only feeds the server's side of the key exchange for unknown emails and never appears in a response. The identifier for an unknown email is derived from the configured value, not the converted one, so an unknown email gets the same OPRF evaluation before and after the upgrade, as a registered one does.

**Timing.** On the sign-in challenge, the matched-work design keeps the real and fake-record branches within tens of microseconds of each other, well under network jitter, which is the same approach Better Auth core takes for `/sign-in/email`. Sign-up completion and reset request have no fake branch: for a new email or a known account they do extra database writes, sub-millisecond on a local database and more on a networked one. To hide that, set `timingSafeResponseMs` to pad the sign-in challenge, sign-up completion and reset request to a floor of roughly 2 to 3 times your p99 handler time. It is a backstop, not constant time: a request that overruns the floor leaks its real duration.

**Usernames.** With Better Auth's `username` plugin, `/opaque/sign-up/complete` checks `username` and `displayUsername` with that plugin's own normalisation, format and uniqueness rules before it looks up the email, so a taken or invalid username gets the same 400 and code (`USERNAME_IS_ALREADY_TAKEN`, `INVALID_USERNAME`, ...) whether or not the email is registered. Like `signUp.email`, a display name that is a valid username becomes the username, and the username as typed becomes the display name. Sign-in by username looks the user up by the normalised username and is then the email path: an unknown username, or one whose account has no OPAQUE record, is answered under a fake record whose credential id is derived from the normalised username and the server setup, in a namespace of its own so it never matches the one for an email spelled the same; the query count is the same either way. Unlike the username plugin's `signIn.username`, a malformed username is not rejected with 422 but answered as unknown. The plugin's checks for a new account also run again in its database hook; that hook sees the already-normalised username, so a custom validator that accepts a username as typed but rejects its normalised form would still fail only for new emails.

**Verify password.** `opaque.verifyPassword` changes nothing: no new session, no revocation, no `onSessionKey` call and no second factor. Better Auth's session middleware still reads the session as on any authenticated request, which extends it once `session.updateAge` has passed. A wrong password is usually decided on the client, so the server learns only of successes: to gate a server-side action on the password, rely on `/opaque/verify-password/complete` succeeding (for example from an `after` hook on that path), never on the client reporting it.

**Reset links.** The emailed link starts with Better Auth's base URL. Set `baseURL` (or `BETTER_AUTH_URL`): without it Better Auth takes the host from each request, so a request sent with another `Host` header gets the victim a link to that host. Changing, setting or resetting a password ends every reset token issued before it.

**Two-factor.** With Better Auth's `twoFactor` plugin installed, an OPAQUE sign-in runs that plugin's own sign-in step, so trusted devices and its cookie settings behave as they do for `signIn.email`. For a user who needs the second factor the action resolves with `{ twoFactorRedirect: true, twoFactorMethods }` plus `exportKey`, `sessionKey` and `serverPublicKey`, and no `token`; finish with `authClient.twoFactor.verifyTotp` or `verifyOtp`. Three things to know:

* `twoFactorClient`'s `onTwoFactorRedirect` and `twoFactorPage` fire inside the request, before the action returns. If you need the export key, read `twoFactorRedirect` from the result instead of navigating from there.
* `onSessionKey` runs before the second factor, with the provisional session that step replaces.
* OPAQUE-only users have no core password, so they can only enable two-factor with `twoFactor({ allowPasswordless: true })`.

If a Better Auth release moves that sign-in step where the plugin cannot find it, the plugin warns at startup and sign-in for two-factor users fails with `TWO_FACTOR_UNSUPPORTED` rather than skipping the second factor.

**Session revocation.** Change-password and reset-password delete the user's sessions from the store. As with core, a device whose session is held in the cookie (`session.cookieCache`, or an app with no database) stays signed in until that cookie expires.
