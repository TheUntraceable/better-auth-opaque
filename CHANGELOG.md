# Changelog

## 3.0.0

Changes are relative to 2.1.0, the last published release.

### Breaking

- `authClient.changePassword` moved to `authClient.opaque.changePassword`.
- Endpoints moved under `/opaque/*` with kebab-case paths (`/opaque/sign-up/challenge`, `/opaque/change-password/complete`, ...).
- Sign-in responds with `{ redirect: false, token, user }` and change-password with `{ token, user }` like core; sign-up responds with `{ status, token }`. Client actions always return `{ data, error }`.
- `dontRememberMe` replaced by `rememberMe`.
- New `account.credentialId` column; run migrations. OPAQUE records are now bound to a stable server-generated id instead of the email. 2.x records keep working through a fallback until the password is changed or reset. They were bound to the email exactly as sent, so they still need that casing at sign-in, and a 2.x user who registered in mixed case must reset rather than change their password.
- Handshake state expires after 2 minutes (was 15) and is single-use, consumed atomically (`consumeVerificationValue`) so concurrent requests with the same state cannot both succeed.
- `requireEmailVerification` (own option or `emailAndPassword.requireEmailVerification`) now blocks unverified sign-ins.
- Behaviour change: without a server setup the plugin throws at startup unless `NODE_ENV` is `development` or `test`, where it generates a per-process key and no longer prints it. 2.x generated and printed one in every environment.
- Behaviour change: change-password requires a fresh session (core's `freshSessionMiddleware`, 403 `SESSION_NOT_FRESH`); 2.1.0 accepted any session. With `revokeOtherSessions` (the default) it issues the current device a new session, where 2.1.0 revoked every session including the current one.

### Changed

- `OPAQUE_SERVER_KEY` renamed to `serverSetup`. The old name still works as a deprecated alias, so this is not breaking.
- Behaviour change: rate limits on every `/opaque/*` endpoint, per IP and path (2.x had none): 3 per 60 s for the reset-password request, 3 per 10 s for each `*/challenge` endpoint, 5 per 10 s for the rest. The new `rateLimit: { window, max }` option replaces them with one rule.
- Behaviour change: `insecureCreateSessionOnRegister` is ignored while email verification is required, like core's `autoSignIn`, and a failed session insert returns 500 `FAILED_TO_CREATE_SESSION` instead of a session-less success.
- `better-auth` peer range is `^1.7.7` (was `^1.7.0`). 1.7.0 to 1.7.2 require an `account.issuer` value the plugin never wrote, so sign-up failed there with a 500, and releases before 1.7.7 carry two advisories in Better Auth's own OAuth code (GHSA-965c-763c-88jm, GHSA-r4xp-prcw-77qf).
- `@serenity-kit/opaque` is `^1.1.0` (was `^0.9.0`). 1.x implements the final RFC 9807 (opaque-ke 4); 0.9 was built on a pre-RFC draft (opaque-ke 3). It also stops the `using deprecated parameters for the initialization function` warning 0.9 printed under Node. Messages, registration records and export keys are unchanged, so clients still running 0.9 keep working against the new server.
- Server keys made by 0.9 for 2.x or a 3.0.0 pre-release keep working unchanged: same configured value, same accounts and export keys, same server public key, so a pinned `serverPublicKey` stays valid. 1.x stores the setup's last 32 bytes differently; the plugin converts such a key in memory at startup and never writes it back. See the [reference](docs/reference.md#security-notes). New keys come from `npx @serenity-kit/opaque@1 create-server-setup`.
- `typescript` is no longer a peer dependency.

### Added

- `exportKey` returned from sign-up, sign-in, change-password (with `previousExportKey`), set-password and reset-password. It is stable until the password is changed, set or reset, even to the same value.
- `sessionKey` returned from sign-in. The server never stores its copy; the new `onSessionKey({ user, session, sessionKey }, ctx)` option receives it after each successful sign-in.
- `serverPublicKey` returned from every action except `requestPasswordReset`; `opaqueClient({ serverPublicKey })` pins the server key.
- `opaque.setPassword` for accounts without an OPAQUE password. Requires a fresh session.
- `opaque.verifyPassword({ password })`, backed by `/opaque/verify-password/challenge` and `/opaque/verify-password/complete`: a signed-in user proves the current password with an OPAQUE login and gets back `{ status, exportKey, serverPublicKey }`, the same export key sign-in returns. Works on a session of any age and leaves it as it is: no new session, no revocation, no `onSessionKey` call, no second factor. A wrong password fails with `INVALID_PASSWORD`, an account without an OPAQUE password with `NO_OPAQUE_ACCOUNT`.
- Usernames, with Better Auth's `username` plugin installed: `signUp.opaque` takes `username` and `displayUsername` and stores them as `signUp.email` does (normalised username, the typed one as display name, a valid display name as the username). Usernames are validated with the plugin's own rules and codes before the email lookup, so a rejected username never reveals whether the email is registered. `signIn.opaque({ username, password })` signs in by username with the plugin's normalisation. Sign-in takes exactly one of `email` and `username`, in the types and on the server. An unknown username, or one without an OPAQUE record, gets a fake-record challenge like an unknown email, under a credential id of its own; a failed sign-in by username is `INVALID_USERNAME_OR_PASSWORD`. Without the plugin, a sign-in by username fails with `USERNAME_UNSUPPORTED`; if the plugin is installed but the parts of it this plugin uses are missing, it warns at startup and refuses usernames the same way. Two-factor, email verification, `rememberMe`, `onSessionKey`, rate limits and `timingSafeResponseMs` apply as for email.
- `opaqueClient({ keyStretching })` chooses the client's Argon2id cost: `"memory-constrained"` (the default, unchanged), `"rfc-recommended"`, or custom parameters. It applies to every handshake the client runs. Every registration record depends on it, so it must be the same on every client of an app, and changing it after users have registered locks them out until they reset their password.
- `opaque.requestPasswordReset` / `opaque.resetPassword` with `sendResetPassword`, `resetPasswordTokenExpiresIn`, and a redirect endpoint. Reset tokens are single-use, consumed atomically, and end when the password is changed, set or reset by any other route.
- `onExistingUserSignUp` hook.
- Verification emails on sign-up when `emailVerification.sendOnSignUp` is true, or is unset and verification is required, and on a blocked sign-in when `emailVerification.sendOnSignIn` is true. `callbackURL` on sign-up and sign-in only feeds that email's link: sign-in never responds with a redirect, because Better Auth's client would navigate before the app can store the export key.
- Errors thrown by `onExistingUserSignUp`, `onSessionKey`, `sendResetPassword` and `sendVerificationEmail` (sync or async) are logged and never change the response.
- `rememberMe` support; `useSession` refresh after sign-in, password change, reset, and a sign-up that issued a session.
- `fetchOptions` on every action, inside the first argument as with core actions or as a second argument (typed: headers, query, signal, better-fetch hooks). Hooks passed to an action fire once per action with the final outcome, so a wrong password fires `onError`, never `onSuccess`; a header set in `onRequest` goes on every request of the action; a response returned from `onResponse` is ignored; failures decided on the client give the hooks a stand-in `Response` with the error status. Hooks set globally in `createAuthClient({ fetchOptions })` still fire per request, because Better Auth installs them as a fetch plugin.
- `throw: true`, per call or global: failures throw `OpaqueFetchError` (exported from `better-auth-opaque/client` and the root), which has the shape of `BetterFetchError` but is not an instance of it. Success still returns `{ data, error: null }`, unlike core actions, which return the bare data.
- Failures decided on the client carry a `code`, `status` and standard `statusText` (`Unauthorized`), like server errors. A server reply without data fails with `REQUEST_FAILED` (500).
- Additional user fields and `image` accepted at sign-up.
- Disallowed, missing or invalid additional fields are rejected before the email lookup, so those rejections do not reveal whether the email is registered.
- `opaqueClient({ minPasswordLength })`, default 8 like core: a shorter new password fails on the client with `PASSWORD_TOO_SHORT` before any request. 2.x accepted any password, including an empty one, because core's length rule never sees an OPAQUE password.
- Two-factor: with Better Auth's `twoFactor` plugin installed, an OPAQUE sign-in stops for the second factor like `signIn.email` (`twoFactorRedirect: true` and the keys, no session until it is verified). 2.x issued a session from the password alone.
- `disableSignUp`. Behaviour change: it defaults to `emailAndPassword.disableSignUp`, which 2.x ignored, so closing core's sign-up now closes OPAQUE sign-up too unless you pass `disableSignUp: false`.
- `timingSafeResponseMs`, an opt-in minimum response time for the sign-in challenge, sign-up completion and reset request.
- `OPAQUE_ERROR_CODES` with typed error codes on both plugins. `CHALLENGE_FAILED` is exported but not produced.
- `better-auth-opaque/client` and `better-auth-opaque/server` entry points; `sideEffects: false`. Browser code should use `/client`: the root export also includes the server plugin.

### Fixed

- Email casing: records are bound to a credential id, so the casing typed at sign-in and `changeEmail` no longer lock anyone out (2.x records excepted until their password is changed or reset).
- Invalid proofs return 401, and well-formed requests that are not valid OPAQUE messages return 400 `INVALID_REQUEST`, instead of crashing with a 500.
- Malformed registration records are rejected before being stored.
- `registrationRecord` is no longer returned by `/list-accounts` and no longer carries a unique index.
- A challenge minted before a password change can no longer complete afterwards.
- Change-password reads the session from the store (`sensitiveSessionMiddleware`) rather than the cookie cache.
- Debug logs no longer include emails or whether an account exists.
- The built package loads under Node's native ESM loader. Relative imports were emitted without extensions, so importing any entry point from plain Node failed with `ERR_MODULE_NOT_FOUND`; bundlers and Bun were unaffected.
- Base64url field lengths are validated exactly against the sizes `@serenity-kit/opaque` produces.

### Internal

- Test suite runs on `better-auth/test`'s HTTP test instance under vitest (no external server). Statistical timing tests are opt-in via `OPAQUE_TIMING_TESTS=1`.
- `bun run typecheck` type-checks the tests (vitest alone never did, so the compile-time plugin-typing assertions were not enforced); `bun run check` runs typecheck, build, a plain-Node load of `dist/` and tests and backs `prepublishOnly`.
- GitHub Actions: CI on pushes to master and on pull requests; the release workflow publishes to npm with provenance from a GitHub release whose tag matches package.json `version`, behind the `release` environment.
- npm metadata (description, keywords, repository, license) on the package.

## 2.1.0

Published 2026-10-30.

### Added

- `authClient.changePassword({ currentPassword, newPassword })`, backed by `/opaque/changePassword/challenge` and `/opaque/changePassword/complete` (#1). The current password is proven with an OPAQUE login before the new record is stored, and every session of the user is then revoked. An account without an OPAQUE password gets a challenge computed against a dummy record.

### Changed

- `better-auth` `^1.7.0` and `zod` `^4` are peer dependencies; `better-auth` was a bundled `^1.3.28` dependency. Internal adapter calls follow the 1.7 signatures. The `typescript` peer range widened to `>=5`.

### Fixed

- `Types of property 'getActions' are incompatible`, with all `authClient.*.opaque` inference lost. 2.0.3's declarations inferred `getActions`' `$fetch` parameter as `BetterFetch` from `@better-fetch/fetch`; it is now a self-contained structural type.

### Internal

- Tests for the plugin and the login-state encryption, and a manual Express test server.

## 2.0.3 and earlier

See git history.
