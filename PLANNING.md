# Planning

## Decisions

- 2026-10-31 — **No rewrite, no restructure.** Two independent architecture reviews (server; client/API/tests) both returned "sound-with-fixes". Per-flow server layout already matches the intended design; protocol use, state handling and enumeration defence are correct. Fix the list below on feat/v3 before 3.0.0 ships.

## 3.0.0 pre-release fix list (ranked)

Bugs
1. sign-up creates a session under `insecureCreateSessionOnRegister` even when email verification is required (`src/server/sign-up.ts:186`). Add test.
2. Client passes caller `fetchOptions` (incl. `throw`) into every request; `throw: true` breaks all flows (`src/client.ts:101`). Always `throw: false` internally, throw once at end if asked.
3. Caller `onSuccess`/`onError` fire per request, not per flow; wrong password triggers `onSuccess` (`src/client.ts:101,189,261,350`; locked by `tests/sign-in.test.ts:284`, documented `README.md:110`).
4. Dev-key fallback triggers whenever NODE_ENV isn't literally `production` (`src/server/shared.ts:62-92`). Use `isDevelopment()`/`isTest()` from better-auth; throw otherwise.
5. Single rate-limit rule 5/10s for all `/opaque/*`; reset-request should be 3/60s, challenges 3/10s (`src/server.ts:49-55`).
6. set-password docs promise fresh session; `sensitiveSessionMiddleware` doesn't check `freshAge` (`src/server/password.ts:42,101`). Check freshAge or fix docs.

API decisions (2026-10-31, user)
- Keep `sessionKey` on the client result; make the server copy usable via an `onSessionKey` option hook so the "shared with server" promise is true. Nothing removed.
- Rename `OPAQUE_SERVER_KEY` to `serverSetup`; keep `OPAQUE_SERVER_KEY` as a deprecated alias (2.x compat).
- Client `onSuccess`/`onError`/`onResponse` fire once per flow with the final result.
- `callbackURL` on sign-in: SUPERSEDED 2026-10-31. Core's client redirect plugin navigates inside the fetch, before the app gets the export key. Sign-in returns `redirect: false`, no `url`; `callbackURL` feeds the verification email only. Docs say the app redirects itself after storing the key.
- 2.x records are bound to the email exactly as sent (v2 never lower-cased). The no-credentialId fallback must use the raw email, not the normalised one.
- Root export keeps the server plugin (no break); README steers browsers to `/client`.

Duplication / layout (do after bugs)
- `saveOpaqueRecord` helper: 4 copies (`sign-up.ts:155`, `password.ts:148,267`, `reset-password.ts:223`).
- Client error-unwrap block: 8 copies in `src/client.ts`; typed `post<K extends keyof Endpoints>`.
- Verification-email send reimplements core `sendVerificationEmailFn`; `||` vs `??` on `sendOnSignUp`.
- State type: union keyed by purpose, narrowed by `consumeState`.
- Move `src/utils.ts` contents under `src/server/` (options / state / account); drop `requireSetup` guard.
- Split `src/client.ts` by flow mirroring `src/server/` when next flow lands (at 84% of ceiling).

Docs drift
- CHANGELOG missing 2.1.0 entry; wrong cause for getActions type error.
- `docs/reference.md` error-code list incomplete; `OPAQUE_NOT_INITIALISED` not in `OPAQUE_ERROR_CODES`.
- Export key is "stable until password set/changed/reset", not "stable for a given password".

Test gaps
- `insecureCreateSessionOnRegister` (both verification settings); `throw: true`; hook firing on failed flow; pinned-key mismatch on change/set/reset; freshAge rejection; `USER_MISMATCH`; 2.x email-id fallback; sign-in challenge minted before reset; export key changes on same-password re-set.
