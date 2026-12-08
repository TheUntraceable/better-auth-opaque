import {
	APIError,
	type GenericEndpointContext,
	generateId,
	type User,
} from "better-auth";
import {
	createAuthEndpoint,
	freshSessionMiddleware,
	sensitiveSessionMiddleware,
} from "better-auth/api";
import { parseUserOutput } from "better-auth/db";
import * as z from "zod";
import { OPAQUE_ERROR_CODES } from "../error-codes.js";
import {
	assertValidRegistrationRecord,
	findOpaqueAccount,
	type LoginIdentity,
	loginIdentity,
	matchesLoginIdentity,
	upsertOpaqueAccount,
} from "./account.js";
import {
	loginRequest,
	loginResult,
	registrationRecord,
	registrationRequest,
	type Shared,
	state,
} from "./shared.js";
import { PURPOSE } from "./state.js";

// sensitiveSessionMiddleware re-reads the session from the store but ignores
// session.freshAge; freshSessionMiddleware then applies core's freshness
// check to the session the first one put on the context.
const freshSensitiveSession = [
	sensitiveSessionMiddleware,
	freshSessionMiddleware,
];

export const passwordEndpoints = (shared: Shared) => {
	const {
		issueState,
		consumeState,
		startLogin,
		createRegistrationResponse,
		finishLogin,
		issueSession,
	} = shared;

	// The login half of change-password, which verify-password runs alone.
	const startCurrentPasswordLogin = async (
		ctx: GenericEndpointContext,
		user: User,
		startLoginRequest: string,
	) => {
		const account = await findOpaqueAccount(ctx, user.id);
		if (!account?.registrationRecord) {
			throw APIError.from("BAD_REQUEST", OPAQUE_ERROR_CODES.NO_OPAQUE_ACCOUNT);
		}
		// No email in this request, so a 2.x record gets the stored one, as
		// 2.x itself used; one registered in mixed case needs a reset.
		const identity = await loginIdentity(
			account,
			account.registrationRecord,
			user.email,
		);
		const { loginResponse, serverLoginState } = startLogin({
			userIdentifier: identity.credentialId,
			registrationRecord: account.registrationRecord,
			startLoginRequest,
		});
		return { loginResponse, serverLoginState, identity };
	};

	const finishCurrentPasswordLogin = async (
		ctx: GenericEndpointContext,
		user: User,
		decoded: LoginIdentity & { userId: string; serverLoginState: string },
		loginResult: string,
	) => {
		if (decoded.userId !== user.id) {
			throw APIError.from("UNAUTHORIZED", OPAQUE_ERROR_CODES.USER_MISMATCH);
		}
		const account = await findOpaqueAccount(ctx, user.id);
		if (!(await matchesLoginIdentity(account, decoded))) {
			throw APIError.from(
				"BAD_REQUEST",
				OPAQUE_ERROR_CODES.INVALID_LOGIN_STATE,
			);
		}
		finishLogin(
			loginResult,
			decoded.serverLoginState,
			OPAQUE_ERROR_CODES.INVALID_PASSWORD,
		);
		return account;
	};

	return {
		opaqueChangePasswordChallenge: createAuthEndpoint(
			"/opaque/change-password/challenge",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({
					loginRequest,
					registrationRequest,
				}),
				use: freshSensitiveSession,
				metadata: {
					isAction: false,
					openapi: {
						description:
							"Start an OPAQUE password change: a login challenge for the current password and a registration challenge for the new one.",
					},
				},
			},
			async (ctx) => {
				const { user } = ctx.context.session;
				const { loginResponse, serverLoginState, identity } =
					await startCurrentPasswordLogin(ctx, user, ctx.body.loginRequest);
				const newCredentialId = generateId();
				const registrationResponse = createRegistrationResponse({
					userIdentifier: newCredentialId,
					registrationRequest: ctx.body.registrationRequest,
				});
				const encrypted = await issueState(ctx, {
					purpose: PURPOSE.changePassword,
					serverLoginState,
					userId: user.id,
					...identity,
					newCredentialId,
				});
				return {
					loginChallenge: loginResponse,
					registrationChallenge: registrationResponse,
					state: encrypted,
				};
			},
		),

		opaqueChangePasswordComplete: createAuthEndpoint(
			"/opaque/change-password/complete",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({
					loginResult,
					registrationRecord,
					state,
					revokeOtherSessions: z.boolean().optional(),
				}),
				use: freshSensitiveSession,
				metadata: {
					isAction: false,
					openapi: {
						description:
							"Finish an OPAQUE password change. Verifies the current password, stores the new record, and by default revokes every other session.",
					},
				},
			},
			async (ctx) => {
				const { user, session } = ctx.context.session;
				const decoded = await consumeState(
					ctx,
					ctx.body.state,
					PURPOSE.changePassword,
				);
				const account = await finishCurrentPasswordLogin(
					ctx,
					user,
					decoded,
					ctx.body.loginResult,
				);
				assertValidRegistrationRecord(
					shared.serverSetup,
					decoded.newCredentialId,
					ctx.body.registrationRecord,
				);
				const revokeOtherSessions = ctx.body.revokeOtherSessions !== false;
				// Revoked before the write, as core does: a revoke failing after it
				// would leave old sessions alive under the new password.
				if (revokeOtherSessions) {
					await ctx.context.internalAdapter.deleteUserSessions(user.id);
				}
				await upsertOpaqueAccount(ctx, account, {
					userId: user.id,
					registrationRecord: ctx.body.registrationRecord,
					credentialId: decoded.newCredentialId,
				});
				const token = revokeOtherSessions
					? (await issueSession(ctx, user, false)).token
					: session.token;
				return { token, user: parseUserOutput(ctx.context.options, user) };
			},
		),

		// Deliberately not freshSessionMiddleware: re-proving the password is
		// what an app asks for once the session is no longer fresh.
		opaqueVerifyPasswordChallenge: createAuthEndpoint(
			"/opaque/verify-password/challenge",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({ loginRequest }),
				use: [sensitiveSessionMiddleware],
				metadata: {
					isAction: false,
					openapi: {
						description:
							"Start proving the signed-in user's current password with an OPAQUE login.",
					},
				},
			},
			async (ctx) => {
				const { loginResponse, serverLoginState, identity } =
					await startCurrentPasswordLogin(
						ctx,
						ctx.context.session.user,
						ctx.body.loginRequest,
					);
				const encrypted = await issueState(ctx, {
					purpose: PURPOSE.verifyPassword,
					serverLoginState,
					userId: ctx.context.session.user.id,
					...identity,
				});
				return { challenge: loginResponse, state: encrypted };
			},
		),

		opaqueVerifyPasswordComplete: createAuthEndpoint(
			"/opaque/verify-password/complete",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({ loginResult, state }),
				use: [sensitiveSessionMiddleware],
				metadata: {
					isAction: false,
					openapi: {
						description:
							"Finish proving the current password. Leaves the session as it is.",
					},
				},
			},
			async (ctx) => {
				const decoded = await consumeState(
					ctx,
					ctx.body.state,
					PURPOSE.verifyPassword,
				);
				await finishCurrentPasswordLogin(
					ctx,
					ctx.context.session.user,
					decoded,
					ctx.body.loginResult,
				);
				return { status: true };
			},
		),

		opaqueSetPasswordChallenge: createAuthEndpoint(
			"/opaque/set-password/challenge",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({ registrationRequest }),
				use: freshSensitiveSession,
				metadata: {
					isAction: false,
					openapi: {
						description:
							"Start setting an OPAQUE password on an account that has none (for example one created through a social provider).",
					},
				},
			},
			async (ctx) => {
				const { user } = ctx.context.session;
				const account = await findOpaqueAccount(ctx, user.id);
				if (account?.registrationRecord) {
					throw APIError.from(
						"BAD_REQUEST",
						OPAQUE_ERROR_CODES.OPAQUE_ACCOUNT_EXISTS,
					);
				}
				const newCredentialId = generateId();
				const challenge = createRegistrationResponse({
					userIdentifier: newCredentialId,
					registrationRequest: ctx.body.registrationRequest,
				});
				const encrypted = await issueState(ctx, {
					purpose: PURPOSE.setPassword,
					userId: user.id,
					newCredentialId,
				});
				return { challenge, state: encrypted };
			},
		),

		opaqueSetPasswordComplete: createAuthEndpoint(
			"/opaque/set-password/complete",
			{
				method: "POST",
				requireHeaders: true,
				body: z.object({ registrationRecord, state }),
				use: freshSensitiveSession,
				metadata: {
					isAction: false,
					openapi: {
						description: "Finish setting an OPAQUE password.",
					},
				},
			},
			async (ctx) => {
				const { user } = ctx.context.session;
				const decoded = await consumeState(
					ctx,
					ctx.body.state,
					PURPOSE.setPassword,
				);
				if (decoded.userId !== user.id) {
					throw APIError.from(
						"UNAUTHORIZED",
						OPAQUE_ERROR_CODES.USER_MISMATCH,
					);
				}
				assertValidRegistrationRecord(
					shared.serverSetup,
					decoded.newCredentialId,
					ctx.body.registrationRecord,
				);
				const existing = await findOpaqueAccount(ctx, user.id);
				if (existing?.registrationRecord) {
					throw APIError.from(
						"BAD_REQUEST",
						OPAQUE_ERROR_CODES.OPAQUE_ACCOUNT_EXISTS,
					);
				}
				await upsertOpaqueAccount(ctx, existing, {
					userId: user.id,
					registrationRecord: ctx.body.registrationRecord,
					credentialId: decoded.newCredentialId,
				});
				return { status: true };
			},
		),
	};
};
