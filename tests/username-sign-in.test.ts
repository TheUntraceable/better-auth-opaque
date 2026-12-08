import {
	client as opaqueCrypto,
	server as opaqueServer,
	ready,
} from "@serenity-kit/opaque";
import type { BetterAuthPlugin } from "better-auth";
import { makeSignature } from "better-auth/crypto";
import { twoFactor, username } from "better-auth/plugins";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import {
	createOpaqueTestInstance,
	errorCode,
	type OpaqueTestInstance,
	password,
	uniqueEmail,
	uniqueUsername,
	writeV2Record,
} from "./helpers";
import { TEST_OPAQUE_SERVER_KEY } from "./test-key";

// The first 42 base64url chars are the OPRF evaluation, as in
// timing-floor.test.ts.
const evaluation = (challenge: string | undefined) => challenge?.slice(0, 42);

type Login = { email: string } | { username: string };

const challenge = (t: OpaqueTestInstance, login: Login, loginRequest: string) =>
	t.client.$fetch<{ challenge: string; state: string }>(
		"/opaque/sign-in/challenge",
		{ method: "POST", body: { ...login, loginRequest } },
	);

const signUpWithUsername = async (t: OpaqueTestInstance, prefix: string) => {
	const email = uniqueEmail(prefix.toLowerCase());
	const name = uniqueUsername(prefix);
	const signUp = await t.client.signUp.opaque({
		email,
		name: "User",
		password,
		username: name,
	});
	expect(signUp.error).toBeNull();
	return { email, name, exportKey: signUp.data!.exportKey };
};

describe("opaque: sign-in by username", () => {
	let t: OpaqueTestInstance;
	const onSessionKey = vi.fn();

	beforeAll(async () => {
		await ready;
		t = await createOpaqueTestInstance({ onSessionKey }, { plugins: [username()] });
	});
	afterAll(() => t.server.close());

	test("signs in the account with that username, in any casing, with the email path's export key", async () => {
		const { email, name, exportKey } = await signUpWithUsername(t, "Signs_In");
		let setCookies: string[] = [];
		const byUsername = await t.client.signIn.opaque(
			{ username: name.toUpperCase(), password, rememberMe: false },
			{
				onResponse: ({ response }) => {
					setCookies = response.headers.getSetCookie();
				},
			},
		);
		expect(byUsername.error).toBeNull();
		expect(byUsername.data?.token).toBeTruthy();
		expect(byUsername.data?.user.email).toBe(email);
		expect(byUsername.data?.exportKey).toBe(exportKey);
		expect(setCookies.join("\n")).toContain("dont_remember");
		expect(onSessionKey).toHaveBeenLastCalledWith(
			expect.objectContaining({ sessionKey: byUsername.data?.sessionKey }),
			expect.anything(),
		);

		const byEmail = await t.client.signIn.opaque({ email, password });
		expect(byEmail.data?.exportKey).toBe(exportKey);
	});

	test("a wrong password fails with INVALID_USERNAME_OR_PASSWORD, by email still the email code", async () => {
		const { email, name } = await signUpWithUsername(t, "wrong");
		const byUsername = await t.client.signIn.opaque({
			username: name,
			password: "not-the-password",
		});
		expect(byUsername.error).toMatchObject({
			code: "INVALID_USERNAME_OR_PASSWORD",
			status: 401,
		});
		const byEmail = await t.client.signIn.opaque({
			email,
			password: "not-the-password",
		});
		expect(byEmail.error?.code).toBe("INVALID_EMAIL_OR_PASSWORD");
	});

	test("a forged proof is refused by the server with the username code", async () => {
		const { name } = await signUpWithUsername(t, "forged");
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		const started = await challenge(t, { username: name }, startLoginRequest);
		const result = await t.client.$fetch("/opaque/sign-in/complete", {
			method: "POST",
			body: { loginResult: "A".repeat(86), state: started.data!.state },
		});
		expect(result.error?.status).toBe(401);
		expect(errorCode(result)).toBe("INVALID_USERNAME_OR_PASSWORD");
	});

	test("an unknown username gets a challenge shaped like a real one, and the username code", async () => {
		const { name } = await signUpWithUsername(t, "shape");
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		const real = await challenge(t, { username: name }, startLoginRequest);
		const ghost = await challenge(t, { username: uniqueUsername("ghost") }, startLoginRequest);
		expect(ghost.error).toBeNull();
		expect(real.data?.challenge).toHaveLength(ghost.data!.challenge.length);
		expect(real.data?.state).toHaveLength(ghost.data!.state.length);
		const missing = await t.client.signIn.opaque({
			username: uniqueUsername("ghost"),
			password,
		});
		expect(missing.error?.code).toBe("INVALID_USERNAME_OR_PASSWORD");
	});

	test("unknown usernames, and usernames without an OPAQUE record, are evaluated under their own fake id", async () => {
		const coreOnly = uniqueUsername("core_only");
		// The instance's type does not carry the username plugin's fields.
		const body = {
			email: uniqueEmail("core-only"),
			name: "Core",
			password: "core-password-123",
			username: coreOnly,
		};
		await t.auth.api.signUpEmail({ body });
		const ghost = uniqueUsername("Ghost");
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		for (const [asTyped, normalised] of [
			[coreOnly, coreOnly],
			[ghost, ghost.toLowerCase()],
			[ghost.toUpperCase(), ghost.toLowerCase()],
		]) {
			const response = await challenge(t, { username: asTyped! }, startLoginRequest);
			const expected = opaqueServer.startLogin({
				serverSetup: TEST_OPAQUE_SERVER_KEY,
				userIdentifier: await makeSignature(
					`better-auth-opaque:fake-username-credential:${normalised}`,
					TEST_OPAQUE_SERVER_KEY,
				),
				registrationRecord: null,
				startLoginRequest,
			}).loginResponse;
			expect(evaluation(response.data?.challenge)).toBe(evaluation(expected));
		}
	});

	test("a username spelled like an email is not answered as that email", async () => {
		const lookalike = uniqueEmail("lookalike");
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		const asEmail = await challenge(t, { email: lookalike }, startLoginRequest);
		const asUsername = await challenge(t, { username: lookalike }, startLoginRequest);
		expect(asUsername.error).toBeNull();
		expect(evaluation(asUsername.data?.challenge)).not.toBe(
			evaluation(asEmail.data?.challenge),
		);
	});

	test("found and unknown usernames make the same database calls", async () => {
		const { name } = await signUpWithUsername(t, "queries");
		const { adapter } = await t.auth.$context;
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		const methods = ["findOne", "findMany", "count", "create", "update", "delete"] as const;
		const callsFor = async (login: Login) => {
			const spies = methods.map((method) => vi.spyOn(adapter, method));
			try {
				await challenge(t, login, startLoginRequest);
				return spies.map((spy) => spy.mock.calls.length);
			} finally {
				for (const spy of spies) spy.mockRestore();
			}
		};
		const found = await callsFor({ username: name });
		const unknown = await callsFor({ username: uniqueUsername("nobody") });
		expect(found.reduce((a, b) => a + b)).toBeGreaterThan(0);
		expect(unknown).toEqual(found);
	});

	test("the server takes exactly one of email and username", async () => {
		const { email, name } = await signUpWithUsername(t, "both");
		const { startLoginRequest } = opaqueCrypto.startLogin({ password });
		for (const body of [
			{ email, username: name, loginRequest: startLoginRequest },
			{ loginRequest: startLoginRequest },
		]) {
			const result = await t.client.$fetch("/opaque/sign-in/challenge", {
				method: "POST",
				body,
			});
			expect(result.error?.status).toBe(400);
		}
	});

	test("a 2.x record, bound to the email, opens by username with the stored email", async () => {
		const { email, name } = await signUpWithUsername(t, "legacy");
		const { exportKey } = await writeV2Record(t, email, password);
		const signIn = await t.client.signIn.opaque({ username: name, password });
		expect(signIn.error).toBeNull();
		expect(signIn.data?.exportKey).toBe(exportKey);
	});
});

describe("opaque: sign-in by username with the rest of Better Auth", () => {
	test("requireEmailVerification blocks it and sends the email on sign-in", async () => {
		await ready;
		const sent: string[] = [];
		const t = await createOpaqueTestInstance(
			{ requireEmailVerification: true },
			{
				plugins: [username()],
				emailVerification: {
					sendOnSignUp: false,
					sendOnSignIn: true,
					sendVerificationEmail: async ({ user }) => {
						sent.push(user.email);
					},
				},
			},
		);
		try {
			const { email, name } = await signUpWithUsername(t, "unverified");
			const blocked = await t.client.signIn.opaque({ username: name, password });
			expect(blocked.error?.code).toBe("EMAIL_NOT_VERIFIED");
			expect(sent).toEqual([email]);
		} finally {
			await t.server.close();
		}
	});

	test("two-factor stops it for the second factor", async () => {
		await ready;
		const t = await createOpaqueTestInstance(
			{},
			{ plugins: [username(), twoFactor({ otpOptions: { sendOTP: () => {} } })] },
		);
		try {
			const { email, name, exportKey } = await signUpWithUsername(t, "second");
			const { internalAdapter } = await t.auth.$context;
			const found = await internalAdapter.findUserByEmail(email);
			await internalAdapter.updateUser(found!.user.id, {
				twoFactorEnabled: true,
			} as never);
			const device = t.createSessionClient();
			const signIn = await device.signIn.opaque({ username: name, password });
			expect(signIn.data).toMatchObject({ twoFactorRedirect: true, exportKey });
			expect((await device.getSession()).data).toBeNull();
		} finally {
			await t.server.close();
		}
	});

	test("is rate limited and padded like sign-in by email", async () => {
		await ready;
		const t = await createOpaqueTestInstance(
			{ timingSafeResponseMs: 100 },
			{ plugins: [username()], rateLimit: { enabled: true } },
		);
		try {
			const statuses: number[] = [];
			for (let i = 0; i < 4; i++) {
				const { startLoginRequest } = opaqueCrypto.startLogin({ password });
				const started = performance.now();
				const result = await challenge(
					t,
					{ username: uniqueUsername("limited") },
					startLoginRequest,
				);
				statuses.push(result.error?.status ?? 200);
				if (i === 0) expect(performance.now() - started).toBeGreaterThanOrEqual(95);
			}
			expect(statuses).toEqual([200, 200, 200, 429]);
		} finally {
			await t.server.close();
		}
	});
});

describe("opaque: sign-in by username without a usable username plugin", () => {
	test("refuses it with USERNAME_UNSUPPORTED when the plugin is not installed", async () => {
		await ready;
		const t = await createOpaqueTestInstance();
		try {
			const signIn = await t.client.signIn.opaque({ username: "someone", password });
			expect(signIn.error).toMatchObject({ code: "USERNAME_UNSUPPORTED", status: 400 });
		} finally {
			await t.server.close();
		}
	});

	test("warns and refuses usernames when the plugin's parts are missing", async () => {
		await ready;
		const warnings: string[] = [];
		// Same id and user field as the real plugin, without what this plugin borrows.
		const partial = {
			id: "username",
			schema: {
				user: { fields: { username: { type: "string", required: false } } },
			},
		} satisfies BetterAuthPlugin;
		const t = await createOpaqueTestInstance(
			{},
			{
				plugins: [partial],
				logger: {
					level: "warn",
					log: (level, message) => {
						if (level === "warn") warnings.push(message);
					},
				},
			},
		);
		try {
			const signIn = await t.client.signIn.opaque({ username: "someone", password });
			expect(signIn.error?.code).toBe("USERNAME_UNSUPPORTED");
			expect(warnings).toEqual(
				expect.arrayContaining([expect.stringContaining("username plugin")]),
			);
			const signUp = await t.client.signUp.opaque({
				email: uniqueEmail("partial"),
				name: "Partial",
				password,
				username: "someone",
			});
			expect(signUp.error?.code).toBe("USERNAME_UNSUPPORTED");
		} finally {
			await t.server.close();
		}
	});
});
