import { client as opaqueCrypto, ready } from "@serenity-kit/opaque";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import { OpaqueFetchError } from "../src/client";
import {
	createOpaqueTestInstance,
	errorCode,
	type OpaqueTestInstance,
	password,
	TEST_OPAQUE_PUBLIC_KEY,
	uniqueEmail,
} from "./helpers";

type Device = ReturnType<OpaqueTestInstance["createSessionClient"]>;

// A raw challenge plus the proof for it, so a test can choose where the
// state goes.
const rawChallenge = async (device: Device, secret = password) => {
	const { clientLoginState, startLoginRequest } = opaqueCrypto.startLogin({
		password: secret,
	});
	const challenge = await device.$fetch<{ challenge: string; state: string }>(
		"/opaque/verify-password/challenge",
		{ method: "POST", body: { loginRequest: startLoginRequest } },
	);
	const proof = opaqueCrypto.finishLogin({
		clientLoginState,
		loginResponse: challenge.data!.challenge,
		password: secret,
	});
	return { state: challenge.data!.state, loginResult: proof!.finishLoginRequest };
};

const complete = (
	device: Device,
	body: { loginResult: string; state: string },
) =>
	device.$fetch<{ status: boolean }>("/opaque/verify-password/complete", {
		method: "POST",
		body,
	});

describe("opaque: verifyPassword", () => {
	let t: OpaqueTestInstance;
	const onSessionKey = vi.fn();

	beforeAll(async () => {
		await ready;
		t = await createOpaqueTestInstance({ onSessionKey });
	});
	afterAll(() => t.server.close());

	const signedIn = async (prefix: string) => {
		const email = uniqueEmail(prefix);
		await t.client.signUp.opaque({ email, name: "Verify", password });
		const device = t.createSessionClient();
		const signIn = await device.signIn.opaque({ email, password });
		return { email, device, signIn, userId: signIn.data!.user.id };
	};

	const sessionsOf = async (userId: string) =>
		(await (await t.auth.$context).internalAdapter.listSessions(userId)).map(
			(session) => session.token,
		);

	test("returns the sign-in export key and leaves the session as it was", async () => {
		const { device, signIn, userId } = await signedIn("verify");
		const sessionsBefore = await sessionsOf(userId);
		const keyCallsBefore = onSessionKey.mock.calls.length;
		let setCookies: string[] = [];

		const verify = await device.opaque.verifyPassword(
			{ password },
			{
				onResponse: ({ response }) => {
					setCookies = response.headers.getSetCookie();
				},
			},
		);
		expect(verify.error).toBeNull();
		expect(verify.data).toMatchObject({
			status: true,
			exportKey: signIn.data?.exportKey,
			serverPublicKey: TEST_OPAQUE_PUBLIC_KEY(),
		});
		expect(setCookies).toEqual([]);
		expect(onSessionKey.mock.calls.length).toBe(keyCallsBefore);
		expect(await sessionsOf(userId)).toEqual(sessionsBefore);
		expect((await device.getSession()).data?.session.token).toBe(
			signIn.data?.token,
		);
	});

	test("a wrong password fails with INVALID_PASSWORD and the session keeps working", async () => {
		const { email, device, userId } = await signedIn("verify-wrong");
		const sessionsBefore = await sessionsOf(userId);
		const verify = await device.opaque.verifyPassword({
			password: "not-the-password",
		});
		expect(verify.data).toBeNull();
		expect(verify.error).toMatchObject({ code: "INVALID_PASSWORD", status: 401 });
		expect((await device.getSession()).data?.user.email).toBe(email);
		expect(await sessionsOf(userId)).toEqual(sessionsBefore);
	});

	test("a forged proof is refused by the server with the same code", async () => {
		const { device } = await signedIn("verify-forged");
		const { state } = await rawChallenge(device);
		const result = await complete(device, { loginResult: "A".repeat(86), state });
		expect(result.error?.status).toBe(401);
		expect(errorCode(result)).toBe("INVALID_PASSWORD");
	});

	test("hooks fire once with the outcome and throw: true throws", async () => {
		const { device } = await signedIn("verify-hooks");
		const onSuccess = vi.fn();
		const onError = vi.fn();
		await device.opaque.verifyPassword({ password }, { onSuccess, onError });
		await device.opaque.verifyPassword({
			password: "not-the-password",
			fetchOptions: { onSuccess, onError },
		});
		expect(onSuccess).toHaveBeenCalledTimes(1);
		expect(onError).toHaveBeenCalledTimes(1);
		await expect(
			device.opaque.verifyPassword(
				{ password: "not-the-password" },
				{ throw: true },
			),
		).rejects.toBeInstanceOf(OpaqueFetchError);
	});

	test("refuses a server whose key does not match the pin", async () => {
		const { email } = await signedIn("verify-pin");
		const device = t.createSessionClient({ serverPublicKey: "nope" });
		// The pinned action would refuse to sign in, so do it by hand.
		const { clientLoginState, startLoginRequest } = opaqueCrypto.startLogin({
			password,
		});
		const challenge = await device.$fetch<{ challenge: string; state: string }>(
			"/opaque/sign-in/challenge",
			{ method: "POST", body: { email, loginRequest: startLoginRequest } },
		);
		const proof = opaqueCrypto.finishLogin({
			clientLoginState,
			loginResponse: challenge.data!.challenge,
			password,
		});
		const signIn = await device.$fetch("/opaque/sign-in/complete", {
			method: "POST",
			body: { loginResult: proof!.finishLoginRequest, state: challenge.data!.state },
		});
		expect(signIn.error).toBeNull();

		const verify = await device.opaque.verifyPassword({ password });
		expect(verify.error?.code).toBe("SERVER_KEY_MISMATCH");
	});

	test("needs a session", async () => {
		const verify = await t.client.opaque.verifyPassword({ password });
		expect(verify.error?.status).toBe(401);
		const result = await t.client.$fetch("/opaque/verify-password/complete", {
			method: "POST",
			body: { loginResult: "A".repeat(86), state: "x" },
		});
		expect(result.error?.status).toBe(401);
	});

	test("an account without an OPAQUE password gets NO_OPAQUE_ACCOUNT", async () => {
		const email = uniqueEmail("verify-social");
		await t.auth.api.signUpEmail({
			body: { email, name: "Social", password: "core-password-123" },
		});
		const device = t.createSessionClient();
		await device.signIn.email({ email, password: "core-password-123" });
		const verify = await device.opaque.verifyPassword({ password });
		expect(verify.error).toMatchObject({ code: "NO_OPAQUE_ACCOUNT", status: 400 });
	});

	test("rejects a state issued to another user", async () => {
		const alice = await signedIn("verify-alice");
		const mallory = await signedIn("verify-mallory");
		const stolen = await complete(mallory.device, await rawChallenge(alice.device));
		expect(stolen.error?.status).toBe(401);
		expect(errorCode(stolen)).toBe("USER_MISMATCH");
	});

	test("a state can be used exactly once", async () => {
		const { device } = await signedIn("verify-replay");
		const body = await rawChallenge(device);
		expect((await complete(device, body)).data?.status).toBe(true);
		const replay = await complete(device, body);
		expect(replay.error?.status).toBe(400);
		expect(errorCode(replay)).toBe("INVALID_LOGIN_STATE");
	});

	test("rejects sign-in and change-password states", async () => {
		const { email, device } = await signedIn("verify-cross");
		const signInLogin = opaqueCrypto.startLogin({ password });
		const signInChallenge = await t.client.$fetch<{
			challenge: string;
			state: string;
		}>("/opaque/sign-in/challenge", {
			method: "POST",
			body: { email, loginRequest: signInLogin.startLoginRequest },
		});
		const signInProof = opaqueCrypto.finishLogin({
			clientLoginState: signInLogin.clientLoginState,
			loginResponse: signInChallenge.data!.challenge,
			password,
		});
		const changeLogin = opaqueCrypto.startLogin({ password });
		const changeChallenge = await device.$fetch<{
			loginChallenge: string;
			state: string;
		}>("/opaque/change-password/challenge", {
			method: "POST",
			body: {
				loginRequest: changeLogin.startLoginRequest,
				registrationRequest: opaqueCrypto.startRegistration({ password })
					.registrationRequest,
			},
		});
		const changeProof = opaqueCrypto.finishLogin({
			clientLoginState: changeLogin.clientLoginState,
			loginResponse: changeChallenge.data!.loginChallenge,
			password,
		});
		for (const [proof, state] of [
			[signInProof, signInChallenge.data!.state],
			[changeProof, changeChallenge.data!.state],
		] as const) {
			const crossed = await complete(device, {
				loginResult: proof!.finishLoginRequest,
				state,
			});
			expect(crossed.error?.status).toBe(400);
			expect(errorCode(crossed)).toBe("INVALID_LOGIN_STATE");
		}
	});

	test("a challenge issued before a password change cannot complete after it", async () => {
		const { device } = await signedIn("verify-stale");
		const body = await rawChallenge(device);
		const change = await device.opaque.changePassword({
			currentPassword: password,
			newPassword: "rotated-rotated",
		});
		expect(change.error).toBeNull();
		const result = await complete(device, body);
		expect(result.error?.status).toBe(400);
		expect(errorCode(result)).toBe("INVALID_LOGIN_STATE");
	});
});

describe("opaque: verifyPassword and session freshness", () => {
	test("works on a session older than freshAge", async () => {
		await ready;
		const t = await createOpaqueTestInstance({}, { session: { freshAge: 60 } });
		try {
			const email = uniqueEmail("verify-old");
			await t.client.signUp.opaque({ email, name: "Old", password });
			const device = t.createSessionClient();
			const signIn = await device.signIn.opaque({ email, password });
			// Date only: faking timers would stall the in-process HTTP server.
			vi.setSystemTime(Date.now() + 120_000);

			const change = await device.opaque.changePassword({
				currentPassword: password,
				newPassword: "never-applied-password",
			});
			expect(change.error?.code).toBe("SESSION_NOT_FRESH");
			const verify = await device.opaque.verifyPassword({ password });
			expect(verify.error).toBeNull();
			expect(verify.data?.exportKey).toBe(signIn.data?.exportKey);
		} finally {
			vi.useRealTimers();
			await t.server.close();
		}
	});
});
