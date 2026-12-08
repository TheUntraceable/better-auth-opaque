import { ready, server } from "@serenity-kit/opaque";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import { opaque } from "../src/server";
import {
	createOpaqueTestInstance,
	errorCode,
	type OpaqueTestInstance,
	password,
	uniqueEmail,
} from "./helpers";
import { LEGACY_SETUPS } from "./legacy-setup-fixtures";

const bytes = (value: string) => Buffer.from(value, "base64url");

beforeAll(async () => {
	await ready;
});

describe.each([
	["a 0.9 setup that 1.x cannot parse", LEGACY_SETUPS.converted, false],
	["a 0.9 setup that 1.x parses as is", LEGACY_SETUPS.parsedAsIs, true],
] as const)("opaque: %s", (_, fixture, parsesAsIs) => {
	let t: OpaqueTestInstance;
	const email = uniqueEmail("legacy");

	beforeAll(async () => {
		t = await createOpaqueTestInstance(
			{ serverSetup: fixture.serverSetup },
			{},
			{ serverPublicKey: fixture.serverPublicKey },
		);
		const { internalAdapter } = await t.auth.$context;
		const user = await internalAdapter.createUser(
			{ email, name: "Legacy", emailVerified: true },
			{ method: "opaque" },
		);
		await internalAdapter.createAccount({
			providerId: "opaque",
			accountId: user.id,
			userId: user.id,
			registrationRecord: fixture.registrationRecord,
			credentialId: fixture.credentialId,
		});
	});
	afterAll(() => t.server.close());

	test("the fixture exercises the intended path", () => {
		const parse = () => server.getPublicKey(fixture.serverSetup);
		if (parsesAsIs) expect(parse).not.toThrow();
		else expect(parse).toThrow();
	});

	test("signs in an account registered under 0.9 with its old export key", async () => {
		const signIn = await t.client.signIn.opaque({
			email,
			password: fixture.password,
		});
		expect(signIn.error).toBeNull();
		expect(signIn.data?.token).toBeTruthy();
		expect(signIn.data?.exportKey).toBe(fixture.exportKey);
		expect(signIn.data?.serverPublicKey).toBe(fixture.serverPublicKey);
	});

	test("rejects a wrong password", async () => {
		const signIn = await t.client.signIn.opaque({
			email,
			password: `${fixture.password}!`,
		});
		expect(errorCode(signIn)).toBe("INVALID_EMAIL_OR_PASSWORD");
	});

	test("answers an unknown email with the same evaluation as 0.9 did", async () => {
		const challenge = await t.client.$fetch<{ challenge: string }>(
			"/opaque/sign-in/challenge",
			{
				method: "POST",
				body: {
					email: fixture.unknownEmail.email,
					loginRequest: fixture.unknownEmail.loginRequest,
				},
			},
		);
		expect(challenge.error).toBeNull();
		expect(bytes(challenge.data!.challenge).subarray(0, 32)).toEqual(
			bytes(fixture.unknownEmail.evaluation),
		);
	});

	test("registers and signs in new accounts", async () => {
		const fresh = uniqueEmail("legacy-new");
		const signUp = await t.client.signUp.opaque({
			email: fresh,
			name: "New",
			password,
		});
		expect(signUp.error).toBeNull();
		const signIn = await t.client.signIn.opaque({ email: fresh, password });
		expect(signIn.error).toBeNull();
		expect(signIn.data?.exportKey).toBe(signUp.data?.exportKey);
	});
});

test("a 128-byte value that is neither a 1.x nor a 0.9 setup still fails at startup", async () => {
	await expect(
		opaque({ serverSetup: "_".repeat(171) }).init({
			logger: { warn: vi.fn() },
			options: {},
		} as never),
	).rejects.toThrow("not a valid OPAQUE server setup");
});
