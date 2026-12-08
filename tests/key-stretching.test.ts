import { ready } from "@serenity-kit/opaque";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import type { OpaqueClientOptions } from "../src/client";
import {
	createOpaqueTestInstance,
	type OpaqueTestInstance,
	password,
	uniqueEmail,
} from "./helpers";

// Cheap enough for CI and different from the default, which is what matters.
const stretched: OpaqueClientOptions = {
	keyStretching: {
		"argon2id-custom": { iterations: 1, memory: 1024, parallelism: 1 },
	},
};

describe("opaque: keyStretching", () => {
	let t: OpaqueTestInstance;
	const resetTokens = new Map<string, string>();

	beforeAll(async () => {
		await ready;
		t = await createOpaqueTestInstance({
			sendResetPassword: async ({ user, token }) => {
				resetTokens.set(user.email, token);
			},
		});
	});
	afterAll(() => t.server.close());

	// A password that only the stretched client can use proves the record was
	// registered under the setting.
	const expectOnlyStretchedSignIn = async (email: string, secret: string) => {
		const own = await t
			.createSessionClient(stretched)
			.signIn.opaque({ email, password: secret });
		expect(own.error).toBeNull();
		const other = await t.client.signIn.opaque({ email, password: secret });
		expect(other.error?.code).toBe("INVALID_EMAIL_OR_PASSWORD");
		return own.data!;
	};

	test("sign-up and sign-in use it, and a default client is refused", async () => {
		const email = uniqueEmail("stretch");
		const device = t.createSessionClient(stretched);
		const signUp = await device.signUp.opaque({ email, name: "S", password });
		expect(signUp.error).toBeNull();
		const signIn = await expectOnlyStretchedSignIn(email, password);
		expect(signIn.exportKey).toBe(signUp.data?.exportKey);

		const defaultEmail = uniqueEmail("stretch-default");
		await t.client.signUp.opaque({ email: defaultEmail, name: "D", password });
		const refused = await device.signIn.opaque({ email: defaultEmail, password });
		expect(refused.error?.code).toBe("INVALID_EMAIL_OR_PASSWORD");
	});

	test("change-password uses it for both the old and the new password", async () => {
		const email = uniqueEmail("stretch-change");
		const device = t.createSessionClient(stretched);
		await device.signUp.opaque({ email, name: "S", password });
		await device.signIn.opaque({ email, password });
		const change = await device.opaque.changePassword({
			currentPassword: password,
			newPassword: "stretched-new-password",
		});
		expect(change.error).toBeNull();
		const signIn = await expectOnlyStretchedSignIn(
			email,
			"stretched-new-password",
		);
		expect(signIn.exportKey).toBe(change.data?.exportKey);
	});

	// The record only opens under the setting, so success proves it was used.
	test("verifyPassword uses it", async () => {
		const email = uniqueEmail("stretch-verify");
		const device = t.createSessionClient(stretched);
		await device.signUp.opaque({ email, name: "S", password });
		const signIn = await device.signIn.opaque({ email, password });
		const verify = await device.opaque.verifyPassword({ password });
		expect(verify.error).toBeNull();
		expect(verify.data?.exportKey).toBe(signIn.data?.exportKey);
	});

	test("set-password uses it", async () => {
		const email = uniqueEmail("stretch-set");
		await t.auth.api.signUpEmail({
			body: { email, name: "S", password: "core-password-123" },
		});
		const device = t.createSessionClient(stretched);
		await device.signIn.email({ email, password: "core-password-123" });
		const set = await device.opaque.setPassword({ password });
		expect(set.error).toBeNull();
		const signIn = await expectOnlyStretchedSignIn(email, password);
		expect(signIn.exportKey).toBe(set.data?.exportKey);
	});

	test("reset-password uses it", async () => {
		const email = uniqueEmail("stretch-reset");
		const device = t.createSessionClient(stretched);
		await device.signUp.opaque({ email, name: "S", password });
		await device.opaque.requestPasswordReset({ email });
		const reset = await device.opaque.resetPassword({
			token: resetTokens.get(email)!,
			newPassword: "stretched-reset-password",
		});
		expect(reset.error).toBeNull();
		const signIn = await expectOnlyStretchedSignIn(
			email,
			"stretched-reset-password",
		);
		expect(signIn.exportKey).toBe(reset.data?.exportKey);
	});
});
