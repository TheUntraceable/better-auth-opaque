import { ready } from "@serenity-kit/opaque";
import { username } from "better-auth/plugins";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import {
	createOpaqueTestInstance,
	type OpaqueTestInstance,
	password,
	uniqueEmail,
	uniqueUsername,
} from "./helpers";

describe("opaque: sign-up with the username plugin", () => {
	let t: OpaqueTestInstance;
	const onExistingUserSignUp = vi.fn();
	const taken = uniqueUsername("taken");
	const registered = uniqueEmail("registered");

	beforeAll(async () => {
		await ready;
		t = await createOpaqueTestInstance(
			{ onExistingUserSignUp },
			{
				plugins: [
					username({ displayUsernameValidator: (value) => !value.includes("!") }),
				],
			},
		);
		const first = await t.client.signUp.opaque({
			email: registered,
			name: "First",
			password,
			username: taken,
		});
		expect(first.error).toBeNull();
	});
	afterAll(() => t.server.close());

	const stored = async (email: string) =>
		(await (await t.auth.$context).internalAdapter.findUserByEmail(email))
			?.user as { username?: string; displayUsername?: string } | undefined;

	test("stores the normalised username and keeps the typed one for display, as signUp.email does", async () => {
		const email = uniqueEmail("mixed");
		const name = uniqueUsername("Mixed_Case");
		const signUp = await t.client.signUp.opaque({
			email,
			name: "Mixed",
			password,
			username: name,
		});
		expect(signUp.error).toBeNull();
		expect(await stored(email)).toMatchObject({
			username: name.toLowerCase(),
			displayUsername: name,
		});
	});

	test("a display name that is a valid username becomes the username, as signUp.email does", async () => {
		const email = uniqueEmail("display-only");
		const name = uniqueUsername("Display");
		await t.client.signUp.opaque({
			email,
			name: "Display",
			password,
			displayUsername: name,
		});
		expect(await stored(email)).toMatchObject({
			username: name.toLowerCase(),
			displayUsername: name,
		});
	});

	test.each([
		["a taken username", { username: taken }, "USERNAME_IS_ALREADY_TAKEN"],
		["a taken username in other casing", { username: taken.toUpperCase() }, "USERNAME_IS_ALREADY_TAKEN"],
		["a display name that takes a taken username", { displayUsername: taken }, "USERNAME_IS_ALREADY_TAKEN"],
		["an invalid username", { username: "no spaces" }, "INVALID_USERNAME"],
		["a short username", { username: "ab" }, "USERNAME_TOO_SHORT"],
		["a display name the app rejects", { username: uniqueUsername("ok"), displayUsername: "Bad!" }, "INVALID_DISPLAY_USERNAME"],
		["an empty username", { username: "" }, "INVALID_USERNAME"],
		...(
			[
				["a number", 12345],
				["an object", { name: "x" }],
				["an array", ["x"]],
			] as const
		).flatMap(([kind, value]) => [
			[`${kind} as the username`, { username: value }, "INVALID_USERNAME"] as const,
			[`${kind} as the display name`, { displayUsername: value }, "INVALID_DISPLAY_USERNAME"] as const,
		]),
	] as const)("%s is answered the same whether or not the email is registered", async (_, fields, code) => {
		const calls = onExistingUserSignUp.mock.calls.length;
		const results = [];
		for (const email of [registered, uniqueEmail("fresh")]) {
			const result = await t.client.signUp.opaque({
				email,
				name: "Second",
				password,
				...fields,
			});
			results.push({ status: result.error?.status, code: result.error?.code });
		}
		expect(results[0]).toEqual(results[1]);
		expect(results[1]).toEqual({ status: 400, code });
		// Rejected before the lookup, so the existing account was never reached.
		expect(onExistingUserSignUp.mock.calls.length).toBe(calls);
	});

	test("null and an empty display name mean none, the same for both emails", async () => {
		for (const fields of [
			{ username: null },
			{ displayUsername: null },
			{ displayUsername: "" },
		]) {
			for (const email of [registered, uniqueEmail("none")]) {
				const result = await t.client.signUp.opaque({
					email,
					name: "None",
					password,
					...fields,
				});
				expect(result.error).toBeNull();
			}
		}
	});

	test("an existing email with a free username still answers as before", async () => {
		const calls = onExistingUserSignUp.mock.calls.length;
		const result = await t.client.signUp.opaque({
			email: registered,
			name: "Again",
			password,
			username: uniqueUsername("free"),
		});
		expect(result.error).toBeNull();
		expect(result.data).toMatchObject({ status: true, token: null });
		expect(onExistingUserSignUp.mock.calls.length).toBe(calls + 1);
	});
});

describe("opaque: sign-up without the username plugin", () => {
	test("ignores a username field, as before", async () => {
		await ready;
		const t = await createOpaqueTestInstance();
		try {
			const email = uniqueEmail("no-plugin");
			const signUp = await t.client.signUp.opaque({
				email,
				name: "Plain",
				password,
				username: "whatever",
			});
			expect(signUp.error).toBeNull();
			const signIn = await t.client.signIn.opaque({ email, password });
			expect(signIn.error).toBeNull();
		} finally {
			await t.server.close();
		}
	});
});
