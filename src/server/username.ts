import {
	APIError,
	type AuthContext,
	type GenericEndpointContext,
} from "better-auth";

type Rejection = { code: string; message: string };
type IsUsernameAvailable = (
	context: GenericEndpointContext & { body: { username: string } },
) => Promise<{ available: boolean }>;
// The username plugin's own options; only the display-name check reads them.
type DisplayOptions = {
	displayUsernameValidator?: (value: string) => boolean | Promise<boolean>;
	validationOrder?: {
		displayUsername?: "pre-normalization" | "post-normalization";
	};
};

export interface Usernames {
	normalize: (username: string) => Promise<string>;
	/**
	 * Applies to an OPAQUE sign-up what the username plugin's before hooks
	 * apply to `/sign-up/email`, and rewrites `input` the same way. They are
	 * bound to core's path, and its database hook alone would validate only
	 * for new emails, turning a rejected username into an existence oracle.
	 */
	checkSignUp: (
		ctx: GenericEndpointContext,
		input: Record<string, unknown>,
	) => Promise<void>;
}

/**
 * Borrows Better Auth's username plugin rather than re-implementing it: its
 * normalisers from its schema, its format and uniqueness checks from its
 * `isUsernameAvailable` endpoint, its error codes from `$ERROR_CODES`.
 * Mirrored, because nothing reachable runs them: the display-name validator
 * and the two rules of its `/sign-up/email` hooks that copy a display name
 * into the username and the username into the display name.
 *
 * `unsupported` means the plugin is installed but one of those pieces was
 * not found, so usernames have to be refused rather than left unchecked.
 */
export function usernameSupport(context: AuthContext): {
	usernames: Usernames | null;
	unsupported: boolean;
} {
	const plugin = context.options.plugins?.find((p) => p.id === "username");
	if (!plugin) return { usernames: null, unsupported: false };
	const fields = plugin.schema?.user?.fields;
	const normalizeUsername = fields?.username?.transform?.input;
	const normalizeDisplay = fields?.displayUsername?.transform?.input;
	const isUsernameAvailable = plugin.endpoints?.isUsernameAvailable as
		| IsUsernameAvailable
		| undefined;
	const taken = plugin.$ERROR_CODES?.USERNAME_IS_ALREADY_TAKEN;
	const invalidUsername = plugin.$ERROR_CODES?.INVALID_USERNAME;
	const invalidDisplay = plugin.$ERROR_CODES?.INVALID_DISPLAY_USERNAME;
	if (
		!normalizeUsername ||
		!isUsernameAvailable ||
		!taken ||
		!invalidUsername ||
		!invalidDisplay
	) {
		return { usernames: null, unsupported: true };
	}
	const { displayUsernameValidator, validationOrder } = (plugin.options ??
		{}) as DisplayOptions;

	const rejection = async (
		ctx: GenericEndpointContext,
		username: string,
	): Promise<Rejection | null> => {
		try {
			const { available } = await isUsernameAvailable({
				...ctx,
				body: { username },
				asResponse: false,
				returnHeaders: false,
				returnStatus: false,
			} as Parameters<IsUsernameAvailable>[0]);
			return available ? null : taken;
		} catch (error) {
			// Its format errors; everything else is a real failure.
			if (
				error instanceof APIError &&
				error.status === "UNPROCESSABLE_ENTITY"
			) {
				return error.body as Rejection;
			}
			throw error;
		}
	};

	return {
		unsupported: false,
		usernames: {
			normalize: async (username) =>
				String(await normalizeUsername(username)),

			checkSignUp: async (ctx, input) => {
				// Anything else would skip the checks below and fail, or be coerced,
				// only in the database hook, which runs for new emails alone. Null
				// means none, as it does for core's sign-up.
				for (const [field, code] of [
					["username", invalidUsername],
					["displayUsername", invalidDisplay],
				] as const) {
					const value = input[field];
					if (value != null && typeof value !== "string") {
						throw APIError.from("BAD_REQUEST", code);
					}
				}
				if (
					input.username === undefined &&
					typeof input.displayUsername === "string"
				) {
					// As core does: a display name that is a valid username is the
					// username too, and must then be free.
					const reason = await rejection(ctx, input.displayUsername);
					if (reason === null || reason === taken) {
						input.username = input.displayUsername;
					}
					if (reason === taken) throw APIError.from("BAD_REQUEST", taken);
				} else if (typeof input.username === "string") {
					const reason = await rejection(ctx, input.username);
					// 400 like core's sign-up, where the endpoint answers 422.
					if (reason) throw APIError.from("BAD_REQUEST", reason);
				}
				if (!normalizeDisplay) return;
				if (input.username && !input.displayUsername) {
					input.displayUsername = input.username;
				}
				// The database hook validates a defaulted display name too, so it
				// is checked here as well, where the outcome cannot depend on the
				// email.
				if (
					typeof input.displayUsername === "string" &&
					displayUsernameValidator
				) {
					const value =
						validationOrder?.displayUsername === "post-normalization"
							? String(await normalizeDisplay(input.displayUsername))
							: input.displayUsername;
					if (!(await displayUsernameValidator(value))) {
						throw APIError.from("BAD_REQUEST", invalidDisplay);
					}
				}
			},
		},
	};
}
