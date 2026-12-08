// Generated with @serenity-kit/opaque 0.9.0, the version 2.x and the 3.0.0
// pre-releases shipped. Each entry: a server setup and its public key; a
// record registered under it by the 0.9 client and server for `credentialId`,
// with the password and the export key that registration returned; and the
// first 32 bytes (the OPRF evaluation) of the 0.9 server's answer to
// `loginRequest` for an unknown `email`, computed under
// fakeCredentialId(serverSetup, email).
export const LEGACY_SETUPS = {
	// 1.x cannot parse this one, so the plugin has to convert it.
	converted: {
		serverSetup:
			"ER_uW2KsyxUZRFhdQujGwHFLb-AK9EOU4Neq__YwLM9con8X9r684T47F0Qg7NN2qslNTutg3KbRCSQ2EZDjKAnrDZ2qsiokJDAtYNF9G1XvzpzZ4jOiRCVNNIK6LrUGxtJYymW0AunqvZIDjxEgk2HN8epULOnTo8x3QPXCSA8",
		serverPublicKey: "PvpFS9pmyzrWMOjQ-h0jJgxmv3gUx9SfVc-UDp_X9zg",
		credentialId: "legacy-a-credential-id",
		password: "legacy a password",
		registrationRecord:
			"bjDfGPoaKjYbcuovP_K--UKRgR5tkYrFPzmptT27fhY3MyGb7w9e196TqNpGfQVI2IDmbHxF92Bd6_SC2njqFC4CSAAmoiMdFA1cCn6GCANE3FQQ390YGqZO-afAsUPgATo73yB_U5NC-OYYelia7ZD04eFt4jzUdRKDnqhM-7jPjSfubOJw2VeFXCn6coOXUkKFHPvHfQ0ACJXYSSIv6pf3pbvZIztPD6uoRzcU4EGwhuWqR4VDvL-g3Zy2Vm7Z",
		exportKey:
			"HG7NpIX9gQnwg0dpsfZbYNDeu0G4q-VKQZr7s_rD8DeMUikhjHN0A6sB8XftETO4Wo-fdEASWOCYtj4B1yVeVg",
		unknownEmail: {
			email: "unknown-a@legacy.test",
			loginRequest:
				"WqkPoYkuxOKdkI8Sz9gQe62LvzVtD3BEPxf3f1LpIRUngCLljAbnZahcRts1Rznn79XrKQLDK2Egf9cdfYeQE8zcs6Yycp5_Z4_MD0zmXOgznuPiAjEM2uO34FiMtbMZ",
			evaluation: "LKM8kKD-63y5EufEpvUdL4TdatOZ_N9xA-jjLhTvUkU",
		},
	},
	// About one 0.9 setup in eight also parses as a 1.x one and is used as is.
	parsedAsIs: {
		serverSetup:
			"zer5dF8WGnCr0CYh95ZLdm5WreMzvo3Q6H_i8VxpFNMeI3kli7wsYsq1MIcbbZM-qSyvbpOZ59kZ5zrQRVu018GzpQbfzPunqvgPgT3BhBzQGNF3q3dYsSGSJE8tYngJ6lR1AKu1cfoKBXBmuL8BM413am9ET9_z0NdgGroN9QI",
		serverPublicKey: "NH0gxOiw266ITMATlwYWfjNM0tyN5wiX4X9NLiFsKX4",
		credentialId: "legacy-b-credential-id",
		password: "legacy b password",
		registrationRecord:
			"xEQYzBHxZX6jFs4n2KqxohJSqtxMRxsmTSDTW1hcMXAl4kH3mxc2KZVD6jq00d2UwQ_mS-9SWVGE_Hlels81rzkMw3f8Hr57S6UWVUcu929BkDKNtBIwz4NoFqNgcQkkyqOxIX4Fe0Nv9vjVsBoadsLc7U6JWT5816OezQVnS3OCeZ3x3YVl3tmvoSLQXTmR5QB_bnqqfptnOuxf3OOqmJM0mzCeTDvi_wbg9dwOw1qn8NUpu36Bj8HPIotmXPvJ",
		exportKey:
			"FiKZP_4edEaEmRxeAKT-Bqh5QHfxmIqR1eG3wRWnQ0MtT9hEXBnWlPM-QCUaXAdd-6uzj-zJlunCuw8HAfD99A",
		unknownEmail: {
			email: "unknown-b@legacy.test",
			loginRequest:
				"DikgQ0Zwd4eoQrFNqlklDKAW0yG5whbovrqMhgpK2zXP8YBNSjKIBFY76S5Xwm__FQ4xs9MGBMsvuHcBZXh229Q-Am9rPVIcEyrbxL30Y6vUuXyqccuMdVzijkOc5gZA",
			evaluation: "Xr5i3puPzAiRYQU12qlfhNqTlZV_UyTS2t2Drqvb7iU",
		},
	},
};
