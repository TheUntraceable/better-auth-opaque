// Fixed key so registration records stay valid across the server instances a
// test file may create. Test-only; never reuse outside this suite.
// Kept apart from helpers.ts, whose better-auth/test import only loads under
// vitest, so the manual server in tests/server.ts can share it.
// Made by @serenity-kit/opaque 1.x; 0.9-format keys are covered by
// legacy-setup.test.ts.
export const TEST_OPAQUE_SERVER_KEY =
	"5paVIlTo9-rcIE18dimlvLmpiMqmvSOF-IGgjy9NqArHIMaTkLG7xPmntIH1Z6fA6opbAsSCljNy6H_kq6sMHmm6dNAtFRe0itR7LOW0ejEc2h3f-6oNR8vEWr_z6j0JVnNkSa4nHYpklg0PecFv34SN41lAUB8rUs3aK7mD4VQ";
