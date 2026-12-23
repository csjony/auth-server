/** The public demo's made-up account and the apps that ship with the server. */
export const DEMO_EMAIL = 'demo@auth.example';
// Shown on the sign-in page of the public demo, so anyone can try it. Not a secret.
export const DEMO_PASSWORD = 'demo password 2026';
export const DEMO_CLIENT_ID = 'demo-web';
export const DEMO_CLIENT_PATH = '/demo/';
// The admin console signs in through this server like any other app.
export const ADMIN_CLIENT_ID = 'admin-console';
export const ADMIN_CLIENT_PATH = '/admin/';
// A made-up third-party app, to show the consent screen.
export const THIRD_PARTY_CLIENT_ID = 'acme-analytics';
export const BUILT_IN_CLIENTS = [DEMO_CLIENT_ID, ADMIN_CLIENT_ID, THIRD_PARTY_CLIENT_ID];
