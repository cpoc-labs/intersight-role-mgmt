// Supabase connection. The publishable (anon) key is designed to be public: it can do NOTHING on its own,
// because every table is locked and only signed-in users with a profile can read or write (see supabase-setup.sql).
// NEVER put the service_role key or any Intersight key in this file.
window.APP_CONFIG = {
  SUPABASE_URL: 'https://jpoxtkywpqafxibrvtzp.supabase.co',
  SUPABASE_ANON_KEY: 'sb_publishable_4JDhdoWeBkM141tRH1VnEQ_MJZPx1oy',
  EMAIL_DOMAIN: 'ism.example.com',     // usernames are mapped to <username>@<this domain> (must match supabase-setup.sql)
  FUNCTION_NAME: 'intersight-proxy',        // name of the deployed Edge Function (the Supabase editor may have named it differently)
  IDLE_MINUTES: 30,                   // automatic sign-out after this many minutes without activity
};
