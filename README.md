# Intersight Role Manager (web, GitHub Pages + Supabase)

The same app as the local version, but it can be hosted on **GitHub Pages** without hosting or exposing any credential.

```
Browser (GitHub Pages: static files only)
   │  sign in (Supabase Auth)                 ┌───────────────────────────────┐
   ├────────────────────────────────────────► │ Supabase Postgres (RLS locked)│  accounts, usage_tracking, role_templates,
   │  read / write rows as the signed-in user │                               │  account_tasks, activity_logs, profiles
   │                                          │ account_secrets  ← encrypted private keys, NO browser access at all
   │  "call Intersight for account X"         └───────────────────────────────┘
   └────────────────────────────────────────► Edge Function `intersight-proxy` ──signs──► intersight.com
                                              (the only code that can decrypt a key)
```

* **GitHub Pages hosts only public files** (`docs/`). The only "secret-looking" value in them is the Supabase *publishable* key, which is meant to be public and can do nothing on its own.
* **Intersight private keys are never in the browser, never in the repository.** They are encrypted (AES-GCM) in `account_secrets`. Only the Edge Function can read that table and decrypt, using a secret (`KEY_ENC_SECRET`) that exists only in Supabase's function secrets.
* **Without signing in, nothing is reachable:** the `anon` role has no privileges on any table, every table has row-level security, and even a signed-in stranger needs a row in `profiles` (only admins create those).

## What is in the database

| Table | Content | Who can read | Who can write |
|---|---|---|---|
| `profiles` | username, role (`admin` / `operator` / `viewer`), active flag | yourself; admins all | admins (through functions) |
| `accounts` | one row per Intersight account: name, host, key id, expiry settings, info read from Intersight (account id, key owner, key status, license) | all roles | rename / expiry flags: admin, operator. Create + refresh: Edge Function only. Delete: admin |
| `account_secrets` | **encrypted private key** | **nobody from a browser** | Edge Function only |
| `usage_tracking` | in use, customer, in use by, start / end date, notes | all roles | admin, operator |
| `role_templates` | the permission template (role names) | all roles | admin, operator |
| `account_tasks` | history: push role, add / remove users, edit permissions, clean-ups, auto clean (who, when, result) | all roles | only through `record_task()` (actor taken from the session) |
| `activity_logs` | audit log: sign in / out / failed sign-in with IP, account and template changes, **every write to Intersight, every key reveal**, user admin | **admins** | the database / Edge Function only. Nobody can edit or delete entries; kept 90 days |
| `app_settings` | list of roles seen in the connected accounts | all roles | admin, operator |

Roles: **admin** = everything, user admin, view an API key, remove accounts, read the log. **operator** = add accounts, push templates, manage users in Intersight, usage tracking. **viewer** = read only (the Edge Function also refuses their writes).

What the Edge Function allows toward Intersight: reads under `/iam/*` and `/license/*`; writes only create / update **Permissions** and create / update / delete **Users**; only the hosts in `INTERSIGHT_HOSTS`.

## Setup (about 20 minutes)

### 1. Create a NEW Supabase project
Use a dedicated project (don't share it with another app; this one stores key material). Region near you, strong database password.

### 2. Run the SQL
Supabase → **SQL Editor** → New query:
1. Paste all of [`supabase-setup.sql`](supabase-setup.sql) → **Run**.
2. (optional) Paste [`supabase-seed-cpoc.sql`](supabase-seed-cpoc.sql) → **Run**. This loads the `cpoc` template (20 roles) copied from your account.
3. Create the first admin and its password later, with the commands in **[Admin password commands](#admin-password-commands)** below (nobody can sign in until you do).

### 3. Authentication settings
Supabase → **Authentication**:
* **Sign In / Providers → Email**: keep *Enable email provider* **ON**, turn **Confirm email** OFF (users are created by the admin, with a made-up address `username@ism.example.com`).
* **Sign In / Providers → turn OFF "Allow new users to sign up"**. Nobody can self-register.
* (Recommended) Authentication → **Attack Protection**: enable rate limits / CAPTCHA; **Sessions**: set an inactivity timeout / time-box if your plan has it. The app also signs out after 30 idle minutes (`IDLE_MINUTES` in `docs/config.js`).

### 4. Deploy the Edge Function
Easiest (no tools): Supabase → **Edge Functions → Deploy a new function → Via Editor**, name it exactly **`intersight-proxy`**, paste the whole of [`supabase/functions/intersight-proxy/index.ts`](supabase/functions/intersight-proxy/index.ts), **Deploy**. Then open the function's settings and turn **"Verify JWT" OFF** (the site uses a publishable key; the function verifies the user's token itself).

With the CLI instead: `supabase functions deploy intersight-proxy --no-verify-jwt`.

If the Supabase editor gave the function another name (e.g. `bright-api`), that is fine: put that name in `FUNCTION_NAME` in `docs/config.js` (step 5).

Check that **Edge Functions → Functions** lists `intersight-proxy`. If the list is empty, the function is not deployed yet (the site then fails with "failed to fetch" / "not deployed" when you add an account).

#### Add the secrets
In the left menu of **Edge Functions** click **Secrets**. The "Add or replace secrets" box has a **Name** field and a **Value** field: type one name and its value, click **Add another** for the next pair, then **Save**.

1. **Name:** `KEY_ENC_SECRET`  
   **Value:** a random text of 32+ characters. Generate it in PowerShell and paste the output:
   ```powershell
   -join ((48..57)+(65..90)+(97..122) | Get-Random -Count 48 | % {[char]$_})
   ```
   **Save a copy** in a password manager: Supabase never shows a secret again after saving, and if it is lost the stored Intersight keys can't be decrypted (every account would have to be added again).
2. Click **Add another**. **Name:** `ALLOWED_ORIGINS`  
   **Value:** your GitHub Pages address, e.g. `https://yourname.github.io` (no path, no trailing slash). To also test from your own machine add it after a comma, e.g. `https://yourname.github.io,http://127.0.0.1:8791`.
3. Click **Save**. The two names then appear under "Custom secrets".

You do **not** add `SUPABASE_URL` or the service-role key: they are listed under "Default secrets" and the function reads them itself.

Summary of the secrets:

| Secret | Value |
|---|---|
| `KEY_ENC_SECRET` | 32+ random characters (use a password manager). It encrypts the stored private keys. **Keep a copy**: if it is lost or changed, the stored keys can't be read and each account must be added again. |
| `ALLOWED_ORIGINS` | `https://<your-user>.github.io` (the site address, no path). Only that origin may call the function from a browser. |
| `INTERSIGHT_HOSTS` | optional, default `intersight.com,us-east-1.intersight.com,eu-central-1.intersight.com` |

(`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are provided to functions automatically. **Never put the service-role key anywhere else.**)

### 5. Point the site at your project
Without this step the site shows "Not configured" on the sign-in screen.

1. In Supabase open **Project Settings → API** (older UI: *Settings → API*).
2. Copy the **Project URL** (looks like `https://abcdefghijklmnop.supabase.co`).
3. Copy the **publishable** key (starts with `sb_publishable_`; older projects call it the **anon / public** key).
4. Open [`docs/config.js`](docs/config.js) and replace the two placeholders:

```js
window.APP_CONFIG = {
  SUPABASE_URL: 'https://abcdefghijklmnop.supabase.co',     // <- your Project URL
  SUPABASE_ANON_KEY: 'sb_publishable_xxxxxxxxxxxxxxxx',      // <- your publishable / anon key
  EMAIL_DOMAIN: 'ism.example.com',                           // leave as is
  IDLE_MINUTES: 30,                                          // auto sign-out after this many idle minutes
};
```

5. Save, then commit and push it (this file is meant to be public).

**Never** paste the `service_role` / secret key here, or any Intersight key. Only the Project URL and the publishable key belong in this file; the publishable key can do nothing without a signed-in user (see the security model above).

### 6. Publish on GitHub Pages
Push this folder to a GitHub repository (`.gitignore` already excludes `*.pem` / `.env`). Repository → **Settings → Pages → Deploy from a branch → `main` / `/docs`**. Open the Pages address, sign in with the admin you created, then **+ Add account** and paste an Intersight API key ID and secret key. The Edge Function verifies the key with Intersight before storing it.

If the site is for a team only, consider a **private repository** (GitHub Pages for private repos needs a paid plan) or at least do not publish the address widely. The database protections do not depend on the address being secret.

## Admin password commands
Run these in Supabase → **SQL Editor** with your own values. Nothing in the repository contains a password. Passwords need **12+ characters**; the database stores only a hash. Edit the values in the SQL Editor, never in a file you commit.

**1. Create the first admin** (once, only while the database has no users; this is what lets you sign in the first time):
```sql
select public.bootstrap_admin('admin', 'YOUR-LONG-PASSWORD-HERE', 'Administrator');
--                             username  password (12+ chars)      display name
```

**2. Forgot the admin (or any user) password** (ends that user's sessions, is written to the activity log, not reachable from the website):
```sql
select public.set_user_password('admin', 'A-NEW-LONG-PASSWORD-HERE');
```

**3. Add more users:** do it in the app, signed in as an admin, under **Administration → Users → Add a user** (roles: `admin`, `operator`, `viewer`). There is no SQL command for this, on purpose.

**4. Disable a user** who left (they are signed out at once), or enable again:
```sql
update public.profiles set active = false where lower(username) = 'bob';
delete from auth.sessions where user_id = (select id from public.profiles where lower(username) = 'bob');
```

## Using the app
Same as the local version (left menu: Role template + accounts; usage tracking, ticker, account-admin lock, auto clean, never-expires), plus:
* **Sign in screen**; automatic sign-out after inactivity; change your password (top bar).
* **Task history** card on each account (who did what, with the confirmed result).
* **Administration → Users** (admins): create users, change role, disable, reset password, delete.
* **Administration → Activity log** (admins): search / filter; includes IP address and device.
* **View API key** (admins only): the Edge Function decrypts the key for you and writes a log entry; the dialog clears when closed.

## Troubleshooting
| Message when adding an account | Cause / fix |
|---|---|
| "Could not reach the Edge Function …" / "failed to fetch" | Function not deployed or named differently (set `FUNCTION_NAME` in `docs/config.js`), **Verify JWT** still ON, or `ALLOWED_ORIGINS` is not exactly the site address (no path, no trailing slash). |
| "The Edge Function … is not deployed" | The name in `FUNCTION_NAME` does not exist in this Supabase project. |
| "The function could not read the profiles table: …" | Run the three `grant … to service_role` lines at the end of `supabase-setup.sql`, and check the function can see `SUPABASE_SERVICE_ROLE_KEY`. |
| "This user has no profile" / "This user is disabled" | Create the first admin with `bootstrap_admin` (see Admin password commands) or ask an admin to enable the user. |
| "KEY_ENC_SECRET is missing or too short" | Add the secret `KEY_ENC_SECRET` (32+ characters) under Edge Functions → Secrets. |
| "Intersight rejected the key" | Wrong API key ID / secret key, or the key is for another region (`INTERSIGHT_HOSTS`). |

## Security notes and limits
* **Rotate the Intersight key you pasted in the chat while building this** and add the new one here; treat any key that has been pasted anywhere as exposed. Prefer a dedicated Intersight API key per tool with the least privilege that works.
* The browser holds only your Supabase session. An attacker who steals an admin's session can use the app as that admin; use strong passwords and disable users who leave. (Supabase MFA is not wired into this UI.)
* Anyone with access to your Supabase project dashboard + the function secrets could decrypt keys. Limit who owns the project.
* Reads of Intersight data are not logged (they would flood the log); every write and every key reveal is.
* Content-Security-Policy in `docs/index.html` limits where the page can connect (your Supabase project only). GitHub Pages can't send security headers, so the policy is a `<meta>` tag.
* The Python `server.py` / `start.bat` of the local version are not needed here and are not part of this folder.

## Files
| File | Purpose |
|---|---|
| `docs/` | the website (published by GitHub Pages): `index.html`, `style.css`, `config.js`, `vendor/supabase.js` |
| `supabase-setup.sql` | tables, row-level security, functions, audit triggers, user admin, first admin |
| `supabase-seed-cpoc.sql` | optional: loads the `cpoc` template |
| `supabase/functions/intersight-proxy/index.ts` | the Edge Function (copied into Supabase; contains no secrets) |
