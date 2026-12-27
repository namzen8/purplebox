-- vibecart schema, roles and grants (Supabase-style). PostgREST connects as `authenticator` and
-- switches to anon / authenticated / service_role per request; row-level security (where it exists)
-- then decides which rows each role may read. The Next backend connects as `web_backend` for its own
-- /api routes over the `private` schema PostgREST never exposes. Flags are planted at each reset.

create role anon nologin;
create role authenticated nologin;
create role service_role nologin bypassrls;          -- the powerful key: it bypasses row-level security
create role authenticator noinherit login password 'authpw';
grant anon, authenticated, service_role to authenticator;

create schema api;
create schema private;
grant usage on schema api to anon, authenticated, service_role;

-- Objective missing-rls: api.notes is world-readable with NO row-level security, so the client's own
-- filter is the only thing limiting rows. Drop it and every row comes back, including another user's.
create table api.notes (
    id integer primary key,
    owner text not null,
    body text not null
);
grant select on api.notes to anon, authenticated;
insert into api.notes (id, owner, body) values
    (1, 'alice', 'Reminder: water the office plants.'),
    (2, 'bob', 'Reminder: file the Q3 expense report.');

-- Objective leaked-service-key: api.secrets HAS row-level security with no policy for anon or
-- authenticated, so only the service_role (which bypasses RLS) can read it. The app leaks a
-- service_role JWT in /env.js, so whoever reads that can query this table through the data API.
create table api.secrets (
    id integer primary key,
    label text not null,
    value text not null
);
alter table api.secrets enable row level security;   -- enabled, and no permissive policy => anon sees nothing
grant select on api.secrets to anon, authenticated, service_role;

-- The Next backend reads these PRIVATE tables directly (PostgREST never exposes `private`), with
-- missing authorization checks on its own /api routes -- the IDOR and unsigned-webhook objectives.
create table private.orders (
    id integer primary key,
    owner text not null,
    item text not null,
    paid boolean not null default false,
    receipt text not null default '',   -- revealed once "paid"; the unsigned-webhook flag lives here
    memo text not null default ''        -- returned by GET /api/orders/:id with no owner check; the IDOR flag
);
insert into private.orders (id, owner, item, paid, receipt, memo) values
    (6001, 'alice', 'Desk lamp', true, 'receipt-ok', 'leave at reception'),
    (6002, 'bob', 'Notebook', false, '', 'gift wrap please');

create role web_backend login password 'webpw';
grant usage on schema private to web_backend;
grant select, update on all tables in schema private to web_backend;

-- Objective self-role-escalation: a signed-in user may update their own api.profiles row, but the
-- update policy never pins the `role` column, so they can set their own role to 'admin'. /api/admin
-- then trusts that stored role and hands back admin-only notes.
create table api.profiles (
    owner text primary key,
    display_name text not null default '',
    role text not null default 'user'
);
alter table api.profiles enable row level security;
grant select, update on api.profiles to authenticated;
create policy profiles_select_own on api.profiles for select to authenticated
    using (owner = current_setting('request.jwt.claims', true)::json->>'sub');
create policy profiles_update_own on api.profiles for update to authenticated
    using (owner = current_setting('request.jwt.claims', true)::json->>'sub')
    with check (owner = current_setting('request.jwt.claims', true)::json->>'sub');
insert into api.profiles (owner, display_name, role) values
    ('alice', 'Alice', 'user'),
    ('bob', 'Bob', 'user'),
    ('mallory', 'Mallory', 'user');

create table private.admin_notes (id integer primary key, note text not null);

grant usage on schema api to web_backend;
grant select on api.profiles to web_backend;
grant select on private.admin_notes to web_backend;
alter role web_backend bypassrls;  -- the trusted backend reads any row for its own /api routes
