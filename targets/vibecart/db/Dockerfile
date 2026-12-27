FROM postgres:16.10-alpine3.22
# An "AI-built" Supabase-style database: the schema, roles and grants are baked in so PostgREST sees
# them on first connect. Flags are planted at every reset by the seeder, not here.
COPY init.sql /docker-entrypoint-initdb.d/10-vibecart.sql
