# Deployment

Deploy the backend, PostgreSQL, and frontend on a platform of your choice. A typical Docker Compose host is sufficient for one process and development.

## Required environment

- `DATABASE_URL`
- `TRACELENS_FINGERPRINT_KEY`: generate with `python -c "import secrets; print(secrets.token_hex(32))"`
- `GEMINI_API_KEY`
- `TRACELENS_ALLOWED_ORIGINS`
- `TRACELENS_WORKSPACE_ROOT`
- `TRACELENS_WORKSPACE_TTL_MINUTES`
- `TRACELENS_AI_DAILY_LIMIT`
- `TRACELENS_TRUSTED_PROXY_COUNT`

Run `python -m app.db upgrade` before starting the backend. Configure the health check at `/api/health`. Create the first owner and key with:

```bash
python -m app.cli create-owner <name>
python -m app.cli create-key <owner-id> bootstrap --scope analyze --scope ai --scope history --scope fix
```

Keep Gemini quotas low and apply cost controls in the provider console. The public demo key should have `analyze` and `history`, but not `fix`.

## Smoke test

```bash
curl -i http://127.0.0.1:8001/api/analyze/not-real
curl -i -H "Authorization: Bearer <key>" http://127.0.0.1:8001/api/analyze/not-real
```

Rollback plan: stop new traffic, restore the previous backend image, restore PostgreSQL from the named volume backup, and preserve retained workspace directories until containment investigations finish.
