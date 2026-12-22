---
name: mfa
description: Use when adding MFA step-up to an Express API built with express-oauth2-jwt-bearer — gating a sensitive route on a scope the tenant issues only after MFA.
metadata:
  library_version: 1.11.0
---

# express-oauth2-jwt-bearer — MFA

**Minimum version:** 1.0.0 (first release where a token with no `scope` claim gets 403 `insufficient_scope` rather than 401).

This is a resource server: it does not run MFA. The tenant issues a high-value scope (`transfer:funds`) only after the user completes MFA, and the API rejects tokens without it with the SDK's 403 `insufficient_scope`.

## API-side scope gate

```js
const { auth, requiredScopes } = require('express-oauth2-jwt-bearer');
const checkJwt = auth(); // reuse the app's existing auth() options; bare auth() reads ISSUER_BASE_URL/AUDIENCE from process.env when called and throws if missing (load dotenv first)

app.get('/api/balance', checkJwt, requiredScopes('read:balance'), handler);
app.post('/api/transfers', checkJwt, requiredScopes('write:transfers transfer:funds'), handler);
```

Claims are on `req.auth.payload`.

## Gotchas

- `requiredScopes` takes ONE argument: a space-delimited string or an array. `requiredScopes('write:transfers transfer:funds')` and `requiredScopes(['write:transfers', 'transfer:funds'])` require both. `requiredScopes('write:transfers', 'transfer:funds')` silently drops the second scope in JS and leaves the step-up check open (TypeScript rejects it).
- Access tokens carry no `amr` by default; gate on the scope, not `amr`.
- Gate step-up with `requiredScopes` (reads `scope`). Don't use `claimIncludes('permissions', ...)`: the RBAC `permissions` claim lists every assigned permission whether or not MFA ran.
- The required scopes are only in the 403's `WWW-Authenticate` header (`error="insufficient_scope", scope="..."`); `InsufficientScopeError` has no `requiredScopes` property. A custom error handler must forward `err.headers` and `err.status`, and a cross-origin SPA needs CORS `exposedHeaders: ['WWW-Authenticate']` to read it.

Tenant MFA setup, the step-up protocol values (`acr_values`, `max_age=0`), `amr` claim values, and MFA error codes are SDK-independent and not covered here.
