---
name: organizations
description: Use when enforcing Auth0 Organizations on an Express API built with express-oauth2-jwt-bearer — requiring and reading org_id on validated access tokens.
metadata:
  library_version: 1.11.0
---

# express-oauth2-jwt-bearer — Organizations

**Minimum version:** 1.0.0.

`auth()` validates the token; gate on `org_id` with the claim helpers. A missing or mismatched claim returns 401 `invalid_token`.

```js
const { auth, claimEquals, claimCheck } = require('express-oauth2-jwt-bearer');
app.use(auth()); // reuse the app's existing auth() options; bare auth() reads ISSUER_BASE_URL/AUDIENCE from process.env when called and throws if missing (load dotenv first)

app.get('/api/org/members', claimEquals('org_id', 'org_abc123'), handler);
// several orgs: claimCheck((p) => allowed.has(p.org_id), "Unexpected 'org_id' value")
app.get('/api/org/profile', (req, res) => res.json({ org_id: req.auth.payload.org_id }));
```

## Gotchas

- Claim helpers see only the payload, never `req`, and their expected value is fixed at startup. To match a route param or subdomain (e.g. `/orgs/:orgId`), write your own middleware comparing `req.params.orgId` to `req.auth.payload.org_id`, and scope data queries by `org_id`.
- TypeScript: `req.auth` is optional and payload values are `unknown`. Use `req.auth?.payload.org_id` and narrow (`typeof p.org_id === 'string' && allowed.has(p.org_id)`).

Tenant setup (application organization settings, connections, invitation prerequisites), the invitation link format, and `org_id`/`org_name` token semantics are SDK-independent and not covered here.
