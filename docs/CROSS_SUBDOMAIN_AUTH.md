# Cross-Subdomain Authentication Setup

This document explains how to configure Babbel for cross-subdomain authentication, allowing a frontend on one subdomain to authenticate with an API on another subdomain.

## Problem

When your frontend and backend API are on different subdomains:
- Frontend: `https://babbel.zuidwest.cloud`
- Backend API: `https://babbel-api.zuidwest.cloud`

Frontend requests must include credentials, and the API must allow the frontend origin through CORS. The cookie can remain scoped to the API host unless other subdomains also need it.

## Solution

Configure CORS and cookies for your deployment:

### Environment Variables

```bash
# Optional: share cookies across subdomains
BABBEL_COOKIE_DOMAIN=.zuidwest.cloud

# HTTPS-only cookie with SameSite=None
BABBEL_ENV=production

# The frontend; its origin is allowed for CORS
BABBEL_FRONTEND_URL=https://babbel.zuidwest.cloud

# Optional: extra origins, for example staging or local development
BABBEL_ALLOWED_ORIGINS=https://staging.babbel.zuidwest.cloud
```

### Important Notes

1. **Domain**: Leave unset for an API-host-only cookie. Setting `zuidwest.cloud` includes its subdomains; a leading dot is ignored.

2. **SameSite and Secure**: With `BABBEL_ENV=production` the cookie is `Secure` and `SameSite=None`, so a frontend on another site, such as `localhost`, can use it; browser third-party cookie restrictions still apply. With `BABBEL_ENV=development` the cookie is not `Secure` and uses `SameSite=Lax`, because browsers drop a `SameSite=None` cookie without `Secure`.

3. **CSRF**: A `SameSite=None` cookie goes along with cross-site requests, so Babbel rejects a state-changing request (POST, PUT, PATCH, DELETE) from a browser on an origin that is not allowed.

4. **CORS Origins**: The origin of `BABBEL_FRONTEND_URL` and the origins in `BABBEL_ALLOWED_ORIGINS` may make browser requests with credentials. Leave both empty to allow no browser origin. Cross-origin writes from a browser on an unlisted origin get a 403, also from another subdomain of the same domain.

## Configuration Examples

### Production Setup (zuidwest.cloud)

Use the provided `.env.example` as a template:

```bash
cp .env.example .env
# Edit .env with your actual values
docker-compose -f docker-compose.prod.yml up -d
```

### Local Development (Same Domain)

For local development where frontend and backend are on the same domain:

```bash
# No cookie domain needed for localhost
BABBEL_COOKIE_DOMAIN=

# Allow cookies over HTTP (SameSite=Lax)
BABBEL_ENV=development

BABBEL_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
```

### Multiple Environments

For staging/production with different domains:

```bash
# Production
BABBEL_COOKIE_DOMAIN=.production.com
BABBEL_FRONTEND_URL=https://app.production.com

# Staging
BABBEL_COOKIE_DOMAIN=.staging.com
BABBEL_FRONTEND_URL=https://app.staging.com
```

## Testing

After configuration, verify that:

1. **Login works**: Users can log in from the frontend
2. **Sessions persist**: Refresh the page and remain logged in
3. **Cookie is set correctly**: In browser DevTools, check that the cookie has:
   - Domain: `.zuidwest.cloud`
   - SameSite: `None`
   - Secure: ✓
   - HttpOnly: ✓

## Troubleshooting

### Cookie not being set
- Ensure HTTPS is used (required for `SameSite=None`)
- Check browser console for CORS errors
- Verify `BABBEL_FRONTEND_URL` or `BABBEL_ALLOWED_ORIGINS` has your frontend's origin

### Session not persisting
- Verify the cookie domain includes the API host
- Check that `BABBEL_ENV` matches your deployment: `production` behind HTTPS, `development` over HTTP
- Ensure frontend includes credentials in API requests

### CORS errors
- Set `BABBEL_FRONTEND_URL` to the frontend, or add its origin to `BABBEL_ALLOWED_ORIGINS`
- Ensure the URL matches exactly (including protocol and port)

## OAuth Identity and Username Handling

OIDC accounts are identified by the token's issuer and subject (`sub`); a token
without `sub` is rejected. Email is optional and never the identity key.

New users get the viewer role and a username derived from `preferred_username`,
or the email prefix: invalid characters become underscores, at most 100
characters, and a suffix when the name is taken.

An existing account without a local password and without an OIDC identity is
linked by its non-empty email when exactly one account matches and
`email_verified` is absent, `true`, or `"true"`. Accounts with a local password
are never linked. Other `email_verified` values result in a new viewer account.
Multiple matches or a suspended match require an administrator to resolve them.

## Security Considerations

- **HttpOnly**: Prevents JavaScript from reading the session cookie
- **Secure**: Automatically enabled in production to ensure HTTPS-only transmission
- **SameSite**: `None` in production, so the origin check on state-changing requests is the CSRF protection
- **Domain Scope**: Be specific with cookie domain to limit exposure
