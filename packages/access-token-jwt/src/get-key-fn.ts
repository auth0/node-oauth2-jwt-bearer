import { createSecretKey } from 'crypto';
import { createRemoteJWKSet, customFetch } from 'jose';
import { JwtVerifierOptions } from './jwt-verifier';
import { LRUCache } from './lru-cache';
import { request } from './fetch';

type GetKeyFn = ReturnType<typeof createRemoteJWKSet>;
type JwksFetch = NonNullable<
  NonNullable<Parameters<typeof createRemoteJWKSet>[1]>[typeof customFetch]
>;

// jose 6 fetches with the global `fetch` and has no `agent` option. Route the
// JWKS request through our own `http`/`https` based fetch so that `agent` keeps
// working and the transport is the same as the one used for discovery.
const jwksFetch =
  (agent: JWKSOptions['agent']): JwksFetch =>
  async (url, { headers, signal }) => {
    try {
      const { statusCode, body } = await request(new URL(url), {
        agent,
        headers: Object.fromEntries(headers.entries()),
        signal,
      });
      // A `Response` cannot carry a body with these statuses.
      const noBody = statusCode === 204 || statusCode === 205 || statusCode === 304;
      return new Response(noBody ? null : body, { status: statusCode });
    } catch (err) {
      // jose maps a `TimeoutError` to its `JWKSTimeout`; `http` reports the
      // abort as an `AbortError`, so hand jose the original reason.
      if (signal.aborted && signal.reason?.name === 'TimeoutError') {
        throw signal.reason;
      }
      throw err;
    }
  };

export type JWKSOptions = Required<
  Pick<
    JwtVerifierOptions,
    'cooldownDuration' | 'timeoutDuration' | 'cacheMaxAge'
  >
> &
  Pick<JwtVerifierOptions, 'agent' | 'secret' | 'cache'>;

export default ({
  agent,
  cooldownDuration,
  timeoutDuration,
  cacheMaxAge,
  secret,
  cache
}: JWKSOptions) => {
  // Create LRU cache for JWKS key functions
  // Use cache.jwks options if provided, otherwise fall back to cacheMaxAge (deprecated)
  // Note: Each cached GetKeyFn has its own internal JWKS caching via jose library
  const cacheOptions = {
    maxEntries: cache?.jwks?.maxEntries ?? 100,
    // Note: cacheMaxAge is always defined (has default value), so final fallback never reached
    ttl: /* istanbul ignore next */ cache?.jwks?.ttl ?? cacheMaxAge ?? 600000,
  };

  const keyFnCache = new LRUCache<GetKeyFn>(cacheOptions);

  const secretKey = secret && createSecretKey(Buffer.from(secret));

  return (jwksUri: string) => {
    if (secretKey) return () => secretKey;

    // Check if we have a cached getKeyFn for this jwksUri
    let getKeyFn = keyFnCache.get(jwksUri);

    if (!getKeyFn) {
      // Create new getKeyFn for this jwksUri and cache it
      // jose's createRemoteJWKSet handles JWKS fetching and internal caching
      getKeyFn = createRemoteJWKSet(new URL(jwksUri), {
        cooldownDuration,
        timeoutDuration,
        cacheMaxAge,
        [customFetch]: jwksFetch(agent),
      });
      keyFnCache.set(jwksUri, getKeyFn);
    }

    return getKeyFn;
  };
};
