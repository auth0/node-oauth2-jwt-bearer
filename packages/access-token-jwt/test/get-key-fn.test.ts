import { exportJWK, generateKeyPair, errors } from 'jose';
import { Agent, createServer } from 'http';
import type { AddressInfo } from 'net';
import nock from 'nock';
import getKeyFn from '../src/get-key-fn';

describe('get-key-fn', () => {
  afterEach(nock.cleanAll);

  it('return a secret key if one is provided', async () => {
    const keyFn = getKeyFn({
      secret: 'shhh!',
      cooldownDuration: 1000,
      timeoutDuration: 1000,
      cacheMaxAge: 1000,
    });
    const key = await keyFn('foo')();
    expect(key.type).toBe('secret');
  });

  it('return a JWKS if no secret is provided', async () => {
    const { publicKey } = await generateKeyPair('RS256');
    const publicJwk = await exportJWK(publicKey);
    nock('https://issuer.example.com/')
      .persist()
      .get('/jwks.json')
      .reply(200, { keys: [{ kid: 'kid', ...publicJwk }] });
    const keyFn = getKeyFn({
      cooldownDuration: 1000,
      timeoutDuration: 1000,
      cacheMaxAge: 1000,
    });
    const key = await keyFn('https://issuer.example.com/jwks.json')({
      alg: 'RS256',
      kid: 'kid',
    });
    expect(key.type).toBe('public');
  });

  it('should cache the JWKS provider', async () => {
    const keyFn = getKeyFn({
      cooldownDuration: 1000,
      timeoutDuration: 1000,
      cacheMaxAge: 1000,
    });
    const uri = 'https://issuer.example.com/jwks.json';
    const getKeyA = keyFn(uri);
    const getKeyB = keyFn(uri);
    expect(getKeyA).toBe(getKeyB);
  });

  it('should invalidate JWKS provider cache if jwksUri changes', async () => {
    const keyFn = getKeyFn({
      cooldownDuration: 1000,
      timeoutDuration: 1000,
      cacheMaxAge: 1000,
    });
    const getKeyA = keyFn('https://issuer.example.com/jwks1.json');
    const getKeyB = keyFn('https://issuer.example.com/jwks2.json');
    const getKeyC = keyFn('https://issuer.example.com/jwks2.json');
    expect(getKeyA).not.toBe(getKeyB);
    expect(getKeyB).toBe(getKeyC);
  });

  describe('fetching the JWKS', () => {
    const uri = 'https://issuer.example.com/jwks.json';
    const getKey = (timeoutDuration = 1000) =>
      getKeyFn({
        cooldownDuration: 0,
        timeoutDuration,
        cacheMaxAge: 1000,
      })(uri)({ alg: 'RS256', kid: 'kid' });

    it.each([204, 205, 304])(
      'lets jose reject a %i response instead of failing to build it',
      async (status) => {
        nock('https://issuer.example.com/').get('/jwks.json').reply(status);
        await expect(getKey()).rejects.toThrow(
          'Expected 200 OK from the JSON Web Key Set HTTP response'
        );
      }
    );

    it('sends the JWKS request through the configured agent', async () => {
      const { publicKey } = await generateKeyPair('RS256');
      const publicJwk = await exportJWK(publicKey);
      const server = createServer((req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: [{ kid: 'kid', ...publicJwk }] }));
      });
      await new Promise<void>((resolve) => server.listen(0, resolve));
      const { port } = server.address() as AddressInfo;
      const agent = new Agent();
      // `addRequest` is how `http` hands a request to its agent (not in the typings).
      const addRequest = jest.spyOn(agent as any, 'addRequest');
      try {
        const key = await getKeyFn({
          agent,
          cooldownDuration: 0,
          timeoutDuration: 1000,
          cacheMaxAge: 1000,
        })(`http://127.0.0.1:${port}/jwks.json`)({ alg: 'RS256', kid: 'kid' });
        expect(key.type).toBe('public');
        expect(addRequest).toHaveBeenCalledTimes(1);
      } finally {
        agent.destroy();
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    });

    it('reports a JWKS timeout as a JWKSTimeout', async () => {
      // nock does not honour an abort signal, so use a server that never answers.
      const server = createServer(() => undefined);
      await new Promise<void>((resolve) => server.listen(0, resolve));
      const { port } = server.address() as AddressInfo;
      try {
        await expect(
          getKeyFn({
            cooldownDuration: 0,
            timeoutDuration: 50,
            cacheMaxAge: 1000,
          })(`http://127.0.0.1:${port}/jwks.json`)({ alg: 'RS256', kid: 'kid' })
        ).rejects.toBeInstanceOf(errors.JWKSTimeout);
      } finally {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    });

    it('rethrows other network errors unchanged', async () => {
      nock('https://issuer.example.com/')
        .get('/jwks.json')
        .replyWithError('connection refused');
      await expect(getKey()).rejects.toThrow('connection refused');
    });
  });
});
