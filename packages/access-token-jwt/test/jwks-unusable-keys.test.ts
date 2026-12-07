import { randomBytes } from 'crypto';
import { SignJWT, generateKeyPair, exportJWK } from 'jose';
import nock from 'nock';
import { createJwtWithKey } from './helpers';
import { jwtVerifier } from '../src';

// Keys of types the library does not use for verification, served alongside
// the real signing key.
const unusableKeys = [
  {
    kty: 'AKP',
    alg: 'ML-DSA-65',
    kid: 'akp-key',
    pub: randomBytes(1952).toString('base64url'),
  },
  { kty: 'XYZ', kid: 'unknown-key', use: 'sig' },
];

describe('jwks with unusable keys', () => {
  afterEach(nock.cleanAll);

  const verifierFor = (keys: object[]) => {
    nock('https://issuer.example.com').get('/jwks.json').reply(200, { keys });
    return jwtVerifier({
      jwksUri: 'https://issuer.example.com/jwks.json',
      issuer: 'https://issuer.example.com/',
      audience: 'https://api/',
    });
  };

  it('should verify a token when the JWKS also contains an AKP key and an unknown kty', async () => {
    const { jwt, publicKeyJwk } = await createJwtWithKey();
    const verify = verifierFor([...unusableKeys, publicKeyJwk]);

    await expect(verify(jwt)).resolves.toHaveProperty('payload', {
      iss: 'https://issuer.example.com/',
      sub: 'me',
      aud: 'https://api/',
      iat: expect.any(Number),
      exp: expect.any(Number),
    });
  });

  it('should verify a token without a kid header when the JWKS also contains an AKP key and an unknown kty', async () => {
    // With no kid to select on, every key in the set is a candidate.
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://issuer.example.com/')
      .setSubject('me')
      .setAudience('https://api/')
      .setIssuedAt()
      .setExpirationTime('1h')
      .sign(privateKey);
    const verify = verifierFor([...unusableKeys, await exportJWK(publicKey)]);

    await expect(verify(jwt)).resolves.toHaveProperty('payload');
  });

  it('should reject the token when the signing key is not in the JWKS', async () => {
    const { jwt } = await createJwtWithKey();
    const verify = verifierFor(unusableKeys);

    await expect(verify(jwt)).rejects.toThrowError(
      'no applicable key found in the JSON Web Key Set',
    );
  });
});
