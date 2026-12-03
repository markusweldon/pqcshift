import jwt from 'jsonwebtoken';
import { createHash, generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });

export function issue(sub: string): string {
  return jwt.sign({ sub }, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

export function check(token: string) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

export const etag = (body: string) => createHash('md5').update(body).digest('hex');
