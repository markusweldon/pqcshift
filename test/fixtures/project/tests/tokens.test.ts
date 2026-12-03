import { createHash } from 'node:crypto';
import { it } from 'vitest';
it('hashes', () => createHash('sha1').update('x').digest('hex'));
