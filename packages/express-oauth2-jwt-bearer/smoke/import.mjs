// Loads the built package the way an ES module application does.
import assert from 'assert';
import { auth, requiredScopes } from '../dist/index.js';

assert.strictEqual(typeof auth, 'function');
assert.strictEqual(typeof requiredScopes, 'function');
console.log('import: ok');
