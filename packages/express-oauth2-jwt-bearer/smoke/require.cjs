// Loads the built package the way a CommonJS application does.
// Needs Node 20.19 / 22.12 or later, where require() can load an ES module.
const assert = require('assert');
const { auth, requiredScopes } = require('..');

assert.strictEqual(typeof auth, 'function');
assert.strictEqual(typeof requiredScopes, 'function');
console.log('require(): ok');
