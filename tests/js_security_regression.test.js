'use strict';

const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const test = require('node:test');

const bitvmAssertion = require('../bitvm-assertion.js');
const trustedGate = require('../trusted-cosigner-gate.js');
const verifyBlue = require('../verify-blue-evidence.js');

test('hasExactKeys rejects pipe-delimiter key splitting collisions', () => {
	assert.equal(trustedGate.hasExactKeys({ a: 1, b: 2, c: 3 }, ['a', 'b', 'c']), true);
	assert.equal(trustedGate.hasExactKeys({ a: 1, 'b|c': 2 }, ['a', 'b', 'c']), false);
	assert.equal(trustedGate.hasExactKeys({ 'a|b': 1, c: 2 }, ['a', 'b', 'c']), false);
	assert.equal(trustedGate.hasExactKeys(null, ['a']), false);
	assert.equal(trustedGate.hasExactKeys(['a'], ['0']), false);
});

test('canonicalStringify rejects non-finite numbers in both JS modules', () => {
	for (const mod of [trustedGate, verifyBlue]) {
		assert.throws(() => mod.canonicalStringify(Number.NaN), /non-finite/);
		assert.throws(() => mod.canonicalStringify(Number.POSITIVE_INFINITY), /non-finite/);
		assert.throws(() => mod.canonicalStringify({ x: Number.NEGATIVE_INFINITY }), /non-finite/);
		assert.equal(mod.canonicalStringify({ b: 2, a: 1 }), '{"a":1,"b":2}');
	}
});

test('policyValidation rejects extra keys on proposed policy object', () => {
	const trusted = trustedGate.makePolicy({ network: 'bitcoin-regtest' });
	assert.equal(trustedGate.policyValidation(trusted, trusted).ok, true);
	const withExtra = { ...trusted, injected: true };
	const res = trustedGate.policyValidation(withExtra, trusted);
	assert.equal(res.ok, false);
	assert.match(res.reason, /unexpected schema/);
});

test('feltFromLimbs and parseExecutableFelt reject out-of-range limbs and non-canonical felts', () => {
	assert.equal(bitvmAssertion.feltFromLimbs([1, 0, 0, 0, 0, 0, 0, 0]), 1n);
	assert.throws(() => bitvmAssertion.feltFromLimbs([-1, 0, 0, 0, 0, 0, 0, 0]), /canonical u32/);
	assert.throws(() => bitvmAssertion.feltFromLimbs([0x1_0000_0000, 0, 0, 0, 0, 0, 0, 0]), /canonical u32/);
	assert.throws(() => bitvmAssertion.feltFromLimbs([1.5, 0, 0, 0, 0, 0, 0, 0]), /canonical u32/);
	assert.throws(
		() => bitvmAssertion.feltFromLimbs([0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]),
		/CAIRO_PRIME/
	);
	assert.equal(bitvmAssertion.parseExecutableFelt('0x10'), 16n);
	assert.throws(
		() => bitvmAssertion.parseExecutableFelt('0x800000000000011000000000000000000000000000000000000000000000001'),
		/canonical range/
	);
	assert.throws(() => bitvmAssertion.parseExecutableFelt('not-hex'), /malformed/);
});

test('requireCleanPaths rejects untracked files inside pinned directories', () => {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bark-clean-test-'));
	try {
		assert.equal(spawnSync('git', ['-C', tmp, 'init', '-q']).status, 0);
		assert.equal(spawnSync('git', ['-C', tmp, 'config', 'user.email', 'test@example.com']).status, 0);
		assert.equal(spawnSync('git', ['-C', tmp, 'config', 'user.name', 'Test']).status, 0);
		fs.mkdirSync(path.join(tmp, 'packages'), { recursive: true });
		fs.writeFileSync(path.join(tmp, 'packages', 'ok.txt'), 'pinned\n');
		assert.equal(spawnSync('git', ['-C', tmp, 'add', '.']).status, 0);
		assert.equal(spawnSync('git', ['-C', tmp, 'commit', '-q', '-m', 'init']).status, 0);

		assert.doesNotThrow(() => bitvmAssertion.requireCleanPaths(tmp, ['packages'], 'test'));

		// Drop an untracked file inside packages/: git diff --quiet would miss this!
		fs.writeFileSync(path.join(tmp, 'packages', 'untracked.txt'), 'injected\n');
		assert.throws(
			() => bitvmAssertion.requireCleanPaths(tmp, ['packages'], 'test'),
			/untracked/
		);
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
});
