import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const project = JSON.parse(readFileSync('package.json', 'utf8'));
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
assert.equal(lock.lockfileVersion, 3);
for (const field of ['name', 'version', 'bin', 'engines', 'devDependencies']) {
  assert.deepEqual(project[field], lock.packages[''][field]);
}
for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
  assert.equal(project[field], undefined);
}
for (const [name, metadata] of Object.entries(lock.packages)) {
  if (!name) continue;
  assert.equal(metadata.dev, true);
  assert.match(metadata.integrity, /^sha512-/);
}
for (const folder of ['src', 'test', 'tools']) {
  for (const file of readdirSync(folder).filter((name) => name.endsWith('.mjs'))) {
    const path = join(folder, file);
    const result = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
    assert.equal(result.status, 0, path);
    if (folder === 'src') {
      assert.doesNotMatch(
        readFileSync(path, 'utf8'),
        /node:(?:child_process|https?|dgram|tls)|\bfetch\s*\(/,
        path,
      );
    }
  }
}
console.log('Dependency lock and JavaScript syntax verified.');
