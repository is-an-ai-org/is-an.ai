const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mkdtemp, mkdir, writeFile, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const record = JSON.stringify({
  owner: { email: 'user@example.com' },
  record: [{ type: 'A', value: '203.0.113.10' }],
});

test('reserved names from reserved.json block new records but not edits to existing ones', async () => {
  const workspace = await mkdtemp(path.join(tmpdir(), 'dns-reserved-names-'));
  const git = (...args) => execFileSync('git', args, { cwd: workspace });
  const validate = files => spawnSync(process.execPath, [path.join(__dirname, '../scripts/validate-pr.js')], {
    env: { ...process.env, GITHUB_WORKSPACE: workspace, PR_AUTHOR: 'is-an-ai-org-bot[bot]',
      PR_AUTHOR_TYPE: 'Bot', GITHUB_TOKEN: '', ADDED_FILES: '', MODIFIED_FILES: '', DELETED_FILES: '', ...files },
    encoding: 'utf8',
  });
  try {
    await mkdir(path.join(workspace, 'records'));
    // login.json predates the reserved list (reserved.json known_conflicts).
    await writeFile(path.join(workspace, 'records/login.json'), record);
    git('init', '--quiet');
    git('add', '.');
    git('-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '--quiet', '-m', 'Initial record');

    for (const name of ['admin', 'auth', 'oauth', 'support', 'x.admin']) {
      const file = `records/${name}.json`;
      await writeFile(path.join(workspace, file), record);
      const result = validate({ ADDED_FILES: file });
      assert.equal(result.status, 1, `${name}: ${result.stdout}${result.stderr}`);
      assert.match(result.stdout + result.stderr, /Subdomain name is reserved/);
    }

    for (const name of ['callback', 'admin-panel']) {
      const file = `records/${name}.json`;
      await writeFile(path.join(workspace, file), record);
      const result = validate({ ADDED_FILES: file });
      assert.equal(result.status, 0, `${name}: ${result.stdout}${result.stderr}`);
    }

    await writeFile(path.join(workspace, 'records/login.json'), JSON.stringify({
      owner: { email: 'user@example.com' },
      record: [{ type: 'A', value: '203.0.113.11' }],
    }));
    const result = validate({ MODIFIED_FILES: 'records/login.json' });
    assert.equal(result.status, 0, result.stdout + result.stderr);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
