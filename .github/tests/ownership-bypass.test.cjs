const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mkdtemp, mkdir, writeFile, readFile, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync, spawn } = require('node:child_process');

const VICTIM = { owner: { email: 'victim@example.com' }, record: [{ type: 'A', value: '203.0.113.10' }] };

async function repoWithVictim() {
  const workspace = await mkdtemp(path.join(tmpdir(), 'dns-ownership-'));
  const git = (...args) => execFileSync('git', args, { cwd: workspace, encoding: 'utf8' });
  await mkdir(path.join(workspace, 'records'));
  await writeFile(path.join(workspace, 'records/victim.json'), JSON.stringify(VICTIM, null, 2));
  git('init', '--quiet', '-b', 'main');
  git('add', '.');
  git('-c', 'user.name=Victim', '-c', 'user.email=victim@example.com', 'commit', '--quiet', '-m', 'victim');
  return { workspace, git };
}

// Fake GitHub API: the PR author is "attacker"; their only linked commit uses
// attacker@example.com, and a spoofed commit carrying the victim's email is
// linked to the victim's account by GitHub.
function fakeGithub() {
  const server = http.createServer((req, res) => {
    const send = (body) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(body)); };
    if (req.url.startsWith('/users/attacker')) return send({ login: 'attacker', email: null });
    if (req.url.startsWith('/users/')) return send({ email: null });
    if (req.url.startsWith('/repos/o/r/pulls/1/commits')) {
      return send([
        { author: { login: 'victim' }, commit: { author: { email: 'victim@example.com' } } },
        { author: null, commit: { author: { email: 'victim@example.com' } } },
        { author: { login: 'attacker' }, commit: { author: { email: 'attacker@example.com' } } },
      ]);
    }
    res.statusCode = 404;
    res.end('{}');
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

function validate(workspace, apiUrl, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(__dirname, '../scripts/validate-pr.js')], {
      env: {
        ...process.env, GITHUB_WORKSPACE: workspace, GITHUB_API_URL: apiUrl, GITHUB_TOKEN: '',
        GITHUB_REPOSITORY: 'o/r', PR_NUMBER: '1', PR_AUTHOR: 'attacker', PR_AUTHOR_TYPE: 'User',
        ADDED_FILES: '', MODIFIED_FILES: '', DELETED_FILES: '', ...env,
      },
    });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('close', (status) => resolve({ status, out }));
  });
}

test('commit emails count only when GitHub links the commit to the PR author', async () => {
  const { workspace } = await repoWithVictim();
  const server = await fakeGithub();
  const api = `http://127.0.0.1:${server.address().port}`;
  try {
    await writeFile(path.join(workspace, 'records/victim.json'),
      JSON.stringify({ ...VICTIM, record: [{ type: 'A', value: '198.51.100.66' }] }));
    const modified = await validate(workspace, api, { MODIFIED_FILES: 'records/victim.json' });
    assert.equal(modified.status, 1, modified.out);
    assert.match(modified.out, /don't have permission to modify/);
    assert.match(modified.out, /PR author emails: attacker@example\.com\n/);

    const deleted = await validate(workspace, api, { DELETED_FILES: 'records/victim.json' });
    assert.equal(deleted.status, 1, deleted.out);
    assert.match(deleted.out, /don't have permission to delete/);
  } finally {
    server.close();
    await rm(workspace, { recursive: true, force: true });
  }
});

test('a GitHub App other than ours does not skip ownership checks', async () => {
  const { workspace } = await repoWithVictim();
  const server = await fakeGithub();
  const api = `http://127.0.0.1:${server.address().port}`;
  try {
    const result = await validate(workspace, api, {
      PR_AUTHOR: 'evil-app[bot]', PR_AUTHOR_TYPE: 'Bot', DELETED_FILES: 'records/victim.json',
    });
    assert.equal(result.status, 1, result.out);
    assert.doesNotMatch(result.out, /Bot author detected/);
  } finally {
    server.close();
    await rm(workspace, { recursive: true, force: true });
  }
});

// Runs the workflow's own "Get changed files" step against a rename-only PR.
test('a renamed record shows up as delete + add, not as no change', async () => {
  const { workspace, git } = await repoWithVictim();
  try {
    git('checkout', '--quiet', '-b', 'pr');
    git('mv', 'records/victim.json', 'records/attacker.json');
    git('-c', 'user.name=A', '-c', 'user.email=a@example.com', 'commit', '--quiet', '-m', 'rename');
    git('update-ref', 'refs/remotes/origin/pr-head', 'pr');
    git('checkout', '--quiet', 'main');

    const workflow = await readFile(path.join(__dirname, '../workflows/validate-pr.yml'), 'utf8');
    const step = workflow.split('- name: Get changed files')[1].split('\n      - name:')[0];
    const script = step.split('run: |\n')[1].split('\n').map((l) => l.replace(/^ {10}/, '')).join('\n');
    const output = path.join(workspace, '.gh-output');
    execFileSync('bash', ['-c', script], { cwd: workspace, env: { ...process.env, GITHUB_OUTPUT: output } });
    const out = await readFile(output, 'utf8');
    assert.match(out, /added<<__EOF_added__\nrecords\/attacker\.json\n/);
    assert.match(out, /deleted<<__EOF_deleted__\nrecords\/victim\.json\n/);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
