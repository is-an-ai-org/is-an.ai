const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mkdtemp, mkdir, writeFile, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { createServer } = require('node:http');
const { spawn, spawnSync, execFileSync } = require('node:child_process');

// #69: vendor records are published at their own name. Only _vercel is
// additionally merged into the apex RRset, because Vercel looks up
// _vercel.is-an.ai while is-an.ai is not on the Public Suffix List.
const files = {
  '_dmarc.getcrag.json': 'v=DMARC1; p=none; rua=mailto:a@getcrag.is-an.ai',
  '_discord.xjn.json': 'dh=abc',
  '_railway-verify.api.json': 'railway-verify=token',
  '_atproto.me.json': 'did=did:plc:abc',
  '_vercel.getcrag.json': 'vc-domain-verify=getcrag.is-an.ai,1',
  '_vercel.blink.json': 'vc-domain-verify=blink.is-an.ai,2',
};
const soa = { name: 'is-an.ai.', type: 'SOA', ttl: 3600,
  records: [{ content: 'ns1.is-an.ai. hostmaster.is-an.ai. 2026092104 10800 3600 604800 300', disabled: false }] };
const stray = { name: '_dmarc.is-an.ai.', type: 'TXT', ttl: 300,
  records: [{ content: '"v=DMARC1; p=none; rua=mailto:a@getcrag.is-an.ai"', disabled: false }] };

for (const script of ['update-pdns-dns', 'sync-pdns-dns']) {
  test(`${script}: vendor TXT records outside _vercel stay under their subdomain`, async () => {
    const workspace = await mkdtemp(path.join(tmpdir(), 'vendor-txt-'));
    let state = [soa, stray];
    const server = createServer(async (req, res) => {
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'PATCH') {
        let body = '';
        for await (const chunk of req) body += chunk;
        const next = new Map(state.map(r => [r.name + r.type, r]));
        for (const r of JSON.parse(body).rrsets) {
          if (r.changetype === 'DELETE') next.delete(r.name + r.type);
          else next.set(r.name + r.type, r);
        }
        state = [...next.values()];
      } else if (req.method === 'GET') {
        res.end(JSON.stringify({ rrsets: state }));
        return;
      }
      res.end('{}');
    });
    try {
      await mkdir(path.join(workspace, 'records'));
      for (const [file, value] of Object.entries(files)) {
        await writeFile(path.join(workspace, 'records', file),
          JSON.stringify({ owner: { email: 'x@example.com' }, record: [{ type: 'TXT', value }] }));
      }
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const run = (extraEnv = {}) => new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [path.join(__dirname, `../scripts/${script}.js`)], {
          env: { ...process.env, PDNS_API_URL: `http://127.0.0.1:${server.address().port}`, PDNS_API_KEY: 'test',
            PDNS_ZONE: 'is-an.ai.', GITHUB_WORKSPACE: workspace, DRY_RUN: 'false', MODIFIED_FILES: '', DELETED_FILES: '',
            ADDED_FILES: Object.keys(files).map(f => `records/${f}`).join('\n'), ...extraEnv },
        });
        let output = '';
        child.stdout.on('data', d => output += d);
        child.stderr.on('data', d => output += d);
        child.on('error', reject);
        child.on('exit', code => code === 0 ? resolve() : reject(new Error(output)));
      });
      await run();
      const txt = name => state.find(r => r.name === name && r.type === 'TXT')?.records.map(r => r.content).sort();
      assert.deepEqual(txt('_dmarc.getcrag.is-an.ai.'), ['"v=DMARC1; p=none; rua=mailto:a@getcrag.is-an.ai"']);
      assert.deepEqual(txt('_discord.xjn.is-an.ai.'), ['"dh=abc"']);
      assert.equal(txt('_discord.is-an.ai.'), undefined);
      assert.deepEqual(txt('_vercel.is-an.ai.'),
        ['"vc-domain-verify=blink.is-an.ai,2"', '"vc-domain-verify=getcrag.is-an.ai,1"']);
      assert.deepEqual(txt('_vercel.getcrag.is-an.ai.'), ['"vc-domain-verify=getcrag.is-an.ai,1"']);
      assert.deepEqual(txt('_railway-verify.api.is-an.ai.'), ['"railway-verify=token"']);
      assert.deepEqual(txt('_atproto.me.is-an.ai.'), ['"did=did:plc:abc"']);
      assert.equal(txt('_railway-verify.is-an.ai.'), undefined);
      if (script === 'update-pdns-dns') {
        await rm(path.join(workspace, 'records/_vercel.blink.json'));
        await run({ ADDED_FILES: '', DELETED_FILES: 'records/_vercel.blink.json' });
        assert.deepEqual(txt('_vercel.is-an.ai.'), ['"vc-domain-verify=getcrag.is-an.ai,1"']);
        assert.equal(txt('_vercel.blink.is-an.ai.'), undefined);
      }
      // The full sync removes the stray apex record; the incremental update must not touch it.
      assert.deepEqual(txt('_dmarc.is-an.ai.'), script === 'sync-pdns-dns' ? undefined : stray.records.map(r => r.content));
    } finally {
      await new Promise(resolve => server.close(resolve));
      await rm(workspace, { recursive: true, force: true });
    }
  });
}

test('vendor TXT records accept hyphenated labels and require the parent owner', async () => {
  const workspace = await mkdtemp(path.join(tmpdir(), 'vendor-validation-'));
  const owner = { email: 'user@example.com' };
  const write = (file, content) => writeFile(path.join(workspace, file), JSON.stringify(content));
  const validate = file => spawnSync(process.execPath, [path.join(__dirname, '../scripts/validate-pr.js')], {
    env: { ...process.env, GITHUB_WORKSPACE: workspace, PR_AUTHOR: 'is-an-ai-org-bot[bot]', PR_AUTHOR_TYPE: 'Bot',
      GITHUB_TOKEN: '', ADDED_FILES: file, MODIFIED_FILES: '', DELETED_FILES: '' },
    encoding: 'utf8',
  });
  try {
    await mkdir(path.join(workspace, 'records'));
    await write('records/crag.json', { owner, record: [{ type: 'A', value: '192.0.2.1' }] });
    execFileSync('git', ['init', '--quiet'], { cwd: workspace });
    execFileSync('git', ['add', '.'], { cwd: workspace });
    execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.com', 'commit', '--quiet', '-m', 'p'], { cwd: workspace });
    for (const name of ['_dmarc.crag', '_vercel.crag', '_railway-verify.crag', '_cf-custom-hostname.crag',
      '_github-pages-challenge-some-user.crag', '_atproto.crag']) {
      const file = `records/${name}.json`;
      await write(file, { owner, record: [{ type: 'TXT', value: 'x=1' }] });
      const result = validate(file);
      assert.equal(result.status, 0, `${name}: ${result.stdout}${result.stderr}`);
    }
    for (const [name, rec, err] of [
      ['_dmarc.crag', { owner: { email: 'attacker@example.com' } }, /same owner as an existing parent/],
      ['_atproto.missing', {}, /same owner as an existing parent/],
      ['_railway-verify.crag', { record: [{ type: 'CNAME', value: 'x.example.com' }] }, /only support TXT/],
      ['_-bad.crag', {}, /Invalid vendor subdomain format/],
    ]) {
      const file = `records/${name}.json`;
      await write(file, { owner, record: [{ type: 'TXT', value: 'x=1' }], ...rec });
      const result = validate(file);
      assert.equal(result.status, 1, `${name}: ${result.stdout}${result.stderr}`);
      assert.match(result.stdout + result.stderr, err);
    }
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
