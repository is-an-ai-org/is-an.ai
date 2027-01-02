const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mkdtemp, mkdir, writeFile, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { createServer } = require('node:http');
const { spawn } = require('node:child_process');

const name = 'tree-vision.is-an.ai.';
const target = 'tree-vision.netlify.app';
const cname = { type: 'CNAME', value: target };
const txt = { type: 'TXT', value: '1120448' };
const rrset = (type, content) => ({ name, type, ttl: 300, records: [{ content, disabled: false }] });

for (const script of ['update-pdns-dns', 'sync-pdns-dns']) {
  const cases = [
    ['add TXT to CNAME', [rrset('CNAME', target + '.')], [cname, txt], ['ALIAS', 'TXT']],
    ['create mixed records', [], [cname, txt], ['ALIAS', 'TXT']],
    ['deduplicate TXT and preserve distinct values', [], [txt, txt, { type: 'TXT', value: '"1120448"' }, { type: 'TXT', value: 'other' }], ['TXT']],
    ['deduplicate MX and preserve distinct priorities', [], [
      { type: 'MX', value: { priority: 10, exchange: 'mail.example.com' } },
      { type: 'MX', value: { priority: 10, exchange: 'mail.example.com.' } },
      { type: 'MX', value: { priority: 20, exchange: 'mail.example.com' } },
    ], ['MX']],
    ['remove TXT from ALIAS', [rrset('ALIAS', target + '.'), rrset('TXT', '"1120448"')], [cname], ['CNAME']],
    ['ignore out-of-zone records', [
      rrset('CNAME', target + '.'),
      { ...rrset('CNAME', 'api.is-an.ai.'), name: 'is-an-ai-worker-production.doridori.workers.dev.' },
      { ...rrset('CNAME', 'api.is-an.ai.'), name: 'notis-an.ai.' },
      { ...rrset('CNAME', 'api.is-an.ai.'), name: 'is-an.ai.example.com.' },
    ], [cname], ['CNAME']],
    ['keep existing ALIAS', [rrset('ALIAS', target + '.'), rrset('TXT', '"1120448"')], [cname, txt], ['ALIAS', 'TXT']],
    ['replace CNAME with IP', [rrset('CNAME', target + '.')], [cname, { type: 'A', value: '192.0.2.1' }], ['A']],
  ];
  if (script === 'update-pdns-dns') {
    cases.push(['correct TTL on existing CNAME', [{ ...rrset('CNAME', target + '.'), ttl: 600 }], [cname], ['CNAME']]);
  }
  for (const [label, initial, records, expected] of cases) {
    test(`${script}: ${label}`, async () => {
      const workspace = await mkdtemp(path.join(tmpdir(), 'dns-transition-'));
      let state = [...initial, { name: 'is-an.ai.', type: 'SOA', ttl: 3600,
        records: [{ content: 'ns1.is-an.ai. hostmaster.is-an.ai. 2026092104 10800 3600 604800 300', disabled: false }] }];
      const patches = [];
      let notifies = 0;
      let failNotify = false;
      const server = createServer(async (req, res) => {
        res.setHeader('Content-Type', 'application/json');
        if (req.method === 'PUT' && req.url.endsWith('/notify')) {
          notifies++;
          if (failNotify) res.statusCode = 503;
          res.end('{}');
          return;
        }
        if (req.method === 'GET') {
          res.end(JSON.stringify({ rrsets: state }));
          return;
        }
        if (req.method === 'PATCH') {
          let body = '';
          for await (const chunk of req) body += chunk;
          const changes = JSON.parse(body).rrsets;
          patches.push(changes);
          const next = new Map(state.map(r => [r.name + r.type, r]));
          for (const r of changes) {
            const key = r.name + r.type;
            if (r.changetype === 'DELETE') next.delete(key);
            else {
              if (new Set(r.records.map(record => record.content)).size !== r.records.length) {
                res.statusCode = 422;
                res.end(JSON.stringify({ error: 'Duplicate record in RRset' }));
                return;
              }
              const conflict = [...next.values()].some(old => old.name === r.name && old.type !== r.type && (old.type === 'CNAME' || r.type === 'CNAME'));
              if (conflict) {
                res.statusCode = 422;
                res.end(JSON.stringify({ error: 'Conflicts with pre-existing RRset' }));
                return;
              }
              next.set(key, r);
            }
          }
          state = [...next.values()];
        }
        res.end('{}');
      });
      try {
        await mkdir(path.join(workspace, 'records'));
        await writeFile(path.join(workspace, 'records/Tree-Vision.json'), JSON.stringify({ record: records }));
        await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
        const run = extraEnv => new Promise((resolve, reject) => {
          const child = spawn(process.execPath, [path.join(__dirname, `../scripts/${script}.js`)], {
            env: { ...process.env, PDNS_API_URL: `http://127.0.0.1:${server.address().port}`, PDNS_API_KEY: 'test', PDNS_ZONE: 'is-an.ai.', GITHUB_WORKSPACE: workspace, MODIFIED_FILES: 'records/Tree-Vision.json', ADDED_FILES: '', DELETED_FILES: '', DRY_RUN: 'false', ...extraEnv },
          });
          let output = '';
          child.stdout.on('data', data => output += data);
          child.stderr.on('data', data => output += data);
          child.on('error', reject);
          child.on('exit', code => code === 0 ? resolve() : reject(new Error(output)));
        });
        await run();
        assert.deepEqual(state.filter(r => r.name === name).map(r => r.type).sort(), expected.sort());
        assert.equal(state.find(r => r.name === name).ttl, 300);
        if (label.startsWith('deduplicate')) {
          const contents = state.find(r => r.name === name).records.map(r => r.content).sort();
          assert.deepEqual(contents, label.includes('TXT')
            ? ['"1120448"', '"other"']
            : ['10 mail.example.com.', '20 mail.example.com.']);
        }
        if (label === 'ignore out-of-zone records') {
          for (const external of initial.slice(1)) {
            assert.deepEqual(state.find(r => r.name === external.name), external);
            assert.equal(patches.flat().some(r => r.name.startsWith(external.name)), false,
              'out-of-zone records must not generate writes');
          }
        }
        patches.length = 0;
        const beforeNotify = notifies;
        const beforeSoa = state.find(r => r.type === 'SOA').records[0].content;
        await run();
        assert.equal(patches.length, 0, 'replaying applied records must not write or advance SOA');
        assert.equal(state.find(r => r.type === 'SOA').records[0].content, beforeSoa);
        assert.equal(notifies, beforeNotify + 1, 'an unchanged zone must still notify secondaries');
        if (script === 'sync-pdns-dns') {
          const apexMx = state.find(r => r.name === 'is-an.ai.' && r.type === 'MX');
          assert.deepEqual(
            apexMx.records.map(r => r.content).sort(),
            ['10 mx1.improvmx.com.', '20 mx2.improvmx.com.']
          );
          const apexTxt = state.find(r => r.name === 'is-an.ai.' && r.type === 'TXT');
          assert.deepEqual(
            apexTxt.records.map(r => r.content),
            ['"v=spf1 include:spf.improvmx.com ~all"']
          );
          await run({ DRY_RUN: 'true' });
          assert.equal(patches.length, 0, 'dry run must not write records');
          assert.equal(notifies, beforeNotify + 1, 'dry run must not send NOTIFY');
        }
        if (label === 'create mixed records') {
          failNotify = true;
          await assert.rejects(run(), /PowerDNS NOTIFY failed/);
        }
      } finally {
        await new Promise(resolve => server.close(resolve));
        await rm(workspace, { recursive: true, force: true });
      }
    });
  }
}
