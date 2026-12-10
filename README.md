# is-an.ai

Register your own `.is-an.ai` subdomain — via the website, CLI, or GitHub Pull Request.

## How to Register

### Option 1: Website (easiest)

Visit [is-an.ai](https://is-an.ai), sign in with GitHub, and register your subdomain.

### Option 2: CLI

```bash
npx is-an-ai check my-project          # Check availability
npx is-an-ai register my-project \
  -t CNAME -v my-project.vercel.app     # Register
```

See the [CLI documentation](https://github.com/is-an-ai/cli) for full usage.

### Option 3: Pull Request

1. Fork this repository.
2. Create a new file in `records/` named `your-subdomain.json`.
3. Fill it according to `records/schema.json`:
   ```json
   {
     "description": "My AI project",
     "owner": {
       "email": "you@example.com"
     },
     "record": [
       { "type": "CNAME", "value": "my-project.vercel.app" }
     ]
   }
   ```
4. Create a Pull Request.
5. CI validates your record and auto-merges on success.
6. DNS is deployed automatically.

> **Note:** `owner.email` must match your GitHub public email. Set it at [github.com/settings/profile](https://github.com/settings/profile).

## Agent / Plugin Support

AI coding agents can register subdomains programmatically:

- **Claude Code**: `/plugin marketplace add is-an-ai/cli` then `/plugin install is-an-ai`
- **OpenClaw**: `openclaw plugins install github:is-an-ai/cli`
- **Any agent with GitHub access**: Use PR mode with `GITHUB_TOKEN`

## Important Files

- [`records/schema.json`](./records/schema.json): Required format for subdomain records
- [`.github/scripts/validate-pr.ts`](./.github/scripts/validate-pr.ts): PR validation logic

## DNS Sync

Automated DNS synchronization keeps repository records in sync with PowerDNS:

- **On merge**: Incremental deployment via GitHub Actions
- **On retry**: Already-applied records keep their SOA serial; only NOTIFY is resent
- **Daily at 2 AM UTC**: Full sync with drift detection
- **Every 15 minutes**: Read-only checks against all five HE public nameservers
- **After deployment**: Verify the SOA serial and an enabled A/AAAA/CNAME probe against PowerDNS; stale or incorrect public answers fail the run
- **Protected subdomains**: System subdomains (www, api, docs, ns1, etc.) are never deleted

To retry propagation without changing records or the SOA serial, run **Sync DNS Records (Full Sync)** with `notify_only=true` and `dry_run=false`.
Set `probe_name` to the affected hostname, such as `barycenter.is-an.ai`; otherwise the probe is `www` in the managed zone.
The check waits up to ten minutes, querying each nameserver over IPv4 from the runner at five-second intervals. DNS query time counts toward this deadline. It verifies the selected probe, not every record or every geographic DNS endpoint.
GitHub schedules can be delayed. Failed scheduled/full-sync checks create one open `sync-failure` issue; close it after resolving the incident to allow a new alert.
NOTIFY asks the configured secondaries to refresh; it cannot force a provider to complete a transfer.

If the HE transfer collector is missing from the notification targets, also set `repair_he_notify=true` in that recovery run.
This adds `216.218.133.2` (`slave.dns.he.net`) to the zone's `ALSO-NOTIFY` metadata while preserving existing targets, records, and the SOA serial.
If notifications alone do not refresh stale HE nodes, explicitly set `advance_serial=true` with `notify_only=true` and `dry_run=false`.
This also ensures the HE collector is notified, increases only the current SOA serial, and preserves its other fields and every other record. Each such run advances the serial once; ordinary notification-only recovery does not.
Use **Test PowerDNS Connection** with `test_type=replication` to inspect the live notification settings without printing API/TSIG keys or DNS records.

## Vendor Subdomains

For domain verification and other TXT records under your subdomain, use the `_{label}.{subdomain}` format.
Records are TXT-only, and the file's `owner.email` must match the owner of the existing base subdomain.

```json
{
  "description": "DMARC for my-project",
  "owner": { "email": "you@example.com" },
  "record": [
    { "type": "TXT", "value": "v=DMARC1; p=none; rua=mailto:you@example.com" }
  ]
}
```

Records are published at the name in the file:

| Vendor | File | Published at |
|---|---|---|
| DMARC | `_dmarc.my-project.json` | `_dmarc.my-project.is-an.ai` |
| Discord | `_discord.my-project.json` | `_discord.my-project.is-an.ai` |
| Bluesky | `_atproto.my-project.json` | `_atproto.my-project.is-an.ai` |
| Railway | `_railway-verify.my-project.json` | `_railway-verify.my-project.is-an.ai` |
| GitHub Pages | `_github-pages-challenge-{user}.my-project.json` | `_github-pages-challenge-{user}.my-project.is-an.ai` |
| Cloudflare custom hostnames | `_cf-custom-hostname.my-project.json` | `_cf-custom-hostname.my-project.is-an.ai` |
| Vercel | `_vercel.my-project.json` | `_vercel.my-project.is-an.ai` **and** `_vercel.is-an.ai` |

Vercel is the one exception. is-an.ai is not on the Public Suffix List, so Vercel looks for `_vercel.is-an.ai` when it verifies a subdomain. Every `_vercel.{subdomain}.json` is therefore also merged into that shared record set. Sharing is safe because each value names its hostname (`vc-domain-verify=my-project.is-an.ai,...`).
Vendors whose value does not name the hostname are never merged into the apex, because one user's value could then verify another user's subdomain.

DKIM TXT records can be submitted through a PR as `records/{selector}._domainkey.{subdomain}.json`.
The parent subdomain must already be registered, and its `owner.email` must match the DKIM record's `owner.email`.

## Abuse

Report abuse by opening an issue in this repository.

### If your subdomain stopped resolving

We disable subdomains we believe are being used for phishing, brand impersonation,
malware distribution, or copyright-infringing streaming. Disabled records are moved
to [`disabled/`](./disabled) — **they are not deleted**, and restoring one is a single
file move.

**We may be wrong.** If yours was disabled and you think that is a mistake, open an
issue and say so. We will restore it. You do not have to explain what your site is
for or prove anything; tell us the name and that you disagree.

Our default is to leave things alone when a case is unclear. Disabling is meant to be
reversible, and we would rather restore a few we should not have touched than leave a
mistake standing.

## License

[MIT](./LICENSE)
