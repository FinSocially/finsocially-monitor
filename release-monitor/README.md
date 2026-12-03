# release-monitor

The outside half of the release checks (LAUNCH L4, design C19). It runs **outside our servers**. Where it runs (another cloud, a scheduled GitHub Actions workflow, a small VPS with cron) is the Owners' decision. The design asks for three places. The steps are in Production_Runbook.md, under "Outside monitor".

It needs Node 20 or newer and uses only Node's own built-in modules, so there is nothing to install and no package that could be swapped underneath it.

## What it checks

| Check | What it does | Fails when |
|---|---|---|
| `site` | It downloads `release-files.json` and `release-files.json.sig` from the site, checks the signature with the release public key, and checks that the public list of fingerprints (if configured) names this release. It then downloads every listed file and compares its SHA-256 and size. `index.html` is compared after removing the per-request `<meta name="csp-nonce">` that the gateway inserts. Each configured route must serve the same code as `/`, with a browser policy that is enforced and names no outside host beyond the allowed ones. | Any difference, a missing or bad signature, a release that is not on the public list, a route that serves other code, or a weakened browser policy |
| `dns` | It reads the zone's DNS records (Cloudflare token with Zone > DNS > Read) and compares them with the last run. It also checks CAA through public DNS-over-HTTPS and the registrar transfer lock through RDAP. | Any record added, removed or changed. A missing CAA record or transfer lock is reported every run but does not fail it. |
| `hosting` | It reads Cloudflare's account audit log (Account > Audit Logs > Read) and Hetzner Cloud's actions on servers, firewalls, networks, IPs, volumes and load balancers, together with SSH keys and firewall rules (a **read-only** project token). | Any new sign-in or change since the last run |
| `certificates` | It reads new certificates for our names from Certificate Transparency (crt.sh). | A certificate from an authority that is not in `allowedIssuers` |

The first run of `dns`, `hosting` and `certificates` saves a baseline. The state file keeps the last snapshot and the last findings, so each finding is alerted **once**, and so is the return to normal.

## Where alerts go

Alerts go straight to the Owners and never pass through our servers. The channels are a Telegram bot, an ntfy topic and any webhook, set by environment variables named in the config. Each run also pings a dead-man's heartbeat (healthchecks.io or a similar service), adding `/fail` when the run found something. That service emails the Owners when the pings **stop**, so a monitor that has been switched off or cut off is noticed as well.

Each result is also sent, signed with this place's monitor key, to `POST /api/release-checks/reports`. The platform shows it under Admin > Release checks and on the public fingerprints page. A site difference reported there also pauses encrypted calls, unless the Owners have switched that off. The platform accepts a report only if it is signed by one of the monitor keys an Owner saved, is no more than 15 minutes old, and has not been sent before.

## Commands

```
node release-monitor.mjs verify https://app.example.com --key release-signing.pub.pem [--list <public list url>]
    The release checker anyone can run. Exit code 0 means the site matches the signed release, 1 means a difference.

node release-monitor.mjs run --config monitor.json [--only site,dns,hosting,certificates]
    The monitor, every 10 minutes (cron or a scheduled workflow).

node release-monitor.mjs keygen --out ./keys
    Creates this place's report key pair (ECDSA P-256). The private key stays on this machine and is never printed.
    Paste release-monitor.pub.pem into Admin > Release checks > Settings > Outside monitor keys (Owner, at most 4).
```

## Configuration

Copy `monitor.example.json` to `monitor.json`, then fill in the site, the release public key file (`release-signing.pub.pem`, published with the fingerprints), the place name and the parts you use. Every secret is an **environment variable** named in the config (`tokenEnv`, `...Env`). Nothing secret goes in the file. `allowedOutsideHosts` holds the platform's own other addresses (API, sign-in, media, LiveKit, the SCORM content address) that the browser policy may name, in addition to the built-in list of the outside services the app uses (WalletConnect / Reown, Google sign-in, YouTube and Vimeo frames, the pinned Polygon RPC).

`github-actions.example.yml` is a scheduled workflow for a separate repository that the Owners control.

## Tests

```
node --test test/release-monitor.test.mjs
```

The tests cover the shared test vector (the same fingerprint as the C# server and the web build script), signatures, unwrapping `index.html`, reading code references and outside hosts, the DNS diff and the report format.
