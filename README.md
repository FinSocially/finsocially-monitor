# finsocially-monitor

An outside check of https://finsocially.com. Every 10 minutes a scheduled GitHub Actions workflow downloads the
public site, checks the signed file list with the release public key (`release-signing.pub.pem`), checks that the
release is on the public list in [finsocially-releases](https://github.com/FinSocially/finsocially-releases), and
compares every file. It runs outside FinSocially's servers, so nothing on those servers can switch it off.

Anyone can run the same check:

```
node release-monitor/release-monitor.mjs verify https://finsocially.com --key release-signing.pub.pem \
  --list https://raw.githubusercontent.com/FinSocially/finsocially-releases/main/release-fingerprints.json
```

Node 20 or newer; only Node's built-in modules are used.
