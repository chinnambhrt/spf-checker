# spf-checker

Check whether an IP address is allowed to send mail for a domain, using the domain's SPF (Sender Policy Framework) record as defined in [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208). No runtime dependencies: DNS lookups use Node's built-in `dns` module.

[![npm](https://img.shields.io/npm/v/spf-checker)](https://www.npmjs.com/package/spf-checker)
[![Tests](https://github.com/chinnambhrt/spf-checker/actions/workflows/test.yml/badge.svg)](https://github.com/chinnambhrt/spf-checker/actions/workflows/test.yml)
![License](https://img.shields.io/badge/license-MIT-blue)

## Install

```sh
npm install spf-checker
```

## Usage

```javascript
const { validateSPF } = require('spf-checker');

const { result, explanation } = await validateSPF('35.190.247.16', 'gmail.com');
console.log(result);       // 'pass'
console.log(explanation);  // e.g. 'Matched mechanism: ip4:35.190.247.0/24'
```

### API

#### `validateSPF(ip, domain, sender?, helo?) → Promise<{ result, explanation }>`

| Parameter | Type | Description |
|---|---|---|
| `ip` | `string` | IPv4 or IPv6 address of the connecting client |
| `domain` | `string` | Domain whose SPF record is checked (usually the `MAIL FROM` domain) |
| `sender` | `string` *(optional)* | Full sender address, used for `exp=` explanations |
| `helo` | `string` *(optional)* | HELO/EHLO name presented by the client |

The `SPFValidator` class is also exported if you want to keep one instance around.

### Results

| `result` | Meaning |
|---|---|
| `pass` | The IP is authorized by the domain |
| `fail` | The domain explicitly does not authorize the IP (`-all`) |
| `softfail` | The domain probably does not authorize the IP (`~all`) |
| `neutral` | The domain makes no assertion (`?all` or no match) |
| `none` | The domain has no SPF record |
| `permerror` | The record is invalid, or a limit was exceeded |
| `temperror` | A transient DNS error occurred; retry later |

## Supported features

- Mechanisms: `all`, `ip4`, `ip6`, `a`, `mx`, `include`, `exists`, `ptr`
- Modifiers: `redirect`, `exp`
- Qualifiers: `+`, `-`, `~`, `?`
- The RFC 7208 limit of 10 DNS-querying terms per check, plus a guard against redirect loops

## Running tests

```sh
npm test
```

The tests query live DNS for well-known domains, so they need network access.

## Used by

- [Velocity](https://github.com/chinnambhrt/velocity), an inbound ESMTP server that checks SPF on every connection.

## License

[MIT](license) © Bharath Chinnam
