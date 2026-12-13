# spf-checker

[![CI](https://github.com/chinnambhrt/spf-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/chinnambhrt/spf-checker/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/spf-checker.svg)](https://www.npmjs.com/package/spf-checker)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](license)

A Sender Policy Framework (SPF) validator for Node.js, implementing [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208). Given a sending IP address and a domain, it fetches the domain's SPF record from DNS and returns whether that IP may send mail for the domain.

It has no runtime dependencies and is used by the [Velocity](https://github.com/chinnambhrt/velocity) mail server to check senders.

## Install

```sh
npm install spf-checker
```

## Usage

```javascript
const { validateSPF } = require('spf-checker');

const { result, explanation } = await validateSPF('192.0.2.10', 'example.com');
// result: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'permerror' | 'temperror' | 'error'
```

`validateSPF(ip, domain, sender?, helo?)` takes an IPv4 or IPv6 address, the domain to check, and optionally the sender address and HELO name used by macros.

## What it supports

| RFC 7208 feature | Supported |
| --- | --- |
| Mechanisms: `all`, `ip4`, `ip6`, `a`, `mx`, `include`, `exists`, `ptr` | Yes |
| Qualifiers: `+`, `-`, `~`, `?` | Yes |
| `redirect` modifier | Yes |
| Macro expansion, including the `r` transformer and digit limits | Yes |
| IPv4 and IPv6 CIDR ranges | Yes |
| Limit of 10 DNS lookups per check (section 4.6.4) | Yes, returns `permerror` |
| Redirect loop protection | Yes, at most 5 redirects |

## Results

| Result | Meaning |
| --- | --- |
| `pass` | The IP is authorized to send for the domain |
| `fail` | The domain says this IP is not authorized (`-all`) |
| `softfail` | Probably not authorized (`~all`); accept but mark |
| `neutral` | The domain makes no claim (`?all`) |
| `none` | The domain has no SPF record, or does not exist |
| `permerror` | The record is invalid, or the check needed more than 10 DNS lookups |
| `temperror` | A DNS timeout or connection error; try again later |
| `error` | An unexpected failure; `explanation` holds the message |

## Tests

```sh
npm test           # offline: 12 tests against an in-memory DNS zone
npm run test:live  # live DNS checks against real domains
```

The offline suite replaces Node's DNS resolvers with a fixed zone, so it is fast and never breaks because a third-party SPF record changed. CI runs it on Node.js 20, 22 and 24.

## License

[MIT](license)
