// Offline tests: DNS is replaced by a fixed in-memory zone, so results do not
// depend on the network or on third-party SPF records changing.
const dns = require('dns');
const { expect } = require('chai');

const zone = {
    TXT: {
        'example.test': ['v=spf1 ip4:192.0.2.0/24 -all'],
        'include.test': ['v=spf1 include:example.test ~all'],
        'redirect.test': ['v=spf1 redirect=example.test'],
        'a.test': ['v=spf1 a -all'],
        'mx.test': ['v=spf1 mx -all'],
        'v6.test': ['v=spf1 ip6:2001:db8::/32 -all'],
        'neutral.test': ['v=spf1 ?all'],
        'nospf.test': ['google-site-verification=abc'],
        'loop.test': ['v=spf1 include:loop.test -all'],
    },
    A: {
        'a.test': ['198.51.100.7'],
        'mail.mx.test': ['203.0.113.5'],
    },
    MX: {
        'mx.test': [{ exchange: 'mail.mx.test', priority: 10 }],
    },
};

function lookup(type, transform = x => x) {
    return (name, callback) => {
        const records = zone[type] && zone[type][name];
        if (!records) {
            const error = new Error(`queryTxt ENOTFOUND ${name}`);
            error.code = 'ENOTFOUND';
            return process.nextTick(() => callback(error));
        }
        process.nextTick(() => callback(null, records.map(transform)));
    };
}

// Swap in the fake resolvers, load a fresh copy of the library (it captures
// the resolvers at load time), then restore everything for other test files.
const real = {};
const fakes = {
    resolveTxt: lookup('TXT', record => [record]),
    resolve4: lookup('A'),
    resolve6: lookup('AAAA'),
    resolveMx: lookup('MX'),
    resolvePtr: lookup('PTR'),
};
for (const name of Object.keys(fakes)) {
    real[name] = dns[name];
    dns[name] = fakes[name];
}
const modulePath = require.resolve('../lib/index');
delete require.cache[modulePath];
const { validateSPF } = require('../lib/index');
delete require.cache[modulePath];
Object.assign(dns, real);

const result = async (ip, domain) => (await validateSPF(ip, domain)).result;

describe('SPF evaluation (offline, RFC 7208)', () => {

    it('passes an IP inside an ip4 range', async () => {
        expect(await result('192.0.2.10', 'example.test')).to.equal('pass');
    });

    it('fails an IP outside the ip4 range on -all', async () => {
        expect(await result('198.51.100.1', 'example.test')).to.equal('fail');
    });

    it('passes through an include', async () => {
        expect(await result('192.0.2.10', 'include.test')).to.equal('pass');
    });

    it('returns softfail on ~all when the include does not match', async () => {
        expect(await result('198.51.100.1', 'include.test')).to.equal('softfail');
    });

    it('follows a redirect modifier', async () => {
        expect(await result('192.0.2.10', 'redirect.test')).to.equal('pass');
    });

    it('matches the a mechanism against the domain A record', async () => {
        expect(await result('198.51.100.7', 'a.test')).to.equal('pass');
    });

    it('matches the mx mechanism against the MX host address', async () => {
        expect(await result('203.0.113.5', 'mx.test')).to.equal('pass');
    });

    it('passes an IPv6 address inside an ip6 range', async () => {
        expect(await result('2001:db8::25', 'v6.test')).to.equal('pass');
    });

    it('returns neutral on ?all', async () => {
        expect(await result('192.0.2.10', 'neutral.test')).to.equal('neutral');
    });

    it('returns none when the domain has no SPF record', async () => {
        expect(await result('192.0.2.10', 'nospf.test')).to.equal('none');
    });

    it('returns none when the domain does not exist', async () => {
        expect(await result('192.0.2.10', 'missing.test')).to.equal('none');
    });

    it('returns permerror when a record exceeds the 10 DNS lookup limit', async () => {
        expect(await result('192.0.2.10', 'loop.test')).to.equal('permerror');
    });
});
