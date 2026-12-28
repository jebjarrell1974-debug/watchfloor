# Watchfloor

One screen that shows what's happening in cyber security right now, running on your own computer.

It reads public sources on a timer and puts them side by side: flaws being exploited, ransomware claims, warnings from national cyber agencies, poisoned software packages and country internet drops. No account and no paid feeds.

## Try the demo

You need [Node.js](https://nodejs.org) 22 or newer. There is nothing else to install.

```bash
git clone https://github.com/jebjarrell1974-debug/watchfloor.git
cd watchfloor
node server.mjs --demo
```

Open <http://localhost:7788>. Everything in the demo is made up, and it contacts no one.

## Run it for real

1. Copy `config.example.json` to `config.json` and put in your own contact address.
2. Run `node server.mjs`. On Windows you can double-click `start.cmd`.
3. Give the first sweep a minute.

**About the contact address:** it's sent with every request, so the sources can reach you if something goes wrong. The SEC and SANS ask for one. Without it, SEC filings stay off and the rest still works.

## What's on the screen

- **Exploitation:** flaws CISA says are being used, sorted by how likely they are to be used next.
- **Attack map:** ransomware victims, botnet servers and agency warnings by country. Nothing on it is simulated.
- **Ransomware:** what gangs claim. A claim isn't proof, and it's labeled that way.
- **Advisories:** 18 feeds from national cyber agencies, in their own languages.
- **Converging:** topics that several independent sources are on at once.
- **Does this hit me?** Flaws that match the names of things you own.
- **Certificates:** new web certificates that match words you watch, like your own name.

Tap almost anything to see where it came from.

## Does this hit me?

Make a file called `private/gear.txt`, one thing per line:

```
gear | Home router | Linksys Velop; Linksys | version 1.1 | hallway
gear | Website | pkg:next; Next.js | 15.1 | web server
checked | CVE-2026-12345 | updated on Sunday | hallway router
```

It matches by name only. A match means **check your version**, not that you're affected, and no match isn't an all-clear.

The list and its matches stay in `private/`, which git ignores. The server only shows them to this computer and your Tailscale network.

## Watching certificates

This part needs a certstream server of your own, such as [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go). Put the address of its names-only stream in `config.json`, for example `"certstream": "ws://127.0.0.1:8080/domains-only"`.

Then make `private/watch.json`. A tier 1 match takes over the whole screen, so keep that for names you own. Use words of five letters or more.

```json
{"tiers": {"1": ["yourbrand"], "2": ["yourbank"], "3": ["parcel-"]}}
```

## Settings

| In `config.json` | What it does |
|---|---|
| `contact` | Your address, sent to the sources |
| `port` | Where the page is, 7788 to start |
| `host` | `127.0.0.1` is this computer only. `0.0.0.0` lets your home network in |
| `minutes` | Time between sweeps, 30 or more |
| `certstream` | Your own certificate stream, if you have one |
| `skip` | Sources to leave out, such as `["ransom", "feodo"]` |

**Don't put it on the open internet.** There is no login, and some sources don't allow passing their data on.

## Whose data it is

This repo holds code only. The data belongs to its sources, and each has its own rules. Check them before you use this for anything beyond yourself.

| Source | Rules worth knowing |
|---|---|
| [Ransomware.live](https://www.ransomware.live/) | **Non-commercial only.** Credit with a link, and don't republish the raw data |
| [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | **Non-commercial only**, CC BY-NC-SA 4.0 |
| [SANS Internet Storm Center](https://isc.sans.edu) | Credit, a contact address, one request a second |
| [OffSeq Mirage](https://mirage.offseq.com/data) | CC BY 4.0, credit with a link |
| [DB-IP](https://db-ip.com) | CC BY 4.0, credit with a link |
| [GitHub Advisory Database](https://github.com/advisories) | CC BY 4.0 |
| [EPSS by FIRST](https://www.first.org/epss) | Credit |
| [NVD](https://nvd.nist.gov) | This product uses the NVD API but is not endorsed or certified by the NVD |
| [IODA, Georgia Tech](https://ioda.inetintel.cc.gatech.edu) | No written terms found. Credited |

It also reads CISA KEV, ENISA's EUVD, SEC filings, abuse.ch Feodo Tracker, national agencies and news headlines. For Metasploit, Exploit-DB and nuclei-templates it reads the index only, to say whether an entry exists. It never downloads an exploit.

For business use, turn BOTNET off on the page and add `"skip": ["ransom"]`.

## For AI agents

After every sweep it writes `data/WATCHFLOOR.md`, the same picture as one page of text.

## Tests

```bash
node --test
```

## Credits

- Name matching and some feed handling are adapted from [Global Hack Map](https://github.com/yorkeccak/globalhackmap), MIT, Copyright (c) 2026 Valyu. The full notice is in `gear.mjs`.
- [D3](https://d3js.org) and [TopoJSON](https://github.com/topojson/topojson-client) by Mike Bostock, ISC.
- Map shapes from [Natural Earth](https://www.naturalearthdata.com), through [world-atlas](https://github.com/topojson/world-atlas).
- Country codes from [i18n-iso-countries](https://github.com/michaelwittig/node-i18n-iso-countries), MIT.

Built by Jeb with Claude. The code is MIT, see [LICENSE](LICENSE).
