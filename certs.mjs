// National / regional CERT advisories. All keyless, no account, no contribution.
// Titles are kept in their published language — nothing here is machine-translated,
// because a translation we cannot verify is worse than a title you can search.
export const AGENCIES = [
  { id: "cert-eu", agency: "CERT-EU", cc: "EU", lang: "en", cap: 10,
    url: "https://cert.europa.eu/publications/security-advisories-rss" },
  { id: "ncsc-uk", agency: "NCSC", cc: "GB", lang: "en", cap: 8,
    url: "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml" },
  { id: "ncsc-rep", agency: "NCSC", cc: "GB", lang: "en", cap: 6,
    url: "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml" },
  { id: "cert-fr", agency: "CERT-FR", cc: "FR", lang: "fr", cap: 12,
    url: "https://www.cert.ssi.gouv.fr/avis/feed/" },
  { id: "cert-fr-a", agency: "CERT-FR", cc: "FR", lang: "fr", cap: 6,
    url: "https://www.cert.ssi.gouv.fr/alerte/feed/" },
  { id: "bsi", agency: "BSI CERT-Bund", cc: "DE", lang: "de", cap: 14,
    url: "https://wid.cert-bund.de/content/public/securityAdvisory/rss" },
  { id: "cccs", agency: "CCCS", cc: "CA", lang: "en", cap: 8,
    url: "https://www.cyber.gc.ca/webservice/en/rss/alerts" },
  { id: "acsc", agency: "ACSC", cc: "AU", lang: "en", cap: 8,
    url: "https://www.cyber.gov.au/rss/alerts" },
  { id: "cisa-ics", agency: "CISA ICS", cc: "US", lang: "en", cap: 10,
    url: "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml" },
  // --- Asia-Pacific ---
  { id: "sg-csa", agency: "CSA", cc: "SG", lang: "en", cap: 12,
    url: "https://www.csa.gov.sg/alerts-and-advisories/rss.xml" },
  { id: "jp-jvn", agency: "JVN", cc: "JP", lang: "en", cap: 10,
    url: "https://jvn.jp/en/rss/jvn.rdf" },
  { id: "jp-jpcert", agency: "JPCERT/CC", cc: "JP", lang: "en", cap: 6,
    url: "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf" },
  // --- found via curated CERT inventories + feed discovery ---
  { id: "cert-cc", agency: "CERT/CC", cc: "US", lang: "en", cap: 10,
    url: "https://www.kb.cert.org/vuls/atomfeed/" },
  { id: "ccb-be", agency: "CCB", cc: "BE", lang: "en", cap: 8,
    url: "https://cert.be/en/rss" },
  { id: "ncsc-ie", agency: "NCSC-IE", cc: "IE", lang: "en", cap: 8,
    url: "https://www.ncsc.gov.ie/news/alerts.rss" },
  { id: "cert-se", agency: "CERT-SE", cc: "SE", lang: "sv", cap: 6,
    url: "https://www.cert.se/feed.rss" },
  { id: "nsm-no", agency: "NSM", cc: "NO", lang: "no", cap: 6,
    url: "https://nsm.no/rss/sarbarhetsvarsler-fra-nsm/" },
  { id: "dnsc-ro", agency: "DNSC", cc: "RO", lang: "ro", cap: 6,
    url: "https://dnsc.ro/feed" },
];

// Checked in October 2026 and NOT included, with the reason — so nobody re-hunts these:
//   TW TWCERT    web pages only, no RSS/JSON endpoint exists
//   HK HKCERT    /getrss returns HTML, no working feed found
//   KR KrCERT    404 on every documented feed path
//   IN CERT-In   serves HTML, no feed
//   NZ, MY       404 / 403 (bot-blocked)
//   CN CNVD      521 + anti-bot javascript challenge
//   ZA, KE, EG   DNS/connection failure; NG 403; AfricaCERT has no feed
//   IL, AE, CL   403 or HTML only
//   BR CERT.br   feed works but carries outreach and events, not advisories
//   NL, ES, IT, CZ, HK GovCERT, AusCERT, CERT NZ, GH CERT-GH, JM Ja-CERT,
//   ID IDSIRTII  no feed on common paths and none declared in page <link> tags
//
// Checked the curated inventories first rather than guessing URLs:
//   github.com/crypto-cypher/CERT-Alerts      country inventory, but landing
//                                             pages not feeds, and partly stale
//   github.com/netsecid/cybersecurity-rss-sources  feeds/government.json, 10
//                                             entries, mostly already covered
// Neither aggregates Taiwan, Korea, India or Africa — that gap is real, not
// an artefact of how we looked.

// BSI encodes severity in the title as [niedrig|mittel|hoch|kritisch].
const DE_SEV = { kritisch: "critical", hoch: "high", mittel: "medium", niedrig: "low" };

export function severityOf(title) {
  const m = title.match(/\[(kritisch|hoch|mittel|niedrig)\]/i);
  if (m) return DE_SEV[m[1].toLowerCase()];
  if (/\bcritical\b|\bcritique\b/i.test(title)) return "critical";
  if (/\bhigh\b/i.test(title)) return "high";
  return null;
}

export function cvesIn(text) {
  return [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((s) => s.toUpperCase()))].slice(0, 6);
}
