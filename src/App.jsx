// ============================================================
// Intel Extractor — © 2024-2026 Aamir Muhammad
// Licensed under the PolyForm Noncommercial License 1.0.0
// Commercial use, rehosting, and redistribution without
// explicit written permission from the author is prohibited.
// https://polyformproject.org/licenses/noncommercial/1.0.0/
// ============================================================
import { useState, useMemo, useRef, useEffect, Component } from "react";
import * as XLSX from "xlsx";
import {
  Shield, Search, Download, Copy, Check, Loader2, Globe,
  ClipboardPaste, AlertTriangle, ShieldOff, Trash2, Wand2,
  Crosshair, FileText, Linkedin, Github, X, Target, ShieldCheck, Sparkles, ChevronDown, RefreshCw, FileUp, Pencil, Share2, Zap, FileBarChart,
  Database, Terminal, Moon, Sun, Brain, Link as LinkIcon, Monitor, Image as ImageIcon, User as UserIcon,
  Building2, MapPin, Phone as PhoneIcon, Mail as MailIcon, Hash as HashIcon, BarChart3, ClipboardList, Fish
} from "lucide-react";

// ============================================================
//  Backend proxy
// ============================================================
const WORKER_BASE = "https://api.threatterminal.com";
// Fallback host: corporate proxies (e.g. Cisco Umbrella) often block or redirect
// newly registered domains, which breaks CORS preflights to api.threatterminal.com.
// On a network-level failure, switch to the workers.dev host for the rest of the session.
const WORKER_FALLBACK = "https://ioc-parser.aamirmuhd.workers.dev";
let _workerBase = WORKER_BASE;
async function workerFetch(url, opts) {
  const path = url.slice(WORKER_BASE.length);
  try {
    return await fetch(_workerBase + path, opts);
  } catch (e) {
    if (_workerBase === WORKER_FALLBACK || e?.name === "AbortError") throw e;
    _workerBase = WORKER_FALLBACK;
    return fetch(WORKER_FALLBACK + path, opts);
  }
}

// VirusTotal: 3 free keys rotated server-side, each capped at 4 req/min.
// Client-side pacing keeps combined volume well under the 3-key ceiling with
// a randomized gap so calls never land in a predictable burst pattern.
// Every caller queues here rather than being dropped — with N hashes pending,
// the Nth VT call simply lands N * ~6-10s later; nothing skips its turn.
// The slot is claimed synchronously (before the only await) so concurrent
// callers — e.g. 24 hashes from one "Enrich All" — can't both read the same
// stale timestamp and slip through the gate together.
//
// Cache-aware (v164): VT calls run one at a time through a queue, and the 6-10s
// gap is only owed after a call that actually reached VirusTotal. When the
// worker answers from its edge/D1 cache (X-IE-Cache header, no quota spent),
// the next VT call in the queue goes straight away, so a re-run of a cached
// report isn't throttled for nothing. Anything that isn't a confirmed hit
// (errors, 429s, an old worker without the header) counts as a real call.
let _vtQueue = Promise.resolve();
let _vtNextRealAt = 0; // earliest time the next real VT call may be sent
const vtIsCacheHit = (res) => {
  if (!res) return false;
  if (typeof Response !== "undefined" && res instanceof Response) return /^HIT/i.test(res.headers.get("X-IE-Cache") || "");
  return typeof res === "object" && /^HIT/i.test(res.__ieCache || "");
};
const vtPaced = (fn) => {
  const run = _vtQueue.then(async () => {
    const wait = _vtNextRealAt - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    const sentAt = Date.now();
    let res;
    try {
      res = await fn();
      return res;
    } finally {
      if (!vtIsCacheHit(res)) _vtNextRealAt = sentAt + 6000 + Math.random() * 4000; // 6-10s, randomized
    }
  });
  // A hung request must not stall every VT call behind it: the queue moves on
  // after 30s even if this one is still pending (it still counts as real).
  let settled = false;
  run.then(() => { settled = true; }, () => { settled = true; });
  _vtQueue = Promise.race([
    run.catch(() => {}),
    new Promise((r) => {
      const t = setTimeout(() => {
        if (!settled) _vtNextRealAt = Math.max(_vtNextRealAt, Date.now() + 6000);
        r();
      }, 30000);
      run.then(() => clearTimeout(t), () => clearTimeout(t));
    }),
  ]);
  return run;
};

// Anonymous per-browser session id for usage analytics. Generated once,
// persisted in localStorage. No PII — just a random string so the dashboard
// can group activity by browser. Cleared if the user clears site data.
const getSessionId = () => {
  try {
    let sid = localStorage.getItem("intel-session-id");
    if (!sid) {
      sid = "s-" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
      localStorage.setItem("intel-session-id", sid);
    }
    return sid;
  } catch { return "s-nostorage"; }
};
const SESSION_ID = getSessionId();
// NOTE: analytics are logged entirely server-side (in worker.js), piggybacked
// onto the /fetch, /parse, and /enrich requests the app already makes for
// functional reasons — SESSION_ID is attached to those, but there is no
// dedicated client-initiated logging call. Invisible to browser DevTools.
const APP_VERSION = "v171";

// ============================================================
//  IOC Whitelist — exact-match auto-removal from parsed results
// ============================================================
// IANA IPv4 Special-Purpose Address Registry (RFC 6890) — every block that's
// never globally routable: private-use, loopback, link-local, CGNAT,
// documentation/test-net, benchmarking, 6to4 relay, multicast, and the
// 240.0.0.0/4 reserved block (which also covers 255.255.255.255 broadcast).
const isPrivateIP = (ip) => {
  const m = String(ip).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b, c] = m.slice(1).map(Number);
  if (a === 0) return true;                          // 0.0.0.0/8 — "this network"
  if (a === 10) return true;                          // 10.0.0.0/8 — private-use
  if (a === 100 && b >= 64 && b <= 127) return true;   // 100.64.0.0/10 — CGNAT shared space
  if (a === 127) return true;                          // 127.0.0.0/8 — loopback
  if (a === 169 && b === 254) return true;             // 169.254.0.0/16 — link-local
  if (a === 172 && b >= 16 && b <= 31) return true;     // 172.16.0.0/12 — private-use
  if (a === 192 && b === 0 && c === 0) return true;     // 192.0.0.0/24 — IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true;     // 192.0.2.0/24 — documentation (TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return true;   // 192.88.99.0/24 — 6to4 relay anycast
  if (a === 192 && b === 168) return true;              // 192.168.0.0/16 — private-use
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 — benchmarking
  if (a === 198 && b === 51 && c === 100) return true;  // 198.51.100.0/24 — documentation (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true;   // 203.0.113.0/24 — documentation (TEST-NET-3)
  if (a >= 224) return true;                            // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
  return false;
};
// Expands a compressed IPv6 address ("::") into its 8 canonical 16-bit
// groups (as numbers). Handles an embedded IPv4 tail (e.g. ::ffff:1.2.3.4)
// and a zone index (%eth0). Returns null if the input isn't a plausible
// IPv6 address, so callers can safely treat that as "not IPv6".
const expandIPv6 = (ip) => {
  let addr = String(ip).trim().replace(/%.*$/, "").replace(/^\[|\]$/g, "");
  if (!addr.includes(":")) return null;
  const ipv4Tail = addr.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (ipv4Tail) {
    const parts = ipv4Tail[1].split(".").map(Number);
    if (parts.some((p) => Number.isNaN(p) || p > 255)) return null;
    const hex1 = ((parts[0] << 8) | parts[1]).toString(16);
    const hex2 = ((parts[2] << 8) | parts[3]).toString(16);
    addr = addr.slice(0, addr.length - ipv4Tail[1].length) + hex1 + ":" + hex2;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  let groups;
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 0) return null;
    groups = [...head, ...Array(missing).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
};
// IANA IPv6 Special-Purpose Address Registry (RFC 6890/8190) — unspecified,
// loopback, the deprecated ::/96 "IPv4-compatible" block (never publicly
// routed — this is what catches an address like "::1201"), IPv4-mapped,
// NAT64, discard-only, documentation, 6to4, unique-local, link-local, and
// multicast.
const isReservedIPv6 = (ip) => {
  const g = expandIPv6(ip);
  if (!g) return false;
  const [g0, g1, g2, g3, g4, g5] = g;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true; // ::/96 (covers :: and ::1 too)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true; // ::ffff:0:0/96 — IPv4-mapped
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true; // 64:ff9b::/96 — NAT64
  if (g0 === 0x100 && g1 === 0 && g2 === 0 && g3 === 0) return true; // 100::/64 — discard-only
  if (g0 === 0x2001 && g1 === 0xdb8) return true; // 2001:db8::/32 — documentation
  if (g0 === 0x2002) return true; // 2002::/16 — 6to4
  if (g0 >= 0xfc00 && g0 <= 0xfdff) return true; // fc00::/7 — unique-local
  if (g0 >= 0xfe80 && g0 <= 0xfebf) return true; // fe80::/10 — link-local
  if (g0 >= 0xff00 && g0 <= 0xffff) return true; // ff00::/8 — multicast
  return false;
};
// Used to strip sandbox-artifact addresses (a detonation VM's own NIC, its
// gateway, etc.) out of upstream "contacted infrastructure" lists before they
// ever reach a card or the graph, and to keep non-routable addresses out of
// parsing entirely. Those addresses aren't attacker infra.
const isPrivateOrReservedIP = (ip) => {
  const v = String(ip).toLowerCase();
  if (isPrivateIP(v)) return true;
  return isReservedIPv6(v);
};
// Same ranges as isPrivateIP/isReservedIPv6, but names WHICH special-purpose
// category matched instead of a plain boolean — lets the card show "Link-Local"
// vs "Loopback" vs "Reserved" etc. rather than one generic label. Returns null
// for an ordinary routable address.
const classifyIPPurpose = (ip) => {
  const v4 = String(ip).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b, c] = v4.slice(1).map(Number);
    if (a === 0) return "Unspecified";
    if (a === 127) return "Loopback";
    if (a === 169 && b === 254) return "Link-Local";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "Private-Use";
    if (a === 100 && b >= 64 && b <= 127) return "Shared Address Space (CGNAT)";
    if (a === 192 && b === 0 && c === 0) return "IETF Protocol Assignment";
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return "Documentation";
    if (a === 192 && b === 88 && c === 99) return "6to4 Relay Anycast";
    if (a === 198 && (b === 18 || b === 19)) return "Benchmarking";
    if (a >= 224 && a <= 239) return "Multicast";
    if (a >= 240) return "Reserved";
    return null;
  }
  const g = expandIPv6(ip);
  if (!g) return null;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    if (g6 === 0 && g7 === 0) return "Unspecified";
    if (g6 === 0 && g7 === 1) return "Loopback";
    return "Reserved (deprecated IPv4-compatible)";
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return "IPv4-Mapped";
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return "NAT64";
  if (g0 === 0x100 && g1 === 0 && g2 === 0 && g3 === 0) return "Discard-Only";
  if (g0 === 0x2001 && g1 === 0xdb8) return "Documentation";
  if (g0 === 0x2002) return "6to4";
  if (g0 >= 0xfc00 && g0 <= 0xfdff) return "Unique-Local (Private-Use)";
  if (g0 >= 0xfe80 && g0 <= 0xfebf) return "Link-Local";
  if (g0 >= 0xff00 && g0 <= 0xffff) return "Multicast";
  return null;
};
// DOMAIN whitelist — github.com IS filtered here (bare github.com domain is noise)
// Bare apex domains only (exact match) — NOT suffixes. workers.dev/pages.dev/
// supabase.co are multi-tenant hosting platforms where anyone can register a
// free subdomain, a well-known phishing/C2 pattern (e.g. paypal-verify.pages.dev),
// so only the platform's own apex is whitelisted here, same treatment as
// github.io above — a malicious *.pages.dev subdomain is still a real IOC.
const WL_DOMAINS = new Set(["github.com","www.github.com","github.io","localhost","example.com","www.example.com","kaspersky.com","www.kaspersky.com","fbi.gov","www.fbi.gov","mitre.org","attack.mitre.org","www.mitre.org","gmail.com","www.gmail.com","trendmicro.com","www.trendmicro.com","zscloud.net","admin.zscloud.net","workers.dev","pages.dev","supabase.co"]);
// Wildcard suffix whitelist — any subdomain of these roots is whitelisted.
const WL_SUFFIXES = [
  "microsoft.com","microsoftonline.com","office.com","office365.com",
  "azure.com","azureedge.net","azurewebsites.net","windows.net",
  "sharepoint.com","live.com","bing.com","msn.com","outlook.com",
  "skype.com","xbox.com","visualstudio.com","nuget.org",
];
// URL whitelist — github.com is intentionally NOT here: full GitHub URLs are
// often real IOCs (payload hosting, raw.githubusercontent staging) and must
// survive into the URL card. Only the bare DOMAIN entry gets filtered.
const WL_URL_HOSTS = new Set(["localhost","example.com","www.example.com","kaspersky.com","www.kaspersky.com","fbi.gov","www.fbi.gov","mitre.org","attack.mitre.org","www.mitre.org"]);
// Domain suffixes to filter (any domain ending in these gets removed)
const WL_DOMAIN_SUFFIXES = [
  ".mitre.org",
  // Microsoft owned-and-operated domains only — NOT tenant-hostable ones.
  // Excluded: .azure.com, .azureedge.net, .azurewebsites.net, .windows.net,
  // .sharepoint.com — attackers can create subdomains on those (C2, phishing,
  // malware hosting) so they must never be auto-whitelisted.
  ".microsoft.com",".microsoftonline.com",".office.com",".office365.com",
  ".live.com",".bing.com",".msn.com",".outlook.com",
  ".skype.com",".xbox.com",".visualstudio.com",".nuget.org",
];
const WL_EMAIL_SUFFIXES = ["@kaspersky.com"];

// ============================================================
//  Reference URL detection — known security vendor, research,
//  news, sandbox, and CERT domains. URLs matching these hosts
//  are pulled from the IOC URL card into a separate References
//  box (no hunt queries, no enrichment — just citations).
// ============================================================
const REF_DOMAINS = new Set([
  // Threat intel vendors
  "securelist.com","kaspersky.com","mandiant.com","cloud.google.com",
  "unit42.paloaltonetworks.com","paloaltonetworks.com",
  "crowdstrike.com","www.crowdstrike.com",
  "microsoft.com","techcommunity.microsoft.com","learn.microsoft.com",
  "trendmicro.com","www.trendmicro.com",
  "symantec-enterprise-blogs.security.com","symantec.com","broadcom.com",
  "trellix.com","fireeye.com",
  "sentinelone.com","www.sentinelone.com","sentinelone.com",
  "sophos.com","news.sophos.com",
  "fortinet.com","fortiguard.com","www.fortinet.com",
  "checkpoint.com","research.checkpoint.com",
  "zscaler.com","www.zscaler.com",
  "proofpoint.com","www.proofpoint.com",
  "recordedfuture.com","www.recordedfuture.com",
  "elastic.co","www.elastic.co",
  "splunk.com","www.splunk.com",
  "cybereason.com","www.cybereason.com",
  "securonix.com","www.securonix.com",
  "malwarebytes.com","www.malwarebytes.com",
  "avast.com","decoded.avast.io",
  "eset.com","www.eset.com","welivesecurity.com",
  "bitdefender.com","www.bitdefender.com",
  "mcafee.com","www.mcafee.com",
  "volexity.com","www.volexity.com",
  "huntress.com","www.huntress.com",
  "deepinstinct.com","www.deepinstinct.com",
  "group-ib.com","www.group-ib.com",
  "team-cymru.com","www.team-cymru.com",
  "intezer.com","www.intezer.com",
  "blackberry.com","blogs.blackberry.com",
  "cisco.com","blog.talosintelligence.com","talosintelligence.com",
  "akamai.com","www.akamai.com",
  // Sandboxes & analysis platforms
  "virustotal.com","www.virustotal.com",
  "hybrid-analysis.com","www.hybrid-analysis.com",
  "any.run","app.any.run",
  "joesandbox.com","www.joesandbox.com",
  "tria.ge",
  "urlscan.io",
  "shodan.io","www.shodan.io",
  "censys.io","search.censys.io",
  "opentip.kaspersky.com",
  "bazaar.abuse.ch","threatfox.abuse.ch","urlhaus.abuse.ch",
  "otx.alienvault.com",
  "app.validin.com",
  // CERTs & government
  "cisa.gov","www.cisa.gov","us-cert.gov","cert.org","www.cert.org",
  "nist.gov","nvd.nist.gov","www.nist.gov",
  "ic3.gov","www.ic3.gov",
  "ncsc.gov.uk","www.ncsc.gov.uk",
  "cyber.gov.au","www.cyber.gov.au",
  "bsi.bund.de","www.bsi.bund.de",
  "cert.ssi.gouv.fr",
  // Security news & blogs
  "bleepingcomputer.com","www.bleepingcomputer.com",
  "thehackernews.com","www.thehackernews.com",
  "darkreading.com","www.darkreading.com",
  "securityweek.com","www.securityweek.com",
  "threatpost.com","www.threatpost.com",
  "therecord.media","www.therecord.media",
  "krebsonsecurity.com",
  "infosecurity-magazine.com","www.infosecurity-magazine.com",
  "csoonline.com","www.csoonline.com",
  "scmagazine.com","www.scmagazine.com",
  "sekoia.io","blog.sekoia.io",
  "duo.com","www.duo.com",
  "godaddy.com","www.godaddy.com",
  "forbes.com","www.forbes.com",
  "helpnetsecurity.com","www.helpnetsecurity.com",
  "datadoghq.com","securitylabs.datadoghq.com",
  // Research & code (NOT raw.githubusercontent.com — that's payload staging)
  // github.com intentionally NOT here — malware repos are hosted on github.com
  "medium.com","www.medium.com",
  "arxiv.org","www.arxiv.org",
  "researchgate.net","www.researchgate.net",
  "docs.google.com","drive.google.com",
  // Social media (researcher posts used as references)
  "twitter.com","x.com","www.x.com",
  "linkedin.com","www.linkedin.com",
  // Misc
  "wikipedia.org","en.wikipedia.org",
  "web.archive.org","archive.org",
]);

// CDN / analytics / benign infrastructure hosts. A page contacting these is
// normal web behavior, not threat infrastructure — so they're filtered out of
// urlscan's contacted-IPs/domains before those become graph nodes, to avoid
// cluttering the graph with fonts.googleapis.com and similar noise.
const BENIGN_INFRA_SUFFIXES = new Set([
  "googleapis.com","gstatic.com","google.com","google-analytics.com",
  "googletagmanager.com","googlesyndication.com","googleadservices.com",
  "doubleclick.net","gomngr.com","recaptcha.net",
  "cloudflare.com","cloudflareinsights.com","cloudflare.net","cdnjs.cloudflare.com",
  "cloudfront.net","amazonaws.com","akamai.net","akamaiedge.net","akamaihd.net",
  "fastly.net","fastlylb.net","jsdelivr.net","unpkg.com","bootstrapcdn.com",
  "fontawesome.com","typekit.net","use.fontawesome.com",
  "facebook.com","facebook.net","fbcdn.net","connect.facebook.net",
  "twitter.com","x.com","t.co","twimg.com",
  "linkedin.com","licdn.com","instagram.com","cdninstagram.com",
  "youtube.com","ytimg.com","youtu.be","vimeo.com",
  "gravatar.com","wp.com","wordpress.org","w.org","gmpg.org",
  "jquery.com","code.jquery.com","polyfill.io",
  "cookiebot.com","onetrust.com","cookielaw.org","hotjar.com","hotjar.io",
  "segment.com","segment.io","mixpanel.com","amplitude.com","newrelic.com",
  "bing.com","microsoft.com","msn.com","live.com","office.com","office365.com",
  "windows.net","azureedge.net","azure.com","msftauth.net","msauth.net",
  "apple.com","icloud.com","mzstatic.com","cdn-apple.com",
  "adobe.com","typekit.com","demdex.net","omtrdc.net","2o7.net",
  "sentry.io","sentry-cdn.com","bugsnag.com","datadoghq.com","cloudflare-dns.com",
  "gtld-servers.net","root-servers.net","nstld.com",
]);
// True if a host is benign CDN/analytics infrastructure (exact or subdomain match)
const isBenignInfra = (host) => {
  if (!host) return false;
  const h = String(host).toLowerCase().replace(/\.$/, "");
  if (BENIGN_INFRA_SUFFIXES.has(h)) return true;
  const parts = h.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    if (BENIGN_INFRA_SUFFIXES.has(parts.slice(i).join("."))) return true;
  }
  return false;
};
// Check if a URL host is a known reference domain
const isRefUrl = (urlStr) => {
  try {
    const host = new URL(urlStr.includes("://") ? urlStr : "https://" + urlStr).hostname.toLowerCase();
    if (REF_DOMAINS.has(host)) return true;
    // Also match subdomains: e.g. "blogs.blackberry.com" matches "blackberry.com"
    const parts = host.split(".");
    for (let i = 1; i < parts.length - 1; i++) {
      if (REF_DOMAINS.has(parts.slice(i).join("."))) return true;
    }
    return false;
  } catch { return false; }
};
// Split URL array into { iocs, refs }
const splitUrlRefs = (urls) => {
  const iocs = [], refs = [];
  (urls || []).forEach((u) => {
    // raw.githubusercontent.com is payload staging — always an IOC
    try {
      const host = new URL(u.includes("://") ? u : "https://" + u).hostname.toLowerCase();
      if (host === "raw.githubusercontent.com") { iocs.push(u); return; }
    } catch { /* fall through */ }
    if (isRefUrl(u)) refs.push(u);
    else iocs.push(u);
  });
  return { iocs, refs };
};
const WL_FILES = new Set([
  "cmd.exe","powershell.exe","pwsh.exe","mshta.exe","certutil.exe","regsvr32.exe",
  "rundll32.exe","wscript.exe","cscript.exe","msiexec.exe","bitsadmin.exe",
  "schtasks.exe","wmic.exe","net.exe","net1.exe","netsh.exe","sc.exe","reg.exe",
  "attrib.exe","bcdedit.exe","vssadmin.exe","explorer.exe","conhost.exe",
  "svchost.exe","services.exe","lsass.exe","csrss.exe","smss.exe","winlogon.exe",
  "wininit.exe","dllhost.exe","taskhostw.exe","taskhost.exe","control.exe",
  "cmstp.exe","forfiles.exe","msbuild.exe","installutil.exe","hh.exe","bash.exe",
  "wsl.exe","nslookup.exe","ipconfig.exe","systeminfo.exe","whoami.exe",
  "hostname.exe","findstr.exe","xcopy.exe","robocopy.exe","expand.exe",
  "extrac32.exe","nltest.exe","gpresult.exe","ping.exe","tracert.exe","ftp.exe",
  "curl.exe","certreq.exe","msdt.exe","odbcconf.exe","esentutl.exe","pcalua.exe",
  "eventvwr.exe","mmc.exe","regedit.exe","tasklist.exe","taskkill.exe",
  "\\","/"
]);
const applyWhitelist = (data) => {
  const out = {};
  Object.entries(data).forEach(([cat, arr]) => {
    let filtered = arr;
    if (cat === "IPV4") filtered = arr.filter(v => !isPrivateIP(v));
    else if (cat === "IPV6") filtered = arr.filter(v => !isReservedIPv6(v));
    else if (cat === "DOMAIN") filtered = arr.filter(v => {
      const vl = v.toLowerCase();
      if (WL_DOMAINS.has(vl)) return false;
      if (WL_DOMAIN_SUFFIXES.some(sfx => vl === sfx.slice(1) || vl.endsWith(sfx))) return false;
      return true;
    });
    else if (cat === "URL") filtered = arr.filter(v => {
      try {
        const host = new URL(v.includes("://") ? v : "http://" + v).hostname.toLowerCase();
        if (WL_URL_HOSTS.has(host)) return false;
        if (WL_DOMAIN_SUFFIXES.some(sfx => host === sfx.slice(1) || host.endsWith(sfx))) return false;
      } catch { /* keep on parse failure */ }
      return true;
    });
    else if (cat === "EMAIL") filtered = arr.filter(v => {
      const vl = v.toLowerCase();
      return !WL_EMAIL_SUFFIXES.some(sfx => vl.endsWith(sfx));
    });
    else if (cat === "FILE_NAME") filtered = arr.filter(v => !WL_FILES.has(v.toLowerCase()));
    else if (cat === "FILE_PATH") filtered = arr.filter(v => {
      const vl = v.trim();
      if (vl.length < 4) return false;
      if (vl === "\\" || vl === "/" || vl === "\\\\") return false;
      // Reject HTTP protocol fragments
      if (/HTTP\/[\d.]/i.test(vl)) return false;
      if (/\\r\\n|\r\n/.test(vl)) return false;
      // Reject base64-like content (mostly consecutive base64 chars, no realistic path separators)
      // Base64 is 60+ chars of [A-Za-z0-9+/=] with high entropy
      if (vl.length > 40 && /^[A-Za-z0-9+/=_-]+$/.test(vl)) return false;
      // Reject strings with high base64 density (>70% base64-safe chars in long strings without normal path separators)
      if (vl.length > 30 && !vl.includes("\\") && !vl.includes(":\\") && !/\.\w{1,5}$/.test(vl)) return false;
      // Reject web URI paths (contain URI-typical characters like ?, &, =, %)
      if (/[?&=%#]/.test(vl) && !/^[A-Za-z]:\\/.test(vl) && !vl.startsWith("\\\\")) return false;
      // Reject strings that look like URL paths (start with / and contain URL-like patterns)
      if (/^\/[^/]*\/[^/]*\/.*[?&=]/.test(vl)) return false;
      return true;
    });
    if (filtered.length) out[cat] = filtered;
  });
  return out;
};

// Country code (ISO alpha-2) → flag emoji, e.g. "RU" → 🇷🇺
const countryFlag = (cc) => {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "";
  return String.fromCodePoint(...[...cc.toUpperCase()].map((ch) => 0x1f1e6 + ch.charCodeAt(0) - 65));
};

// Apply whitelist AND split reference URLs out of the URL category.
// Returns { data, refs } where refs is an array of reference URL strings.
const applyWhitelistAndRefs = (data) => {
  const cleaned = applyWhitelist(data);
  if (!cleaned.URL || !cleaned.URL.length) return { data: cleaned, refs: [] };
  const { iocs, refs } = splitUrlRefs(cleaned.URL);
  if (iocs.length) cleaned.URL = iocs;
  else delete cleaned.URL;
  return { data: cleaned, refs };
};

// Human-readable age: "3 Hours Ago", "28 Days Ago", "1.2 Years Ago"
const timeAgo = (dateStr) => {
  if (!dateStr) return "";
  const d = new Date(dateStr);
  if (isNaN(d)) return "";
  const now = Date.now();
  const diffMs = now - d.getTime();
  if (diffMs < 0) return "In The Future";
  const hours = Math.floor(diffMs / 3600000);
  if (hours < 1) return "< 1 Hour Ago";
  if (hours < 24) return `${hours} Hour${hours !== 1 ? "s" : ""} Ago`;
  const days = Math.floor(diffMs / 86400000);
  if (days < 365) return `${days} Day${days !== 1 ? "s" : ""} Ago`;
  const years = (diffMs / (365.25 * 86400000)).toFixed(1);
  return `${years} Year${parseFloat(years) !== 1 ? "s" : ""} Ago`;
};

// Format date as dd-mm-yyyy
const fmtDate = (dateStr) => {
  if (!dateStr) return "";
  const d = new Date(dateStr);
  if (isNaN(d)) return dateStr;
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const yyyy = d.getUTCFullYear();
  return `${dd}-${mm}-${yyyy}`;
};

// Combined: "28 Days Ago (20-04-2026)"
const timeAgoFmt = (dateStr) => {
  if (!dateStr) return "";
  const ago = timeAgo(dateStr);
  const dt = fmtDate(dateStr);
  return ago && dt ? `${ago} (${dt})` : ago || dt;
};

// Calculate approximate creation date from age in days
const dateFromAgeDays = (ageDays, refDateStr) => {
  if (ageDays == null || ageDays < 0) return null;
  const ref = refDateStr ? new Date(refDateStr) : new Date();
  ref.setDate(ref.getDate() - ageDays);
  return ref.toISOString().split("T")[0];
};

// Smart age: "18 Hours", "28 Days", "5 Months", "1.2 Years"
const smartAge = (days) => {
  if (days == null) return "";
  if (days < 1) {
    const hours = Math.max(1, Math.round(days * 24));
    return `${hours} Hour${hours !== 1 ? "s" : ""}`;
  }
  if (days < 60) { const d = Math.floor(days); return `${d} Day${d !== 1 ? "s" : ""}`; }
  if (days < 365) {
    const months = Math.round(days / 30.44);
    return `${months} Month${months !== 1 ? "s" : ""}`;
  }
  const years = (days / 365.25).toFixed(1);
  return `${years} Year${parseFloat(years) !== 1 ? "s" : ""}`;
};

// Dynamic favicon: sets a cyber-shield SVG as the browser tab icon
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#00e5ff"/><stop offset="100%" stop-color="#00ff9c"/></linearGradient></defs><path d="M32 4L8 16v16c0 14.4 10.3 27.8 24 31.6C45.7 59.8 56 46.4 56 32V16L32 4z" fill="none" stroke="url(#g)" stroke-width="4"/><path d="M32 14L16 22v10c0 9.6 6.9 18.5 16 21 9.1-2.5 16-11.4 16-21V22L32 14z" fill="url(#g)" opacity="0.15"/><path d="M28 32l-4-4 2.8-2.8L28 26.4l5.2-5.2L36 24l-8 8z" fill="url(#g)" transform="translate(2,2) scale(1.1)"/></svg>`;
const setFavicon = () => {
  const existing = document.querySelector('link[rel="icon"]');
  if (existing) existing.remove();
  const link = document.createElement("link");
  link.rel = "icon";
  link.type = "image/svg+xml";
  link.href = "data:image/svg+xml," + encodeURIComponent(FAVICON_SVG);
  document.head.appendChild(link);
  // Blast animation keyframe for hash consolidation
  if (!document.getElementById("hash-blast-style")) {
    const s = document.createElement("style");
    s.id = "hash-blast-style";
    s.textContent = `@keyframes hashBlast {
      0%   { box-shadow: 0 0 0 0 rgba(124,156,255,0.8), 0 0 0 0 rgba(124,156,255,0.4); background: rgba(124,156,255,0.18); }
      40%  { box-shadow: 0 0 0 6px rgba(124,156,255,0.4), 0 0 28px rgba(124,156,255,0.3); background: rgba(124,156,255,0.10); }
      100% { box-shadow: 0 0 0 14px rgba(124,156,255,0), 0 0 0 rgba(124,156,255,0); background: transparent; }
    }
    @keyframes hashFlash {
      0%   { opacity: 0; transform: translate(-50%,-80%) scale(0.8); }
      15%  { opacity: 1; transform: translate(-50%,-80%) scale(1.05); }
      70%  { opacity: 1; transform: translate(-50%,-80%) scale(1); }
      100% { opacity: 0; transform: translate(-50%,-90%) scale(0.95); }
    }
    @keyframes toastSlide {
      0%   { opacity: 0; transform: translateY(-20px) scale(0.9); }
      10%  { opacity: 1; transform: translateY(0) scale(1.02); }
      15%  { opacity: 1; transform: translateY(0) scale(1); }
      85%  { opacity: 1; transform: translateY(0) scale(1); }
      100% { opacity: 0; transform: translateY(-20px) scale(0.95); }
    }`;
    document.head.appendChild(s);
  }
};

// ============================================================
//  RDAP bootstrap — IANA publishes the authoritative TLD → RDAP
//  server map. Cached for the session so we only fetch it once.
//  Without this, ccTLDs like .me/.io/.xyz hit servers that don't
//  own them and return 404, which we'd wrongly read as "deleted".
// ============================================================
let rdapMapPromise = null;

// Registry-operator RDAP bases for TLDs absent from IANA's bootstrap.
// Routing by *operator* rather than per-TLD hostname covers a long tail in
// one shot (Identity Digital alone is the backend for dozens of ccTLDs).
// Always probed as NON-authoritative: a 404 here never implies deletion.
const RDAP_OPERATOR = {
  // Identity Digital (formerly Afilias / Donuts) — registry backend
  me: "https://rdap.identitydigital.services/rdap",
  io: "https://rdap.identitydigital.services/rdap",
  sh: "https://rdap.identitydigital.services/rdap",
  ac: "https://rdap.identitydigital.services/rdap",
  mn: "https://rdap.identitydigital.services/rdap",
  bz: "https://rdap.identitydigital.services/rdap",
  lc: "https://rdap.identitydigital.services/rdap",
  vc: "https://rdap.identitydigital.services/rdap",
  ag: "https://rdap.identitydigital.services/rdap",
  gi: "https://rdap.identitydigital.services/rdap",
  // CentralNic
  la: "https://rdap.centralnic.com/la",
  pw: "https://rdap.centralnic.com/pw",
  // Channel Islands
  gg: "https://rdap.channelisles.net",
  je: "https://rdap.channelisles.net",
};
const loadRdapMap = () => {
  if (rdapMapPromise) return rdapMapPromise;
  rdapMapPromise = fetch("https://data.iana.org/rdap/dns.json")
    .then((r) => (r.ok ? r.json() : null))
    .then((j) => {
      if (!j || !Array.isArray(j.services)) return null;
      const map = new Map();
      // services: [[["tld1","tld2"], ["https://rdap.example/"]], ...]
      j.services.forEach(([tlds, urls]) => {
        if (!Array.isArray(tlds) || !Array.isArray(urls) || !urls.length) return;
        tlds.forEach((t) => map.set(String(t).toLowerCase(), urls[0].replace(/\/+$/, "")));
      });
      return map;
    })
    .catch(() => { rdapMapPromise = null; return null; });
  return rdapMapPromise;
};

// Returns { url, authoritative } — authoritative means IANA confirmed
// this server owns the TLD, so a 404 from it is trustworthy.
const rdapServerFor = async (domain) => {
  const tld = String(domain).split(".").pop().toLowerCase();
  const map = await loadRdapMap();
  if (map && map.has(tld)) return { url: `${map.get(tld)}/domain/${encodeURIComponent(domain)}`, authoritative: true };
  return null;
};

// ============================================================
//  Domain contacts (RDAP entities / WhoisJSON) — "Registration" card section
//  Most registrant fields are GDPR-redacted; only real values are kept and
//  privacy-proxy services are named rather than shown as if they were people.
// ============================================================
const CONTACT_REDACTED_RE = /redacted|withheld|privacy|not disclosed|data protected|statutory masking|gdpr|non[- ]?public|please query|select request email|contact the registrar|see (?:the )?registrar|identity protect|^\s*n\/?a\s*$|^\s*none\s*$|^\s*-+\s*$|^\s*not available\s*$|^\s*unknown\s*$/i;
const PRIVACY_PROXY_LIST = [
  [/whoisguard|withheld for privacy/i, "Withheld for Privacy / WhoisGuard"],
  [/domains? ?by ?proxy|domainsbyproxy/i, "Domains By Proxy"],
  [/contact privacy inc/i, "Contact Privacy Inc."],
  [/privacyguardian|privacy guardian/i, "PrivacyGuardian"],
  [/perfect privacy/i, "Perfect Privacy"],
  [/privacy ?protect(?:ion)?(?:\.org)?/i, "PrivacyProtect"],
  [/whoisprivacy|whois privacy|private by design/i, "WHOIS Privacy Service"],
  [/identity protect|identity digital privacy/i, "Identity Protect"],
  [/redacted for privacy|privacy service|proxy service|anonymi[sz]ed/i, "Privacy-protected registration"],
];
const cleanContactValue = (v) => {
  if (v == null) return "";
  const s = String(Array.isArray(v) ? v.filter(Boolean).join(", ") : v).replace(/\s+/g, " ").trim();
  return s;
};
const isRealContactValue = (v) => !!v && !CONTACT_REDACTED_RE.test(v);
const detectPrivacyProxy = (text) => {
  for (const [re, label] of PRIVACY_PROXY_LIST) if (re.test(text)) return label;
  return null;
};
const normContactRole = (r) => {
  const x = String(r || "").toLowerCase();
  if (x.startsWith("admin")) return "admin";
  if (x.startsWith("tech")) return "tech";
  if (x === "registrant" || x === "owner") return "registrant";
  if (x === "registrar") return "registrar";
  if (x === "abuse") return "abuse";
  if (x === "billing") return "billing";
  return null;
};
// Builds the shared contact shape; returns null if nothing real was found.
const buildDomainContacts = ({ contacts, registrar, nameservers, dnssec, privacyHint, source }) => {
  const out = [];
  let proxy = privacyHint || null;
  let redacted = false;
  const seen = new Set();
  for (const c of contacts) {
    const role = c.role;
    const raw = [c.name, c.org, c.address, c.phone, c.email].map(cleanContactValue).join(" | ");
    const isAbuse = role === "abuse";
    if (!isAbuse) {
      const p = detectPrivacyProxy(raw);
      if (p) { proxy = proxy || p; redacted = true; continue; }
    }
    const f = {
      role,
      name: isRealContactValue(cleanContactValue(c.name)) ? cleanContactValue(c.name) : "",
      org: isRealContactValue(cleanContactValue(c.org)) ? cleanContactValue(c.org) : "",
      address: isRealContactValue(cleanContactValue(c.address)) ? cleanContactValue(c.address) : "",
      phone: isRealContactValue(cleanContactValue(c.phone)) ? cleanContactValue(c.phone).replace(/^tel:/i, "") : "",
      email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanContactValue(c.email)) && isRealContactValue(cleanContactValue(c.email)) ? cleanContactValue(c.email) : "",
    };
    if (!f.name && !f.org && !f.address && !f.phone && !f.email) { if (!isAbuse) redacted = true; continue; }
    const sig = `${role}|${f.name}|${f.org}|${f.address}|${f.phone}|${f.email}`;
    if (seen.has(sig)) continue;
    seen.add(sig);
    out.push(f);
  }
  const ns = (nameservers || []).map((n) => String(n || "").toLowerCase().replace(/\.$/, "")).filter(Boolean);
  const reg = registrar && (registrar.name || registrar.ianaId) ? registrar : null;
  if (!out.length && !reg && !ns.length && !proxy) return null;
  return { contacts: out, registrar: reg, nameservers: [...new Set(ns)].slice(0, 8), dnssec: dnssec ?? null, proxy, redacted, source };
};
// Parses an RDAP domain response (RFC 7483): entities[] with vCard arrays.
const parseRdapContacts = (rj) => {
  if (!rj || typeof rj !== "object") return null;
  const contacts = [];
  let registrar = null;
  const vcardOf = (e) => {
    const props = Array.isArray(e.vcardArray?.[1]) ? e.vcardArray[1] : [];
    const get = (k) => props.find((p) => p[0] === k);
    const adr = get("adr");
    let address = "";
    if (adr) {
      const v = adr[3];
      if (Array.isArray(v)) address = v.slice(2).map((x) => (Array.isArray(x) ? x.join(" ") : x)).filter(Boolean).join(", ");
      else if (typeof v === "string") address = v;
      if (!address && adr[1]?.label) address = String(adr[1].label).replace(/\n+/g, ", ");
    }
    return {
      name: get("fn")?.[3] || "",
      org: Array.isArray(get("org")?.[3]) ? get("org")[3].join(", ") : (get("org")?.[3] || ""),
      address,
      phone: props.filter((p) => p[0] === "tel").map((p) => p[3]).find((t) => /^tel:|^\+?\d/.test(String(t))) || "",
      email: get("email")?.[3] || "",
    };
  };
  const walk = (e) => {
    const roles = (e.roles || []).map(normContactRole).filter(Boolean);
    const vc = vcardOf(e);
    for (const role of roles) {
      if (role === "registrar") {
        const iana = (e.publicIds || []).find((p) => /iana/i.test(p.type || ""));
        registrar = { name: vc.name || vc.org || "", ianaId: iana?.identifier || "", url: (e.links || []).find((l) => l.rel === "about" || l.rel === "self")?.href || "" };
      } else {
        contacts.push({ role, ...vc });
      }
    }
    (e.entities || []).forEach(walk);
  };
  (rj.entities || []).forEach(walk);
  const nameservers = (rj.nameservers || []).map((n) => n.ldhName).filter(Boolean);
  const dnssec = typeof rj.secureDNS?.delegationSigned === "boolean" ? rj.secureDNS.delegationSigned : null;
  const remarks = (rj.remarks || []).map((r) => `${r.title || ""} ${(r.description || []).join(" ")}`).join(" ");
  return buildDomainContacts({ contacts, registrar, nameservers, dnssec, privacyHint: /redacted|privacy/i.test(remarks) ? detectPrivacyProxy(remarks) : null, source: "rdap" });
};
// Parses WhoisJSON (flat registrant/admin/tech objects or contacts.{owner,admin,tech} arrays).
// The worker's port-43 WHOIS lookup (whois43) returns the same shape.
const parseWhoisJsonContacts = (wj, source = "whoisjson") => {
  if (!wj || typeof wj !== "object") return null;
  const shape = (o) => o && typeof o === "object" ? {
    name: o.name || "", org: o.organization || o.org || "",
    address: [o.street, o.city, o.state, o.zipcode || o.postal_code, o.country].filter(Boolean).join(", "),
    phone: o.telephone || o.phone || "", email: o.email || "",
  } : null;
  const contacts = [];
  const pushAll = (role, v) => (Array.isArray(v) ? v : v ? [v] : []).forEach((o) => { const s = shape(o); if (s) contacts.push({ role, ...s }); });
  const c = wj.contacts || {};
  pushAll("registrant", c.owner || c.registrant || wj.registrant);
  pushAll("admin", c.admin || wj.admin);
  pushAll("tech", c.tech || wj.tech);
  const rg = wj.registrar && typeof wj.registrar === "object" ? wj.registrar : null;
  const registrar = rg ? { name: rg.name || "", ianaId: rg.id || "", url: rg.url || "" } : null;
  if (rg && (rg.email || rg.phone)) contacts.push({ role: "abuse", name: "", org: "", address: "", phone: rg.phone || "", email: rg.email || "" });
  const nameservers = Array.isArray(wj.nameserver) ? wj.nameserver : Array.isArray(wj.nameservers) ? wj.nameservers : [];
  return buildDomainContacts({ contacts, registrar, nameservers, dnssec: null, privacyHint: null, source });
};

// ============================================================
//  Intel-audit helpers — parsers for response sections that used to be
//  discarded, plus fidelity-ranked merging so a fact that several engines
//  report (file name, size, signer, ASN, hostnames, ATT&CK ids…) is shown
//  ONCE, from the most authoritative source.
// ============================================================
const uniqCI = (arr) => {
  const seen = new Set(); const out = [];
  for (const v of arr || []) {
    const s = String(v ?? "").trim();
    if (!s) continue;
    const k = s.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k); out.push(s);
  }
  return out;
};
const famKey = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
// "2026-09-01 00:00:00" / ISO / epoch seconds → "2026-09-01"
const isoDay = (v) => {
  if (v == null || v === "") return null;
  if (typeof v === "number") { const d = new Date(v < 1e12 ? v * 1000 : v); return isNaN(d) ? null : d.toISOString().split("T")[0]; }
  const s = String(v);
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
  const d = new Date(s);
  return isNaN(d) ? null : d.toISOString().split("T")[0];
};
const fmtBytes = (n) => {
  if (typeof n !== "number" || !isFinite(n) || n < 0) return null;
  return n >= 1048576 ? `${(n / 1048576).toFixed(1)}MB` : `${Math.max(1, Math.round(n / 1024))}KB`;
};
const hostOfUrl = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return String(u || "").slice(0, 40); } };

// OTX general response → per-pulse report detail + aggregated actors/families/industries.
const parseOtxPulseDetail = (j) => {
  const pulses = Array.isArray(j?.pulse_info?.pulses) ? j.pulse_info.pulses : [];
  const nm = (x) => (typeof x === "string" ? x : (x?.display_name || x?.name || x?.id || ""));
  const list = pulses.slice()
    .sort((a, b) => String(b.modified || b.created || "").localeCompare(String(a.modified || a.created || "")))
    .slice(0, 5)
    .map((p) => ({
      id: p.id || null,
      name: p.name || "",
      author: p.author_name || p.author?.username || null,
      created: isoDay(p.created),
      modified: isoDay(p.modified),
      adversary: p.adversary ? String(p.adversary) : null,
      families: uniqCI((Array.isArray(p.malware_families) ? p.malware_families : []).map(nm)).slice(0, 4),
      attack: uniqCI((Array.isArray(p.attack_ids) ? p.attack_ids : []).map((a) => (typeof a === "string" ? a : (a?.id || ""))).filter((x) => /^T\d{4}/i.test(x))).slice(0, 8),
      industries: uniqCI(Array.isArray(p.industries) ? p.industries : []).slice(0, 3),
      ref: (Array.isArray(p.references) ? p.references.find((r) => /^https?:\/\//i.test(r)) : null) || null,
    }))
    .filter((p) => p.name);
  const rel = j?.pulse_info?.related || {};
  const pick = (k) => uniqCI([
    ...(Array.isArray(rel.alienvault?.[k]) ? rel.alienvault[k] : []),
    ...(Array.isArray(rel.other?.[k]) ? rel.other[k] : []),
  ].map(nm));
  const adversaries = uniqCI([...pick("adversary"), ...list.map((p) => p.adversary)]).slice(0, 6);
  const families = uniqCI([...pick("malware_families"), ...list.flatMap((p) => p.families)]).slice(0, 8);
  const industries = uniqCI([...pick("industries"), ...list.flatMap((p) => p.industries)]).slice(0, 6);
  const validationDetail = (Array.isArray(j?.validation) ? j.validation : [])
    .map((v) => (typeof v === "string" ? { source: v, message: "" } : { source: v?.source || v?.name || "", message: v?.message || "" }))
    .filter((v) => v.source || v.message).slice(0, 3);
  const falsePositive = (Array.isArray(j?.false_positive) ? j.false_positive : [])
    .map((f) => (typeof f === "string" ? f : [f?.assessment, f?.assessment_date ? isoDay(f.assessment_date) : null].filter(Boolean).join(" · ")))
    .filter(Boolean).slice(0, 2);
  return { pulseList: list, related: { adversaries, families, industries }, validationDetail, falsePositive };
};

// VT domain / IP object → network-side extras (only fields not already stored).
const parseVtNetworkExtras = (vAttr) => {
  const out = {};
  const flagged = Object.values(vAttr.last_analysis_results && typeof vAttr.last_analysis_results === "object" ? vAttr.last_analysis_results : {})
    .filter((r) => r && (r.category === "malicious" || r.category === "suspicious"))
    .map((r) => ({ engine: r.engine_name || r.method || "", category: r.category, result: r.result || "" }))
    .filter((r) => r.engine);
  if (flagged.length) out.engineFlags = flagged.sort((a, b) => (a.category === b.category ? 0 : a.category === "malicious" ? -1 : 1)).slice(0, 12);
  const tv = vAttr.total_votes;
  if (tv && typeof tv === "object" && (tv.harmless || tv.malicious)) out.votes = { harmless: tv.harmless || 0, malicious: tv.malicious || 0 };
  if (typeof vAttr.registrar === "string" && vAttr.registrar) out.registrar = vAttr.registrar;
  if (vAttr.creation_date) out.creationDate = isoDay(vAttr.creation_date);
  if (Array.isArray(vAttr.tags) && vAttr.tags.length) out.domTags = vAttr.tags.slice(0, 6);
  if (vAttr.as_owner) out.asOwner = String(vAttr.as_owner);
  if (vAttr.asn != null) out.asn = vAttr.asn;
  if (vAttr.network) out.network = String(vAttr.network);
  if (vAttr.jarm) out.jarm = String(vAttr.jarm);
  const recs = Array.isArray(vAttr.last_dns_records) ? vAttr.last_dns_records : [];
  if (recs.length) {
    const byType = (t) => recs.filter((r) => String(r.type).toUpperCase() === t);
    out.dns = {
      mx: byType("MX").map((r) => ({ host: String(r.value || "").toLowerCase().replace(/\.$/, ""), priority: r.priority ?? null })).filter((r) => r.host).slice(0, 5),
      txt: byType("TXT").map((r) => String(r.value || "").replace(/^"|"$/g, "").slice(0, 200)).filter(Boolean).slice(0, 8),
      aCount: byType("A").length + byType("AAAA").length,
    };
  }
  const c = vAttr.last_https_certificate;
  if (c && typeof c === "object") {
    const san = c.extensions?.subject_alternative_name;
    out.cert = {
      issuer: c.issuer?.O || c.issuer?.CN || null,
      subject: c.subject?.CN || null,
      notBefore: isoDay(c.validity?.not_before),
      notAfter: isoDay(c.validity?.not_after),
      san: Array.isArray(san) ? san.slice(0, 12) : [],
    };
  }
  return out;
};

// VT file object → identity / detection extras.
const parseVtFileExtras = (vAttr) => {
  const out = {};
  const names = uniqCI([vAttr.meaningful_name, ...(Array.isArray(vAttr.names) ? vAttr.names : [])]).slice(0, 5);
  if (names.length) out.names = names;
  if (vAttr.type_description) out.typeDescription = String(vAttr.type_description);
  if (typeof vAttr.size === "number") out.size = vAttr.size;
  const ts = vAttr.pe_info?.timestamp ?? vAttr.creation_date;
  if (ts) out.peTimestamp = isoDay(ts);
  if (vAttr.pe_info?.imphash) out.imphash = String(vAttr.pe_info.imphash);
  if (vAttr.ssdeep) out.ssdeep = String(vAttr.ssdeep);
  if (vAttr.tlsh) out.tlsh = String(vAttr.tlsh);
  if (vAttr.authentihash) out.authentihash = String(vAttr.authentihash);
  const flagged = Object.values(vAttr.last_analysis_results && typeof vAttr.last_analysis_results === "object" ? vAttr.last_analysis_results : {})
    .filter((r) => r && (r.category === "malicious" || r.category === "suspicious") && r.result)
    .map((r) => ({ engine: r.engine_name || r.method || "", category: r.category, result: String(r.result) }))
    .filter((r) => r.engine);
  if (flagged.length) {
    // Well-known vendors first: their names are what analysts search on.
    const PRIORITY = ["Microsoft", "Kaspersky", "CrowdStrike", "ESET-NOD32", "Symantec", "Sophos", "TrendMicro", "BitDefender", "Fortinet", "Avast", "McAfee", "Malwarebytes", "SentinelOne", "Elastic", "PaloAlto", "Google"];
    const rank = (e) => { const i = PRIORITY.findIndex((p) => e.toLowerCase().startsWith(p.toLowerCase())); return i === -1 ? 99 : i; };
    out.engineFlags = flagged.sort((a, b) => rank(a.engine) - rank(b.engine)).slice(0, 12);
  }
  const sb = vAttr.sandbox_verdicts;
  if (sb && typeof sb === "object") {
    const rows = Object.entries(sb)
      .map(([k, v]) => ({ sandbox: v?.sandbox_name || k, category: v?.category || "", names: uniqCI([...(v?.malware_names || []), ...(v?.malware_classification || [])]).slice(0, 3) }))
      .filter((r) => r.category === "malicious" || r.category === "suspicious");
    if (rows.length) out.sandboxVerdicts = rows.slice(0, 5);
  }
  const sg = Array.isArray(vAttr.sigma_analysis_results) ? vAttr.sigma_analysis_results : [];
  if (sg.length) {
    const sev = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
    out.sigma = sg.map((s) => ({ title: s.rule_title || s.rule_id || "", level: String(s.rule_level || "").toLowerCase() }))
      .filter((s) => s.title).sort((a, b) => (sev[a.level] ?? 5) - (sev[b.level] ?? 5)).slice(0, 5);
  }
  const yr = Array.isArray(vAttr.crowdsourced_yara_results) ? vAttr.crowdsourced_yara_results : [];
  if (yr.length) out.yaraDetail = yr.map((y) => ({ rule: y.rule_name || "", ruleset: y.ruleset_name || "", source: y.source || "" })).filter((y) => y.rule).slice(0, 5);
  const ids = Array.isArray(vAttr.crowdsourced_ids_results) ? vAttr.crowdsourced_ids_results : [];
  if (ids.length) out.ids = ids.map((i) => ({ msg: i.rule_msg || "", severity: i.alert_severity || "" })).filter((i) => i.msg).slice(0, 3);
  const tv = vAttr.total_votes;
  if (tv && typeof tv === "object" && (tv.harmless || tv.malicious)) out.votes = { harmless: tv.harmless || 0, malicious: tv.malicious || 0 };
  if (Array.isArray(vAttr.tags) && vAttr.tags.length) out.fileTags = vAttr.tags.slice(0, 8);
  return out;
};

// ── DNS provider filter ─────────────────────────────────────────────────────
// A nameserver on shared DNS infrastructure (Cloudflare, Route 53, GoDaddy…) says nothing
// about who operates the domain, and as an IOC it would create false bridges (every
// Cloudflare-hosted domain "shares" a pivot) and a dangerous block-list entry. Only
// confidently-identified providers are filtered; anything unknown stays a pivot candidate.
const DNS_PROVIDER_APEX = new Map([
  ["cloudflare.com", "Cloudflare"], ["domaincontrol.com", "GoDaddy"], ["secureserver.net", "GoDaddy"],
  ["registrar-servers.com", "Namecheap"], ["googledomains.com", "Google Domains"], ["nsone.net", "NS1"],
  ["dnsmadeeasy.com", "DNS Made Easy"], ["ultradns.net", "UltraDNS"], ["ultradns.com", "UltraDNS"], ["ultradns.org", "UltraDNS"],
  ["dynect.net", "Oracle Dyn"], ["akam.net", "Akamai"], ["akamaiedge.net", "Akamai"], ["worldnic.com", "Network Solutions"],
  ["hostgator.com", "HostGator"], ["bluehost.com", "Bluehost"], ["digitalocean.com", "DigitalOcean"], ["linode.com", "Linode"],
  ["name-services.com", "eNom"], ["dnsowl.com", "NameSilo"], ["namebrightdns.com", "NameBright"], ["he.net", "Hurricane Electric"],
  ["wixdns.net", "Wix"], ["squarespacedns.com", "Squarespace"], ["ui-dns.com", "IONOS"], ["ui-dns.de", "IONOS"], ["ui-dns.org", "IONOS"], ["ui-dns.biz", "IONOS"],
  ["first-ns.de", "Hetzner"], ["your-server.de", "Hetzner"], ["ovh.net", "OVH"], ["ovh.com", "OVH"], ["gandi.net", "Gandi"],
  ["porkbun.com", "Porkbun"], ["dreamhost.com", "DreamHost"], ["dns-parking.com", "Hostinger"], ["afraid.org", "FreeDNS"],
  ["zoneedit.com", "ZoneEdit"], ["cloudns.net", "ClouDNS"], ["rackspace.com", "Rackspace"], ["sedoparking.com", "Sedo"],
  ["parkingcrew.net", "ParkingCrew"], ["registrar.eu", "Registrar.eu"], ["hover.com", "Hover"], ["netsol.com", "Network Solutions"],
]);
const DNS_PROVIDER_RE = [
  [/(^|\.)awsdns-\d+\.(com|net|org|co\.uk)$/i, "AWS Route 53"],
  [/(^|\.)azure-dns\.(com|net|org|info)$/i, "Azure DNS"],
  [/(^|\.)google(domains|cloud)?dns\.com$/i, "Google DNS"],
];
const cleanNs = (ns) => String(ns || "").toLowerCase().trim().replace(/\.$/, "");
// → provider label for a shared DNS provider, else null (custom / unknown).
const dnsProviderOf = (ns) => {
  const host = cleanNs(ns);
  if (!host) return null;
  for (const [re, label] of DNS_PROVIDER_RE) if (re.test(host)) return label;
  return DNS_PROVIDER_APEX.get(registrableDomain(host)) || null;
};
// Vanity / in-bailiwick: the nameserver lives under the domain's own registrable domain.
const isVanityNs = (ns, domain) => {
  const a = registrableDomain(cleanNs(ns));
  const b = registrableDomain(cleanNs(domain));
  return !!a && a === b;
};
// Pivot decision for one nameserver: { provider, vanity, pivot }.
const nsPivotInfo = (ns, domain, iocDomains) => {
  const provider = dnsProviderOf(ns);
  const apex = registrableDomain(cleanNs(ns));
  const vanity = isVanityNs(ns, domain) || (!!iocDomains && iocDomains.has(apex));
  return { provider: vanity ? null : provider, vanity, pivot: vanity || !provider };
};

// VT related-file objects (/ip_addresses/{ip}/communicating_files etc.) → compact rows.
const parseVtLinkedFiles = (j) => {
  const arr = Array.isArray(j?.data) ? j.data : [];
  if (!arr.length) return null;
  const items = arr.slice(0, 10).map((f) => {
    const a = f.attributes || {};
    const st = a.last_analysis_stats || {};
    const total = (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0);
    const sha = String(a.sha256 || f.id || "").toLowerCase();
    return {
      sha256: /^[a-f0-9]{64}$/.test(sha) ? sha : "",
      md5: a.md5 || null,
      name: a.meaningful_name || (Array.isArray(a.names) ? a.names[0] : null) || null,
      type: a.type_description || null,
      size: typeof a.size === "number" ? fmtBytes(a.size) : null,
      malicious: st.malicious || 0,
      suspicious: st.suspicious || 0,
      total,
      label: a.popular_threat_classification?.suggested_threat_label || null,
      firstSeen: a.first_submission_date ? isoDay(a.first_submission_date) : null,
    };
  }).filter((f) => f.sha256).sort((a, b) => (b.malicious + b.suspicious) - (a.malicious + a.suspicious));
  if (!items.length) return null;
  return { total: typeof j?.meta?.count === "number" ? j.meta.count : items.length, items };
};

// NVD CVE object → compact severity / weakness / affected / reference brief.
const parseNvdBrief = (vuln) => {
  const m = vuln.metrics || {};
  const entry = (m.cvssMetricV40 || m.cvssMetricV31 || m.cvssMetricV30 || m.cvssMetricV2 || [])[0];
  const cd = entry?.cvssData || {};
  const cwes = uniqCI((vuln.weaknesses || []).flatMap((w) => (w.description || []).map((x) => x.value)).filter((v) => /^CWE-\d+$/.test(v))).slice(0, 4);
  const products = [];
  const seen = new Set();
  for (const cfg of vuln.configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const cm of node.cpeMatch || []) {
        if (!cm.vulnerable) continue;
        const p = String(cm.criteria || "").split(":");
        if (p.length < 6) continue;
        const [, , part, vendor, product, version] = p;
        if (part === "o" && /firmware$/i.test(product)) continue; // hardware noise (e.g. hundreds of Siemens models)
        const bound = cm.versionEndExcluding ? `< ${cm.versionEndExcluding}` : cm.versionEndIncluding ? `≤ ${cm.versionEndIncluding}` : (version && version !== "*" && version !== "-" ? version : "");
        const label = `${vendor} ${product}${bound ? " " + bound : ""}`.replace(/_/g, " ");
        const k = label.toLowerCase();
        if (seen.has(k)) continue;
        seen.add(k); products.push(label);
        if (products.length >= 6) break;
      }
      if (products.length >= 6) break;
    }
    if (products.length >= 6) break;
  }
  const groups = { patch: [], advisory: [], exploit: [], mitigation: [] };
  const seenUrl = new Set();
  for (const r of vuln.references || []) {
    if (!r.url || seenUrl.has(r.url)) continue;
    const tags = r.tags || [];
    const g = tags.includes("Patch") ? "patch" : tags.includes("Exploit") ? "exploit" : tags.includes("Mitigation") ? "mitigation" : tags.includes("Vendor Advisory") ? "advisory" : null;
    if (!g || groups[g].length >= 3) continue;
    seenUrl.add(r.url);
    groups[g].push({ url: r.url, host: hostOfUrl(r.url) });
  }
  return {
    modified: isoDay(vuln.lastModified),
    status: vuln.vulnStatus || null,
    vector: cd.vectorString || null,
    attackVector: cd.attackVector || cd.accessVector || null,
    complexity: cd.attackComplexity || cd.accessComplexity || null,
    privileges: cd.privilegesRequired || cd.authentication || null,
    userInteraction: cd.userInteraction || null,
    scope: cd.scope || null,
    exploitability: typeof entry?.exploitabilityScore === "number" ? entry.exploitabilityScore : null,
    impact: typeof entry?.impactScore === "number" ? entry.impactScore : null,
    cwes, products,
    refs: groups,
    kevName: vuln.cisaVulnerabilityName || null,
    kevAction: vuln.cisaRequiredAction || null,
  };
};

// Which engines drove the verdict, and which disagree. Mirrors the cascade's
// signals without changing it — explanation only.
const deriveVerdictSignals = (d, cat) => {
  const S = [];
  const add = (polarity, engine, text, weight) => S.push({ polarity, engine, text, weight });
  const isHash = ["MD5", "SHA1", "SHA256", "SHA512"].includes(cat);
  if (d.crowdstrike?.status === "malicious") add("mal", "CrowdStrike Falcon ML", "flagged malicious", 6);
  if (cat === "CVE" && d.cisaKev?.listed) add("mal", "CISA KEV", "actively exploited in the wild", 6);
  if (cat === "CVE" && (d.epss?.score || 0) >= 50) add("susp", "EPSS", `${d.epss.score}% 30-day exploitation probability`, 2);
  if (d.kaspersky?.zone === "red") add("mal", "Kaspersky", "Red zone", 4);
  else if (d.kaspersky?.zone === "yellow") add("susp", "Kaspersky", "Yellow zone", 2);
  else if (d.kaspersky?.zone === "green" && isHash) add("clean", "Kaspersky", "known-clean file", 3);
  if (d.threatfox) add("mal", "ThreatFox", `${d.threatfox.malware}${d.threatfox.port ? `:${d.threatfox.port}` : ""}`, 5);
  if (d.urlhaus?.status === "online") add("mal", "URLhaus", "serving malware right now", 5);
  else if (d.urlhaus) add("susp", "URLhaus", "previously served malware (offline)", 2);
  if (d.phishtank?.verified && d.phishtank?.valid) add("mal", "PhishTank", "verified phishing", 5);
  const st = d.virustotal?.detectionStats;
  if (st) {
    const total = st.malicious + st.suspicious + st.harmless + st.undetected;
    if (st.malicious >= 5) add("mal", "VirusTotal", `${st.malicious}/${total} engines malicious`, 4);
    else if (st.malicious >= 1 || st.suspicious >= 3) add("susp", "VirusTotal", `${st.malicious + st.suspicious}/${total} engines flagged`, 2);
    else if (st.harmless >= 5 && !st.malicious && !st.suspicious) add("clean", "VirusTotal", `clean consensus (${st.harmless}/${total})`, 3);
  }
  if (d.malwarebazaar) {
    if (d.malwarebazaar.family && d.malwarebazaar.family !== "unknown") add("mal", "MalwareBazaar", d.malwarebazaar.family, 4);
    else add("susp", "MalwareBazaar", "sample on file, no family attributed", 2);
  }
  if (d.triage?.score === 10) add("mal", "Tri.age", "behavioral score 10/10", 4);
  else if ((d.triage?.score || 0) >= 5) add("susp", "Tri.age", `behavioral score ${d.triage.score}/10`, 2);
  const ha = d.hybridAnalysis;
  if (ha && (ha.verdict === "malicious" || (ha.threatScore || 0) >= 70)) add("mal", "Hybrid Analysis", ha.threatScore != null ? `threat score ${ha.threatScore}/100` : "malicious", 3);
  else if (ha && (ha.verdict === "suspicious" || (ha.threatScore || 0) >= 30)) add("susp", "Hybrid Analysis", ha.threatScore != null ? `threat score ${ha.threatScore}/100` : "suspicious", 2);
  if (d.urlscan?.overallMalicious) add("mal", "urlscan.io", "scan verdict malicious", 3);
  if (d.urlscan?.brands?.length) add("susp", "urlscan.io", `impersonates ${d.urlscan.brands.slice(0, 2).join(", ")}`, 3);
  if (d.otx?.whitelisted === true) add("clean", "OTX", "whitelisted indicator", 3);
  if (d.otx?.validation) add("susp", "OTX", d.otx.validation, 2);
  if ((d.otx?.pulses || 0) >= 9) add("mal", "OTX", `${d.otx.pulses} threat reports reference it`, 2);
  else if ((d.otx?.pulses || 0) > 0) add("susp", "OTX", `${d.otx.pulses} threat report${d.otx.pulses !== 1 ? "s" : ""}`, 1);
  if ((d.abuseipdb?.score || 0) >= 80) add("mal", "AbuseIPDB", `${d.abuseipdb.score}% abuse confidence`, 3);
  else if ((d.abuseipdb?.score || 0) >= 25) add("susp", "AbuseIPDB", `${d.abuseipdb.score}% abuse confidence`, 2);
  if ((d.sansIsc?.attacks || 0) >= 5) add("susp", "SANS ISC", `${d.sansIsc.attacks} reported attacks`, 1);
  if (d.circl?.legit) add("clean", "CIRCL", "known-legitimate file (NSRL / community)", 3);
  if (d.domainReg?.status && /hold|withheld|pendingdelete|redemption/i.test(d.domainReg.status)) add("susp", "Registry", d.domainReg.status, 2);
  if (d.validin?.verdict === "malicious" || (d.validin?.maliciousCount || 0) > 0) add("mal", "Validin", "malicious annotations", 2);
  else if (d.validin?.verdict === "suspicious") add("susp", "Validin", "suspicious", 1);
  if (d.spamhaus?.netblock) add("mal", "Spamhaus DROP", `inside ${d.spamhaus.netblock.cidr}${d.spamhaus.netblock.sbl ? ` (${d.spamhaus.netblock.sbl})` : ""}`, 4);
  else if (d.spamhaus?.asn) add("susp", "Spamhaus DROP", `${d.spamhaus.asn.asn} is on ASN-DROP`, 3);
  return S;
};

const VT_GENERIC_LABEL = new Set(["trojan","virus","worm","backdoor","malware","ransomware","spyware","adware","downloader","dropper","stealer","miner","pua","pup","heur","generic","win32","win64","msil","w32","w64","unwanted","riskware","hacktool","tool","application","script","exploit","banker","rootkit","loader","botnet","infostealer","keylogger","packed","suspicious","unsafe","behavior","agent","gen","variant","malicious","threat","file","other","unknown","cve"]);
// Same family named by several engines → one entry listing every source.
const deriveFamilyConsensus = (d) => {
  const map = new Map();
  const add = (name, src) => {
    const s = String(name || "").trim();
    const k = famKey(s);
    if (!s || k.length < 3 || k === "unknown" || VT_GENERIC_LABEL.has(k)) return;
    const e = map.get(k) || { name: s, sources: new Set() };
    e.sources.add(src); map.set(k, e);
  };
  add(d.threatfox?.malware, "ThreatFox");
  (d.threatfox?.families || []).forEach((f) => add(f, "ThreatFox"));
  if (d.malwarebazaar?.family && d.malwarebazaar.family !== "unknown") add(d.malwarebazaar.family, "MalwareBazaar");
  add(d.hybridAnalysis?.family, "Hybrid Analysis");
  String(d.hybridAnalysis?.families || "").split(",").forEach((f) => add(f, "Hybrid Analysis"));
  (d.triage?.families || []).forEach((f) => add(f, "Tri.age"));
  if (d.triage?.config?.family) add(d.triage.config.family, "Tri.age");
  String(d.virustotal?.threatLabel || "").split(/[./\s]+/).forEach((t) => add(t, "VirusTotal"));
  (d.otx?.related?.families || []).forEach((f) => add(f, "OTX"));
  return [...map.values()].map((e) => ({ name: e.name, sources: [...e.sources] })).sort((a, b) => b.sources.length - a.sources.length).slice(0, 5);
};

// Popular / shared infrastructure — the false-positive guard.
const deriveRiskContext = (d) => {
  const reasons = [];
  const ranks = [];
  if (d.urlscan?.umbrellaRank) ranks.push({ source: "Cisco Umbrella", rank: d.urlscan.umbrellaRank });
  if (d.virustotal?.popularityRank?.rank) ranks.push({ source: d.virustotal.popularityRank.source, rank: d.virustotal.popularityRank.rank });
  const best = ranks.sort((a, b) => a.rank - b.rank)[0] || null;
  if (best && best.rank <= 100000) reasons.push(`Highly ranked domain — ${best.source} #${best.rank.toLocaleString()}`);
  if (d.otx?.whitelisted === true) reasons.push("OTX whitelisted");
  if (d.circl?.legit) reasons.push("Known-legitimate file (CIRCL / NSRL)");
  if (d.whoisASN?.anycast) reasons.push("Anycast address — shared by many hosts, geolocation unreliable");
  return { reasons, best, strong: !!(best && best.rank <= 10000) || d.otx?.whitelisted === true || !!d.circl?.legit };
};

// ── Spamhaus DROP / ASN-DROP — networks run by, or hijacked for, cyber-crime ──
// Keyless. The worker shrinks the three Spamhaus feeds into one cached list; the
// browser downloads it once per session and matches every IP locally (no per-IP call).
const _ip4Int = (ip) => {
  const p = String(ip).split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return null; n = n * 256 + +x; }
  return n;
};
const _ip6Big = (ip) => {
  const str = String(ip).toLowerCase();
  if (str.includes(".")) return null;
  const halves = str.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const parts = [...head, ...Array(fill).fill("0"), ...tail];
  if (parts.length !== 8) return null;
  let n = BigInt(0);
  for (const x of parts) { if (!/^[0-9a-f]{1,4}$/.test(x)) return null; n = (n << BigInt(16)) + BigInt(parseInt(x, 16)); }
  return n;
};
let _spamhausP = null;
const loadSpamhausDrop = () => {
  if (!_spamhausP) {
    _spamhausP = workerFetch(`${WORKER_BASE}/enrich`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api: "spamhaus_drop", value: "lists", session_id: SESSION_ID }),
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        if (!j || !j.asn) return null;
        const v4 = (j.v4 || []).map(([cidr, sbl]) => {
          const [ip, bits] = String(cidr).split("/"); const n = _ip4Int(ip); const b = +bits;
          if (n == null || !(b >= 0 && b <= 32)) return null;
          const mask = b === 0 ? 0 : (0xFFFFFFFF << (32 - b)) >>> 0;
          const start = (n & mask) >>> 0;
          return { start, end: (start | (~mask >>> 0)) >>> 0, cidr, sbl };
        }).filter(Boolean);
        const v6 = (j.v6 || []).map(([cidr, sbl]) => {
          const [ip, bits] = String(cidr).split("/"); const n = _ip6Big(ip); const b = +bits;
          if (n == null || !(b >= 0 && b <= 128)) return null;
          return { pre: n >> BigInt(128 - b), b, cidr, sbl };
        }).filter(Boolean);
        return { asn: j.asn, v4, v6, updated: j.updated || null };
      })
      .catch(() => null);
    _spamhausP.then((v) => { if (!v) _spamhausP = null; }); // a failed load is retried on the next IP
  }
  return _spamhausP;
};
const matchSpamhaus = (L, cat, ip, asnRaw) => {
  if (!L) return null;
  const asnNum = parseInt(String(asnRaw || "").replace(/^AS/i, ""), 10);
  const a = Number.isFinite(asnNum) ? L.asn[asnNum] : null;
  let net = null;
  if (cat === "IPV4") { const n = _ip4Int(ip); if (n != null) net = L.v4.find((r) => n >= r.start && n <= r.end) || null; }
  else if (cat === "IPV6") { const n = _ip6Big(ip); if (n != null) net = L.v6.find((r) => (n >> BigInt(128 - r.b)) === r.pre) || null; }
  if (!a && !net) return null;
  return {
    asn: a ? { asn: `AS${asnNum}`, name: a[0] || null, cc: a[1] || null, domain: a[2] || null } : null,
    netblock: net ? { cidr: net.cidr, sbl: net.sbl || null } : null,
    listUpdated: L.updated,
  };
};

// What job the infrastructure does — "this shapes the response". Built only from
// data the engines already returned; each role lists the sources that said so.
const INFRA_ROLE_COLOR = { "C2": "#ff9f43", "Malware delivery": "#f6a5d8", "Phishing": "#f0a6ff", "Scanner / brute-force": "#8fb4ff", "Spam": "#c9b8ff", "Anonymiser": "#9ad0ff" };
const deriveInfraRole = (d, cat) => {
  if (!d || cat === "CVE" || ["MD5", "SHA1", "SHA256", "SHA512"].includes(cat)) return [];
  const m = new Map();
  const add = (role, src) => { const e = m.get(role) || new Set(); e.add(src); m.set(role, e); };
  const tf = String(d.threatfox?.threat || "");
  if (/c&c|\bc2\b|botnet_cc|command/i.test(tf)) add("C2", "ThreatFox");
  if (/payload/i.test(tf)) add("Malware delivery", "ThreatFox");
  if (d.urlhaus) add("Malware delivery", "URLhaus");
  if (d.phishtank?.verified && d.phishtank?.valid) add("Phishing", "PhishTank");
  if (d.urlscan?.brands?.length) add("Phishing", "urlscan.io");
  const vf = d.virustotal?.engineFlags || [];
  if (vf.filter((f) => /phish/i.test(f.result || "")).length >= 2) add("Phishing", "VirusTotal");
  if (vf.filter((f) => /\bc2\b|c&c|command.?and.?control|botnet/i.test(f.result || "")).length >= 2) add("C2", "VirusTotal");
  const ac = String(d.abuseipdb?.categories || "");
  if (/Phishing/.test(ac)) add("Phishing", "AbuseIPDB");
  if (/Port Scan|Brute-Force|SSH|Hacking|Web App Attack|SQL Injection|IoT Targeted|Bad Web Bot/.test(ac)) add("Scanner / brute-force", "AbuseIPDB");
  if (/Spam/.test(ac)) add("Spam", "AbuseIPDB");
  if ((d.sansIsc?.attacks || 0) > 0) add("Scanner / brute-force", "SANS ISC");
  const priv = String(d.whoisASN?.privacy || "").split(", ").filter((x) => /Tor|VPN|Proxy/.test(x));
  if (priv.length) add("Anonymiser", `IPLocate (${priv.join(", ")})`);
  if (d.abuseipdb?.isTor) add("Anonymiser", "AbuseIPDB (Tor)");
  if (/VPN IP|Open Proxy/.test(ac)) add("Anonymiser", "AbuseIPDB");
  const order = Object.keys(INFRA_ROLE_COLOR);
  return [...m.entries()].map(([role, src]) => ({ role, sources: [...src] })).sort((a, b) => order.indexOf(a.role) - order.indexOf(b.role));
};

// CVE IDs named in detections / tags / rules for a file (weaponised documents,
// exploit kits). Read from data already returned — no extra lookups.
const deriveExploitedCves = (d) => {
  if (!d) return [];
  const map = new Map();
  const maxYear = new Date().getFullYear() + 1;
  const scan = (str, src) => {
    String(str || "").replace(/CVE[-_.\s]?(\d{4})[-_.\s]?(\d{4,7})(?!\d)/gi, (whole, y, n) => {
      if (+y >= 1999 && +y <= maxYear) { const id = `CVE-${y}-${n}`; const e = map.get(id) || new Set(); e.add(src); map.set(id, e); }
      return whole;
    });
  };
  const vt = d.virustotal || {};
  (vt.engineFlags || []).forEach((f) => scan(f.result, "VirusTotal"));
  [vt.threatLabel, ...(vt.fileTags || []), ...(vt.tags || []), ...(vt.capabilities || [])].forEach((t) => scan(t, "VirusTotal"));
  (vt.sandboxVerdicts || []).forEach((x) => (x.names || []).forEach((n) => scan(n, "VirusTotal sandboxes")));
  (vt.yaraDetail || []).forEach((y) => scan(y.rule, "YARA"));
  (vt.ids || []).forEach((x) => scan(x.msg, "IDS rules"));
  scan(d.kaspersky?.detections, "Kaspersky");
  scan(d.malwarebazaar?.detections, "MalwareBazaar"); scan(d.malwarebazaar?.tags, "MalwareBazaar");
  (d.malwarebazaar?.yara || []).forEach((y) => scan(y, "YARA"));
  (d.triage?.tags || []).forEach((t) => scan(t, "Tri.age"));
  (d.triage?.signatures || []).forEach((x) => scan(typeof x === "string" ? x : (x?.name || x?.label || ""), "Tri.age"));
  scan(d.threatfox?.tags, "ThreatFox"); scan(d.urlhaus?.tags, "URLhaus");
  return [...map.entries()].map(([id, src]) => ({ id, sources: [...src] }))
    .sort((a, b) => b.sources.length - a.sources.length || b.id.localeCompare(a.id)).slice(0, 8);
};

// One File Identity: names ranked by how many engines agree, one type/size/signer.
const mergeFileIdentity = (d) => {
  const vt = d.virustotal || {}, mb = d.malwarebazaar || {}, ha = d.hybridAnalysis || {}, kp = d.kaspersky || {}, ci = d.circl || {}, tr = d.triage || {};
  const votes = new Map();
  const addName = (n, src) => {
    const s = String(n || "").trim();
    if (!s || s.length > 200 || s === "—") return;
    const k = s.toLowerCase();
    const e = votes.get(k) || { name: s, sources: new Set() };
    e.sources.add(src); votes.set(k, e);
  };
  (vt.names || []).forEach((n) => addName(n, "VirusTotal"));
  addName(mb.fileName, "MalwareBazaar"); addName(ha.fileName, "Hybrid Analysis"); addName(tr.filename, "Tri.age"); addName(ci.fileName, "CIRCL");
  const names = [...votes.values()].map((e) => ({ name: e.name, sources: [...e.sources] })).sort((a, b) => b.sources.length - a.sources.length).slice(0, 5);
  const type = vt.typeDescription || (mb.type && mb.type !== "—" ? mb.type : null) || ha.fileType || ci.mimetype || null;
  const size = (vt.size != null ? fmtBytes(vt.size) : null) || mb.size || ha.fileSize || kp.size || ci.fileSize || null;
  const hashes = {
    imphash: { value: ha.impHash || vt.imphash || mb.imphash || null, cat: "IMPHASH" },
    ssdeep: { value: ha.ssdeepHash || vt.ssdeep || mb.ssdeep || null, cat: "SSDEEP" },
    authentihash: { value: ha.authentiHash || vt.authentihash || null, cat: "AUTHENTIHASH" },
    tlsh: { value: vt.tlsh || mb.tlsh || null, cat: null },
  };
  let signer = null;
  if (vt.signatureVerified) signer = { status: vt.signatureVerified, who: vt.signatureSigners || null, source: "VirusTotal" };
  else if (mb.codeSign) signer = { status: "Signed", who: mb.codeSign.subject || null, issuer: mb.codeSign.issuer || null, source: "MalwareBazaar" };
  else if (kp.signer) signer = { status: "Signed", who: kp.signer, source: "Kaspersky" };
  const product = kp.productName || ci.productName || null;
  const compiled = vt.peTimestamp || null;
  const hasAny = names.length || type || size || signer || product || compiled || Object.values(hashes).some((h) => h.value);
  return { names, type, size, hashes, signer, product, compiled, hasAny: !!hasAny, origin: mb.originCountry || null };
};

// ATT&CK technique IDs reported by several engines → one list.
const mergeAttack = (d) => {
  const map = new Map();
  const add = (id, name, src) => {
    const k = String(id || "").toUpperCase().trim();
    if (!/^T\d{4}(\.\d{3})?$/.test(k)) return;
    const e = map.get(k) || { id: k, name: "", sources: new Set() };
    if (name && !e.name) e.name = name;
    e.sources.add(src); map.set(k, e);
  };
  (d.hybridAnalysis?.mitreDetail || []).forEach((m) => add(m.id, m.name, "Hybrid Analysis"));
  (d.triage?.ttps || []).forEach((t) => add(t, "", "Tri.age"));
  return [...map.values()].map((e) => ({ id: e.id, name: e.name, sources: [...e.sources] })).sort((a, b) => b.sources.length - a.sources.length || a.id.localeCompare(b.id)).slice(0, 14);
};

// Vendor names / rule hits / ATT&CK / sandbox for one file — shared by the card and the report.
const deriveDetections = (d) => {
  const vt = d.virustotal || {}, mb = d.malwarebazaar || {}, kp = d.kaspersky || {}, tr = d.triage || {};
  const vendor = [];
  if (kp.detections) vendor.push({ vendor: "Kaspersky", name: kp.detections, cat: "malicious" });
  (vt.engineFlags || []).forEach((f) => {
    if (kp.detections && /kaspersky/i.test(f.engine)) return; // OpenTIP is the first-party source for Kaspersky
    vendor.push({ vendor: f.engine, name: f.result, cat: f.category });
  });
  if (mb.detections) String(mb.detections).split(" | ").filter(Boolean).forEach((n) => vendor.push({ vendor: "MalwareBazaar intel", name: n, cat: "malicious" }));
  const yara = uniqCI([
    ...(vt.yaraDetail || []).map((y) => (y.ruleset ? `${y.rule} (${y.ruleset})` : y.rule)),
    ...((vt.yaraDetail || []).length ? [] : (vt.yaraHits || [])),
    ...(mb.yara || []),
  ]).slice(0, 6);
  return {
    vendor, yara,
    sigma: vt.sigma || [],
    sigmaCount: vt.sigmaHits || 0,
    clam: mb.clamav || [],
    ids: vt.ids || [],
    sandbox: vt.sandboxVerdicts || [],
    sigs: (tr.signatures || []).slice().sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 6),
    attack: mergeAttack(d),
    cfg: tr.config && typeof tr.config === "object" ? Object.entries(tr.config).filter(([, v]) => v) : [],
  };
};

// Live PTR lookup name: 1.2.3.4 -> 4.3.2.1.in-addr.arpa, IPv6 -> nibble ip6.arpa.
const ptrQueryName = (ip) => {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  if (!ip.includes(":")) return null;
  const [head, tail = ""] = ip.toLowerCase().split("::");
  const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
  if (!ip.includes("::") && h.length !== 8) return null;
  const groups = [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, "0")).join("").split("").reverse().join(".") + ".ip6.arpa";
};

// One IP profile: ASN/owner/route/type/abuse/hostnames from the best source each.
const buildNetworkProfile = (d) => {
  const g = d.whoisASN || {}, s = d.sansIsc || {}, a = d.abuseipdb || {}, sh = d.shodan || {}, u = d.urlscan || {}, v = d.virustotal || {};
  const norm = (x) => String(x || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  let asn = null, asnName = null, asnSrc = null;
  if (g.asn) { asn = g.asn; asnName = g.asnName || g.asnOrg || null; asnSrc = "IPLocate"; }
  else if (s.asn) { asn = `AS${s.asn}`; asnName = s.asName || null; asnSrc = "SANS ISC"; }
  else if (v.asn != null) { asn = `AS${v.asn}`; asnName = v.asOwner || null; asnSrc = "VirusTotal"; }
  else if (u.servingASN) { asn = String(u.servingASN); asnName = u.servingASNName || null; asnSrc = "urlscan.io"; }
  const owner = g.company && norm(g.company) !== norm(asnName) ? g.company : null;
  const route = g.route || s.network || v.network || null;
  const flags = uniqCI([...(g.flags || []), a.isTor ? "Tor" : ""]);
  const abuse = g.abuse && (g.abuse.email || g.abuse.phone || g.abuse.name)
    ? { ...g.abuse, source: "IPLocate (RDAP)" }
    : (s.abuseContact ? { email: s.abuseContact, source: "SANS ISC" } : null);
  const ptrLive = (d.ptr?.names || []).map((h) => String(h).toLowerCase());
  const hostnames = uniqCI([...ptrLive, u.ptr, ...(sh.hostnames || []), ...(a.hostnames || [])]).slice(0, 6);
  const ispDiffers = a.isp && norm(a.isp) !== norm(asnName) && norm(a.isp) !== norm(owner) && !norm(asnName).includes(norm(a.isp)) && !norm(a.isp).includes(norm(asnName));
  return {
    asn, asnName, asnSrc, owner, route, netname: g.netname || null, rir: g.rir || null,
    type: g.asnType || g.companyType || null,
    hostingProvider: g.hostingProvider || null,
    usage: !g.asnType && a.usageType ? a.usageType : null,
    isp: ispDiffers ? a.isp : null,
    flags, abuse, hostnames, ptrLive, anycast: !!g.anycast,
    has: !!(asn || owner || route || abuse || hostnames.length || g.asnType || flags.length),
  };
};

// Plain-text intelligence brief for one indicator — the report counterpart of the card's
// evidence panels (same merged helpers, so the report never shows a different answer).
const buildIntelBrief = (cat, value, d) => {
  const rows = [];
  const add = (label, text) => { const t = text == null ? "" : String(text).trim(); if (t) rows.push({ label, text: t }); };
  if (!d) return rows;
  const isHash = ["MD5", "SHA1", "SHA256", "SHA512"].includes(cat);
  const isIP = ["IPV4", "IPV6"].includes(cat);
  const isDomUrl = ["DOMAIN", "URL"].includes(cat);
  const day = (x) => (x ? fmtDate(x) : "");

  // Why — deciding engines, conflicts, family, context
  const sig = deriveVerdictSignals(d, cat);
  const pol = { Malicious: "mal", Suspicious: "susp", Whitelisted: "clean" }[d._verdict];
  if (pol) {
    const drivers = sig.filter((x) => x.polarity === pol).sort((a, b) => b.weight - a.weight).slice(0, 5);
    add("Decided by", drivers.map((x) => `${x.engine} (${x.text})`).join("; "));
    const against = pol === "clean" ? sig.filter((x) => x.polarity !== "clean") : sig.filter((x) => x.polarity === "clean");
    add("Conflicting signals", against.slice(0, 4).map((x) => `${x.engine} (${x.text})`).join("; "));
  }
  const fam = deriveFamilyConsensus(d);
  add("Malware family", fam.map((f) => `${f.name} [${f.sources.join(", ")}]`).join("; "));
  add("Infrastructure role", deriveInfraRole(d, cat).map((r) => `${r.role} [${r.sources.join(", ")}]`).join("; "));
  if (d.spamhaus?.netblock) add("Spamhaus DROP", `inside ${d.spamhaus.netblock.cidr}${d.spamhaus.netblock.sbl ? ` (${d.spamhaus.netblock.sbl})` : ""}, a range Spamhaus lists as criminal-controlled or hijacked`);
  else if (d.spamhaus?.asn) add("Spamhaus DROP", `${d.spamhaus.asn.asn}${d.spamhaus.asn.name ? ` ${d.spamhaus.asn.name}` : ""} is on ASN-DROP (network run by cyber-criminals)`);
  if (cat !== "CVE") add("Exploits", deriveExploitedCves(d).map((c) => `${c.id} [${c.sources.join(", ")}]`).join("; "));
  const risk = deriveRiskContext(d);
  if (risk.reasons.length) {
    const flagged = d._verdict === "Malicious" || d._verdict === "Suspicious";
    add("Shared / popular infrastructure", `${risk.reasons.join("; ")} — ${flagged ? "flagged despite this: possible compromised site or abused legitimate service, verify before blocking" : "blocking outright may cause collateral damage"}`);
  }
  const dr = d.domainReg;
  const vtCertDays = d.virustotal?.cert?.notBefore ? Math.floor((Date.now() - new Date(d.virustotal.cert.notBefore).getTime()) / 86400000) : null;
  const certAge = d.urlscan?.tlsAgeDays ?? (vtCertDays != null && !isNaN(vtCertDays) ? vtCertDays : null);
  if (isDomUrl && dr?.state === "active" && dr.ageDays != null && dr.ageDays < 90 && certAge != null && certAge < 30) {
    add("Fresh infrastructure", `domain ${smartAge(dr.ageDays)} old, TLS certificate ${smartAge(certAge)} old — typical of phishing / C2 kits`);
  }

  // CVE brief
  if (cat === "CVE") {
    const n = d.nvd || {};
    add("Exploitation", [d.cisaKev?.listed ? `CISA KEV — actively exploited (added ${d.cisaKev.dateAdded || "?"}, remediate by ${d.cisaKev.dueDate || "?"}${d.cisaKev.ransomwareUse ? `, ransomware use: ${d.cisaKev.ransomwareUse}` : ""})` : null,
      d.epss?.score != null ? `EPSS ${d.epss.score}% (${d.epss.percentile}th percentile)` : null].filter(Boolean).join("; "));
    add("Severity", [n.cvss != null ? `CVSS ${n.cvss}${n.severity ? ` ${n.severity}` : ""}` : null, n.vector].filter(Boolean).join(" · "));
    if (String(n.attackVector).toUpperCase() === "NETWORK" && String(n.complexity).toUpperCase() === "LOW" && String(n.privileges).toUpperCase() === "NONE" && (!n.userInteraction || String(n.userInteraction).toUpperCase() === "NONE")) {
      add("Exploitability", "remotely exploitable, no authentication, no user interaction");
    }
    add("Weakness", (n.cwes || []).join(", "));
    add("Affected", (n.products?.length ? n.products : [[d.cisaKev?.vendorProject, d.cisaKev?.product].filter(Boolean).join(" ")]).filter(Boolean).join("; "));
    add("Required action", n.kevAction);
    const refs = n.refs || {};
    add("Patch / fix", (refs.patch || []).map((r) => r.url).join("  "));
    add("Vendor advisory", (refs.advisory || []).map((r) => r.url).join("  "));
    add("Mitigation", (refs.mitigation || []).map((r) => r.url).join("  "));
    add("Public exploit", (refs.exploit || []).map((r) => r.url).join("  "));
  }

  // File identity + detections
  if (isHash) {
    const fi = mergeFileIdentity(d);
    add("Known names", fi.names.map((x) => x.name + (x.sources.length > 1 ? ` ×${x.sources.length}` : "")).join(", "));
    add("Type · size", [fi.type, fi.size].filter(Boolean).join(" · "));
    add("Product", fi.product);
    add("Compiled", day(fi.compiled));
    if (fi.signer) add("Signature", `${fi.signer.status}${fi.signer.who ? ` — ${fi.signer.who}` : ""}${fi.signer.issuer ? ` (issuer ${fi.signer.issuer})` : ""} [${fi.signer.source}]`);
    add("Fuzzy hashes", Object.entries({ imphash: fi.hashes.imphash, ssdeep: fi.hashes.ssdeep, authentihash: fi.hashes.authentihash, tlsh: fi.hashes.tlsh })
      .filter(([, h]) => h.value).map(([k, h]) => `${k}: ${h.value}`).join("  "));
    const dt = deriveDetections(d);
    add("Vendor detections", dt.vendor.slice(0, 10).map((v) => `${v.vendor}: ${v.name}`).join("; "));
    add("YARA", dt.yara.join(", "));
    add("Sigma", dt.sigma.length ? dt.sigma.map((g) => `${g.title}${g.level ? ` (${g.level})` : ""}`).join("; ") : (dt.sigmaCount ? `${dt.sigmaCount} rule match(es)` : ""));
    add("ClamAV", dt.clam.join(", "));
    add("IDS", dt.ids.map((x) => x.msg).join("; "));
    add("Sandbox verdicts", dt.sandbox.map((x) => `${x.sandbox}: ${x.category}${x.names?.length ? ` (${x.names.join(", ")})` : ""}`).join("; "));
    add("Behaviors", dt.sigs.map((g) => `${g.name}${g.score != null ? ` ${g.score}/10` : ""}`).join("; "));
    add("ATT&CK", dt.attack.map((t) => t.id + (t.name ? ` ${t.name}` : "")).join("; "));
    add("Extracted config", dt.cfg.map(([k, v]) => `${k}=${v}`).join(", "));
    add("Contacted C2", (d.triage?.c2Urls || []).slice(0, 4).join(", "));
  }

  // IP network profile
  if (isIP) {
    const np = buildNetworkProfile(d);
    const g = d.whoisASN || {};
    add("ASN", [np.asn, np.asnName, np.type].filter(Boolean).join(" · "));
    add("Owner", np.owner);
    add("Network", [np.route, np.netname ? `netname ${np.netname}` : "", np.rir].filter(Boolean).join(" · "));
    add("Hosting", np.hostingProvider);
    add("ISP", np.isp);
    add("Usage type", np.usage);
    add("Location", [g.country, [g.city, g.region].filter(Boolean).join(", "), g.timezone].filter(Boolean).join(" · ") + (np.anycast ? " (anycast — location unreliable)" : ""));
    add("Flags", np.flags.join(", "));
    add("Reverse DNS", np.hostnames.join(", "));
    if (np.abuse) add("Abuse contact", [np.abuse.name, np.abuse.email, np.abuse.phone].filter(Boolean).join(" · ") + ` [${np.abuse.source}]`);
    add("C2 port (ThreatFox)", d.threatfox?.port);
    const rr = d.abuseipdb?.recentReports || [];
    add("Recent abuse reports", rr.map((r) => `${r.date || ""}: ${r.comment}`).join(" | "));
  }

  // Domain / URL registration + web profile + mail
  if (isDomUrl) {
    const dc = d.domainContacts;
    if (dr?.date) add("Registered", `${day(dr.date)}${dr.ageDays != null ? ` (${smartAge(dr.ageDays)} old)` : ""}${dr.status ? ` · ${dr.status}` : ""}`);
    if (dc) {
      add("Registrar", `${dc.registrar?.name || ""}${dc.registrar?.ianaId ? ` (IANA ${dc.registrar.ianaId})` : ""}`);
      const rg = dc.contacts.find((c) => c.role === "registrant");
      add("Registrant", rg ? [rg.name, rg.org, rg.address, rg.email, rg.phone].filter(Boolean).join(" · ") : (dc.proxy ? `privacy-protected (${dc.proxy})` : (dc.redacted ? "redacted" : "")));
      const ab = dc.contacts.find((c) => c.role === "abuse");
      add("Abuse contact", ab ? [ab.email, ab.phone].filter(Boolean).join(" · ") : "");
      add("Nameservers", `${dc.nameservers.join(", ")}${dc.dnssec != null ? ` · DNSSEC ${dc.dnssec ? "signed" : "unsigned"}` : ""}`);
    }
    const u = d.urlscan || {};
    if (u.isPrimaryTarget) {
      add("Web page", [u.httpStatus ? `HTTP ${u.httpStatus}` : null, u.mimeType, u.server ? `server ${u.server}` : null, u.title ? `"${u.title}"` : null].filter(Boolean).join(" · "));
      add("Tech stack", (u.tech || []).map((t) => t.app).join(", "));
      add("Redirects", (u.redirectChain || []).map((x) => defang(x)).join(" → "));
      if (u.brands?.length) add("Impersonates", u.brands.join(", "));
    }
    const vc = d.virustotal?.cert;
    const issuer = (u.isPrimaryTarget && u.tlsIssuer) || vc?.issuer;
    if (issuer) {
      const from = (u.isPrimaryTarget && u.tlsValidFrom) || vc?.notBefore;
      add("TLS certificate", `${issuer}${from ? ` · issued ${day(from)}` : ""}${certAge != null ? ` (${smartAge(certAge)} old)` : ""}`);
      add("Certificate covers", (vc?.san || []).slice(0, 8).join(", "));
    }
    const dn = d.virustotal?.dns;
    if (dn) {
      add("Mail (MX)", dn.mx.length ? dn.mx.map((m) => m.host).join(", ") : "none — domain not set up to receive mail");
      const spf = dn.txt.find((t) => /^v=spf1/i.test(t));
      add("SPF", spf || "none");
    }
    const ef = d.virustotal?.engineFlags || [];
    add("Flagged by (VirusTotal)", ef.slice(0, 6).map((f) => `${f.engine}: ${f.result || f.category}`).join("; "));
    if (dc?.nameservers?.length) {
      const dom = dc.domain || String(value);
      const custom = dc.nameservers.filter((n) => nsPivotInfo(n, dom, null).pivot);
      if (custom.length) add("Custom nameservers (pivot)", custom.join(", "));
    }
  }

  // VirusTotal linked samples — name, detections and hash of files tied to this IP / domain
  const lfl = d.virustotal?.linkedFiles;
  if (lfl && (isIP || isDomUrl)) {
    const fmtF = (f) => `${f.name || "unnamed"} — ${f.malicious + f.suspicious}/${f.total}${f.label ? ` (${f.label})` : ""} — ${f.sha256}`;
    add("Communicating files (VirusTotal)", (lfl.communicating?.items || []).slice(0, 5).map(fmtF).join("; "));
    add("Downloaded files (VirusTotal)", (lfl.downloaded?.items || []).slice(0, 5).map(fmtF).join("; "));
  }

  // Threat reports (OTX) — all indicator types
  const o = d.otx;
  if (o) {
    add("Threat actors (OTX)", (o.related?.adversaries || []).join(", "));
    add("Targeted sectors (OTX)", (o.related?.industries || []).join(", "));
    add("Threat reports (OTX)", (o.pulseList || []).slice(0, 3).map((p) => `${p.name}${p.author ? ` — ${p.author}` : ""}${p.created ? ` (${day(p.created)})` : ""}${p.id ? ` https://otx.alienvault.com/pulse/${p.id}` : ""}`).join(" | "));
  }

  // abuse.ch detail
  const tf = d.threatfox;
  if (tf) add("ThreatFox", [tf.malware, tf.port ? `C2 port ${tf.port}` : null, tf.threat, tf.confidence ? `${tf.confidence}% confidence` : null, tf.aliases?.length ? `aka ${tf.aliases.join(", ")}` : null, tf.reference].filter(Boolean).join(" · "));
  const uh = d.urlhaus;
  if (uh) {
    add("URLhaus", [uh.status, uh.urls_total ? `${uh.urls_total} URLs` : null, uh.blacklists?.length ? `blocklisted: ${uh.blacklists.join(", ")}` : null].filter(Boolean).join(" · "));
    add("Malicious URLs", (uh.topUrls || []).map((x) => defang(x.url)).join("  "));
    add("Payloads", (uh.payloadList || []).map((x) => `${x.filename || "payload"}${x.signature ? ` (${x.signature})` : ""} ${x.sha256}`).join("; "));
  }
  if (d.phishtank?.detailPage) add("PhishTank", d.phishtank.detailPage);
  const sa = d.sansIsc;
  if (sa) add("SANS ISC", [sa.attacks ? `${sa.attacks} attacks` : null, sa.minDate && sa.maxDate ? `active ${sa.minDate} → ${sa.maxDate}` : null, sa.feeds?.length ? `listed in ${sa.feeds.map((f) => f.name).join(", ")}` : null].filter(Boolean).join(" · "));
  return rows;
};

// MITRE ATT&CK Enterprise v19.2 — generated from the official STIX bundle (mitre-attack/attack-stix-data).
// Parent technique → [name, tactic shortnames]; sub-technique → name (tactics inherited from the parent).
const ATTACK_VERSION = "19.2";
const ATTACK_TACTICS = [["TA0043","Reconnaissance","reconnaissance"],["TA0042","Resource Development","resource-development"],["TA0001","Initial Access","initial-access"],["TA0002","Execution","execution"],["TA0003","Persistence","persistence"],["TA0004","Privilege Escalation","privilege-escalation"],["TA0005","Stealth","stealth"],["TA0112","Defense Impairment","defense-impairment"],["TA0006","Credential Access","credential-access"],["TA0007","Discovery","discovery"],["TA0008","Lateral Movement","lateral-movement"],["TA0009","Collection","collection"],["TA0011","Command and Control","command-and-control"],["TA0010","Exfiltration","exfiltration"],["TA0040","Impact","impact"]];
const ATTACK_TECH = {
  "T1001": ["Data Obfuscation","command-and-control"],
  "T1001.001": "Junk Data",
  "T1001.002": "Steganography",
  "T1001.003": "Protocol or Service Impersonation",
  "T1003": ["OS Credential Dumping","credential-access"],
  "T1003.001": "LSASS Memory",
  "T1003.002": "Security Account Manager",
  "T1003.003": "NTDS",
  "T1003.004": "LSA Secrets",
  "T1003.005": "Cached Domain Credentials",
  "T1003.006": "DCSync",
  "T1003.007": "Proc Filesystem",
  "T1003.008": "/etc/passwd and /etc/shadow",
  "T1005": ["Data from Local System","collection"],
  "T1006": ["Direct Volume Access","stealth"],
  "T1007": ["System Service Discovery","discovery"],
  "T1008": ["Fallback Channels","command-and-control"],
  "T1010": ["Application Window Discovery","discovery"],
  "T1011": ["Exfiltration Over Other Network Medium","exfiltration"],
  "T1011.001": "Exfiltration Over Bluetooth",
  "T1012": ["Query Registry","discovery"],
  "T1014": ["Rootkit","stealth"],
  "T1016": ["System Network Configuration Discovery","discovery"],
  "T1016.001": "Internet Connection Discovery",
  "T1016.002": "Wi-Fi Discovery",
  "T1018": ["Remote System Discovery","discovery"],
  "T1020": ["Automated Exfiltration","exfiltration"],
  "T1020.001": "Traffic Duplication",
  "T1021": ["Remote Services","lateral-movement"],
  "T1021.001": "Remote Desktop Protocol",
  "T1021.002": "SMB/Windows Admin Shares",
  "T1021.003": "Distributed Component Object Model",
  "T1021.004": "SSH",
  "T1021.005": "VNC",
  "T1021.006": "Windows Remote Management",
  "T1021.007": "Cloud Services",
  "T1021.008": "Direct Cloud VM Connections",
  "T1025": ["Data from Removable Media","collection"],
  "T1027": ["Obfuscated Files or Information","stealth"],
  "T1027.001": "Binary Padding",
  "T1027.002": "Software Packing",
  "T1027.003": "Steganography",
  "T1027.004": "Compile After Delivery",
  "T1027.005": "Indicator Removal from Tools",
  "T1027.006": "HTML Smuggling",
  "T1027.007": "Dynamic API Resolution",
  "T1027.008": "Stripped Payloads",
  "T1027.009": "Embedded Payloads",
  "T1027.010": "Command Obfuscation",
  "T1027.011": "Fileless Storage",
  "T1027.012": "LNK Icon Smuggling",
  "T1027.013": "Encrypted/Encoded File",
  "T1027.014": "Polymorphic Code",
  "T1027.015": "Compression",
  "T1027.016": "Junk Code Insertion",
  "T1027.017": "SVG Smuggling",
  "T1027.018": "Invisible Unicode",
  "T1029": ["Scheduled Transfer","exfiltration"],
  "T1030": ["Data Transfer Size Limits","exfiltration"],
  "T1033": ["System Owner/User Discovery","discovery"],
  "T1036": ["Masquerading","stealth"],
  "T1036.001": "Invalid Code Signature",
  "T1036.002": "Right-to-Left Override",
  "T1036.003": "Rename Legitimate Utilities",
  "T1036.004": "Masquerade Task or Service",
  "T1036.005": "Match Legitimate Resource Name or Location",
  "T1036.006": "Space after Filename",
  "T1036.007": "Double File Extension",
  "T1036.008": "Masquerade File Type",
  "T1036.009": "Break Process Trees",
  "T1036.010": "Masquerade Account Name",
  "T1036.011": "Overwrite Process Arguments",
  "T1036.012": "Browser Fingerprint",
  "T1037": ["Boot or Logon Initialization Scripts","persistence,privilege-escalation"],
  "T1037.001": "Logon Script (Windows)",
  "T1037.002": "Login Hook",
  "T1037.003": "Network Logon Script",
  "T1037.004": "RC Scripts",
  "T1037.005": "Startup Items",
  "T1039": ["Data from Network Shared Drive","collection"],
  "T1040": ["Network Sniffing","credential-access,discovery"],
  "T1041": ["Exfiltration Over C2 Channel","exfiltration"],
  "T1046": ["Network Service Discovery","discovery"],
  "T1047": ["Windows Management Instrumentation","execution"],
  "T1048": ["Exfiltration Over Alternative Protocol","exfiltration"],
  "T1048.001": "Exfiltration Over Symmetric Encrypted Non-C2 Protocol",
  "T1048.002": "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
  "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
  "T1049": ["System Network Connections Discovery","discovery"],
  "T1052": ["Exfiltration Over Physical Medium","exfiltration"],
  "T1052.001": "Exfiltration over USB",
  "T1053": ["Scheduled Task/Job","execution,persistence,privilege-escalation"],
  "T1053.002": "At",
  "T1053.003": "Cron",
  "T1053.005": "Scheduled Task",
  "T1053.006": "Systemd Timers",
  "T1053.007": "Container Orchestration Job",
  "T1055": ["Process Injection","stealth,privilege-escalation"],
  "T1055.001": "Dynamic-link Library Injection",
  "T1055.002": "Portable Executable Injection",
  "T1055.003": "Thread Execution Hijacking",
  "T1055.004": "Asynchronous Procedure Call",
  "T1055.005": "Thread Local Storage",
  "T1055.008": "Ptrace System Calls",
  "T1055.009": "Proc Memory",
  "T1055.011": "Extra Window Memory Injection",
  "T1055.012": "Process Hollowing",
  "T1055.013": "Process Doppelgänging",
  "T1055.014": "VDSO Hijacking",
  "T1055.015": "ListPlanting",
  "T1056": ["Input Capture","collection,credential-access"],
  "T1056.001": "Keylogging",
  "T1056.002": "GUI Input Capture",
  "T1056.003": "Web Portal Capture",
  "T1056.004": "Credential API Hooking",
  "T1057": ["Process Discovery","discovery"],
  "T1059": ["Command and Scripting Interpreter","execution"],
  "T1059.001": "PowerShell",
  "T1059.002": "AppleScript",
  "T1059.003": "Windows Command Shell",
  "T1059.004": "Unix Shell",
  "T1059.005": "Visual Basic",
  "T1059.006": "Python",
  "T1059.007": "JavaScript",
  "T1059.008": "Network Device CLI",
  "T1059.009": "Cloud API",
  "T1059.010": "AutoHotKey & AutoIT",
  "T1059.011": "Lua",
  "T1059.012": "Hypervisor CLI",
  "T1059.013": "Container CLI/API",
  "T1068": ["Exploitation for Privilege Escalation","privilege-escalation"],
  "T1069": ["Permission Groups Discovery","discovery"],
  "T1069.001": "Local Groups",
  "T1069.002": "Domain Groups",
  "T1069.003": "Cloud Groups",
  "T1070": ["Indicator Removal","stealth"],
  "T1070.003": "Clear Command History",
  "T1070.004": "File Deletion",
  "T1070.005": "Network Share Connection Removal",
  "T1070.006": "Timestomp",
  "T1070.007": "Clear Network Connection History and Configurations",
  "T1070.008": "Clear Mailbox Data",
  "T1070.009": "Clear Persistence",
  "T1070.010": "Relocate Malware",
  "T1071": ["Application Layer Protocol","command-and-control"],
  "T1071.001": "Web Protocols",
  "T1071.002": "File Transfer Protocols",
  "T1071.003": "Mail Protocols",
  "T1071.004": "DNS",
  "T1071.005": "Publish/Subscribe Protocols",
  "T1072": ["Software Deployment Tools","execution,lateral-movement"],
  "T1074": ["Data Staged","collection"],
  "T1074.001": "Local Data Staging",
  "T1074.002": "Remote Data Staging",
  "T1078": ["Valid Accounts","stealth,persistence,privilege-escalation,initial-access"],
  "T1078.001": "Default Accounts",
  "T1078.002": "Domain Accounts",
  "T1078.003": "Local Accounts",
  "T1078.004": "Cloud Accounts",
  "T1080": ["Taint Shared Content","lateral-movement"],
  "T1082": ["System Information Discovery","discovery"],
  "T1083": ["File and Directory Discovery","discovery"],
  "T1087": ["Account Discovery","discovery"],
  "T1087.001": "Local Account",
  "T1087.002": "Domain Account",
  "T1087.003": "Email Account",
  "T1087.004": "Cloud Account",
  "T1090": ["Proxy","command-and-control"],
  "T1090.001": "Internal Proxy",
  "T1090.002": "External Proxy",
  "T1090.003": "Multi-hop Proxy",
  "T1090.004": "Domain Fronting",
  "T1091": ["Replication Through Removable Media","lateral-movement,initial-access"],
  "T1092": ["Communication Through Removable Media","command-and-control"],
  "T1095": ["Non-Application Layer Protocol","command-and-control"],
  "T1098": ["Account Manipulation","persistence,privilege-escalation"],
  "T1098.001": "Additional Cloud Credentials",
  "T1098.002": "Additional Email Delegate Permissions",
  "T1098.003": "Additional Cloud Roles",
  "T1098.004": "SSH Authorized Keys",
  "T1098.005": "Device Registration",
  "T1098.006": "Additional Container Cluster Roles",
  "T1098.007": "Additional Local or Domain Groups",
  "T1102": ["Web Service","command-and-control"],
  "T1102.001": "Dead Drop Resolver",
  "T1102.002": "Bidirectional Communication",
  "T1102.003": "One-Way Communication",
  "T1104": ["Multi-Stage Channels","command-and-control"],
  "T1105": ["Ingress Tool Transfer","command-and-control"],
  "T1106": ["Native API","execution"],
  "T1110": ["Brute Force","credential-access"],
  "T1110.001": "Password Guessing",
  "T1110.002": "Password Cracking",
  "T1110.003": "Password Spraying",
  "T1110.004": "Credential Stuffing",
  "T1111": ["Multi-Factor Authentication Interception","credential-access"],
  "T1112": ["Modify Registry","defense-impairment,persistence"],
  "T1113": ["Screen Capture","collection"],
  "T1114": ["Email Collection","collection"],
  "T1114.001": "Local Email Collection",
  "T1114.002": "Remote Email Collection",
  "T1114.003": "Email Forwarding Rule",
  "T1115": ["Clipboard Data","collection"],
  "T1119": ["Automated Collection","collection"],
  "T1120": ["Peripheral Device Discovery","discovery"],
  "T1123": ["Audio Capture","collection"],
  "T1124": ["System Time Discovery","discovery"],
  "T1125": ["Video Capture","collection"],
  "T1127": ["Trusted Developer Utilities Proxy Execution","stealth,execution"],
  "T1127.001": "MSBuild",
  "T1127.002": "ClickOnce",
  "T1127.003": "JamPlus",
  "T1129": ["Shared Modules","execution"],
  "T1132": ["Data Encoding","command-and-control"],
  "T1132.001": "Standard Encoding",
  "T1132.002": "Non-Standard Encoding",
  "T1133": ["External Remote Services","persistence,initial-access"],
  "T1134": ["Access Token Manipulation","stealth,privilege-escalation"],
  "T1134.001": "Token Impersonation/Theft",
  "T1134.002": "Create Process with Token",
  "T1134.003": "Make and Impersonate Token",
  "T1134.004": "Parent PID Spoofing",
  "T1134.005": "SID-History Injection",
  "T1135": ["Network Share Discovery","discovery"],
  "T1136": ["Create Account","persistence"],
  "T1136.001": "Local Account",
  "T1136.002": "Domain Account",
  "T1136.003": "Cloud Account",
  "T1137": ["Office Application Startup","persistence"],
  "T1137.001": "Office Template Macros",
  "T1137.002": "Office Test",
  "T1137.003": "Outlook Forms",
  "T1137.004": "Outlook Home Page",
  "T1137.005": "Outlook Rules",
  "T1137.006": "Add-ins",
  "T1140": ["Deobfuscate/Decode Files or Information","stealth"],
  "T1176": ["Software Extensions","persistence"],
  "T1176.001": "Browser Extensions",
  "T1176.002": "IDE Extensions",
  "T1185": ["Browser Session Hijacking","collection"],
  "T1187": ["Forced Authentication","credential-access"],
  "T1189": ["Drive-by Compromise","initial-access"],
  "T1190": ["Exploit Public-Facing Application","initial-access"],
  "T1195": ["Supply Chain Compromise","initial-access"],
  "T1195.001": "Compromise Software Dependencies and Development Tools",
  "T1195.002": "Compromise Software Supply Chain",
  "T1195.003": "Compromise Hardware Supply Chain",
  "T1197": ["BITS Jobs","stealth,persistence,execution"],
  "T1199": ["Trusted Relationship","initial-access"],
  "T1200": ["Hardware Additions","initial-access"],
  "T1201": ["Password Policy Discovery","discovery"],
  "T1202": ["Indirect Command Execution","stealth"],
  "T1203": ["Exploitation for Client Execution","execution"],
  "T1204": ["User Execution","execution"],
  "T1204.001": "Malicious Link",
  "T1204.002": "Malicious File",
  "T1204.003": "Malicious Image",
  "T1204.004": "Malicious Copy and Paste",
  "T1204.005": "Malicious Library",
  "T1205": ["Traffic Signaling","stealth,persistence,command-and-control"],
  "T1205.001": "Port Knocking",
  "T1205.002": "Socket Filters",
  "T1207": ["Rogue Domain Controller","defense-impairment"],
  "T1210": ["Exploitation of Remote Services","lateral-movement"],
  "T1211": ["Exploitation for Stealth","stealth"],
  "T1212": ["Exploitation for Credential Access","credential-access"],
  "T1213": ["Data from Information Repositories","collection"],
  "T1213.001": "Confluence",
  "T1213.002": "Sharepoint",
  "T1213.003": "Code Repositories",
  "T1213.004": "Customer Relationship Management Software",
  "T1213.005": "Messaging Applications",
  "T1213.006": "Databases",
  "T1216": ["System Script Proxy Execution","stealth"],
  "T1216.001": "PubPrn",
  "T1216.002": "SyncAppvPublishingServer",
  "T1217": ["Browser Information Discovery","discovery"],
  "T1218": ["System Binary Proxy Execution","stealth"],
  "T1218.001": "Compiled HTML File",
  "T1218.002": "Control Panel",
  "T1218.003": "CMSTP",
  "T1218.004": "InstallUtil",
  "T1218.005": "Mshta",
  "T1218.007": "Msiexec",
  "T1218.008": "Odbcconf",
  "T1218.009": "Regsvcs/Regasm",
  "T1218.010": "Regsvr32",
  "T1218.011": "Rundll32",
  "T1218.012": "Verclsid",
  "T1218.013": "Mavinject",
  "T1218.014": "MMC",
  "T1218.015": "Electron Applications",
  "T1219": ["Remote Access Tools","command-and-control"],
  "T1219.001": "IDE Tunneling",
  "T1219.002": "Remote Desktop Software",
  "T1219.003": "Remote Access Hardware",
  "T1220": ["XSL Script Processing","stealth"],
  "T1221": ["Template Injection","stealth"],
  "T1222": ["File and Directory Permissions Modification","defense-impairment"],
  "T1222.001": "Windows Permissions",
  "T1222.002": "Linux and Mac Permissions",
  "T1480": ["Execution Guardrails","stealth"],
  "T1480.001": "Environmental Keying",
  "T1480.002": "Mutual Exclusion",
  "T1482": ["Domain Trust Discovery","discovery"],
  "T1484": ["Domain or Tenant Policy Modification","defense-impairment,privilege-escalation"],
  "T1484.001": "Group Policy Modification",
  "T1484.002": "Trust Modification",
  "T1485": ["Data Destruction","impact"],
  "T1485.001": "Lifecycle-Triggered Deletion",
  "T1486": ["Data Encrypted for Impact","impact"],
  "T1489": ["Service Stop","impact"],
  "T1490": ["Inhibit System Recovery","impact"],
  "T1491": ["Defacement","impact"],
  "T1491.001": "Internal Defacement",
  "T1491.002": "External Defacement",
  "T1495": ["Firmware Corruption","impact"],
  "T1496": ["Resource Hijacking","impact"],
  "T1496.001": "Compute Hijacking",
  "T1496.002": "Bandwidth Hijacking",
  "T1496.003": "SMS Pumping",
  "T1496.004": "Cloud Service Hijacking",
  "T1497": ["Virtualization/Sandbox Evasion","stealth,discovery"],
  "T1497.001": "System Checks",
  "T1497.002": "User Activity Based Checks",
  "T1497.003": "Time Based Checks",
  "T1498": ["Network Denial of Service","impact"],
  "T1498.001": "Direct Network Flood",
  "T1498.002": "Reflection Amplification",
  "T1499": ["Endpoint Denial of Service","impact"],
  "T1499.001": "OS Exhaustion Flood",
  "T1499.002": "Service Exhaustion Flood",
  "T1499.003": "Application Exhaustion Flood",
  "T1499.004": "Application or System Exploitation",
  "T1505": ["Server Software Component","persistence"],
  "T1505.001": "SQL Stored Procedures",
  "T1505.002": "Transport Agent",
  "T1505.003": "Web Shell",
  "T1505.004": "IIS Components",
  "T1505.005": "Terminal Services DLL",
  "T1505.006": "vSphere Installation Bundles",
  "T1518": ["Software Discovery","discovery"],
  "T1518.001": "Security Software Discovery",
  "T1518.002": "Backup Software Discovery",
  "T1525": ["Implant Internal Image","persistence"],
  "T1526": ["Cloud Service Discovery","discovery"],
  "T1528": ["Steal Application Access Token","credential-access"],
  "T1529": ["System Shutdown/Reboot","impact"],
  "T1530": ["Data from Cloud Storage","collection"],
  "T1531": ["Account Access Removal","impact"],
  "T1534": ["Internal Spearphishing","lateral-movement"],
  "T1535": ["Unused/Unsupported Cloud Regions","stealth"],
  "T1537": ["Transfer Data to Cloud Account","exfiltration"],
  "T1538": ["Cloud Service Dashboard","discovery"],
  "T1539": ["Steal Web Session Cookie","credential-access"],
  "T1542": ["Pre-OS Boot","stealth,persistence"],
  "T1542.001": "System Firmware",
  "T1542.002": "Component Firmware",
  "T1542.003": "Bootkit",
  "T1542.004": "ROMMONkit",
  "T1542.005": "TFTP Boot",
  "T1543": ["Create or Modify System Process","persistence,privilege-escalation"],
  "T1543.001": "Launch Agent",
  "T1543.002": "Systemd Service",
  "T1543.003": "Windows Service",
  "T1543.004": "Launch Daemon",
  "T1543.005": "Container Service",
  "T1546": ["Event Triggered Execution","privilege-escalation,persistence"],
  "T1546.001": "Change Default File Association",
  "T1546.002": "Screensaver",
  "T1546.003": "Windows Management Instrumentation Event Subscription",
  "T1546.004": "Unix Shell Configuration Modification",
  "T1546.005": "Trap",
  "T1546.006": "LC_LOAD_DYLIB Addition",
  "T1546.007": "Netsh Helper DLL",
  "T1546.008": "Accessibility Features",
  "T1546.009": "AppCert DLLs",
  "T1546.010": "AppInit DLLs",
  "T1546.011": "Application Shimming",
  "T1546.012": "Image File Execution Options Injection",
  "T1546.013": "PowerShell Profile",
  "T1546.014": "Emond",
  "T1546.015": "Component Object Model Hijacking",
  "T1546.016": "Installer Packages",
  "T1546.017": "Udev Rules",
  "T1546.018": "Python Startup Hooks",
  "T1547": ["Boot or Logon Autostart Execution","persistence,privilege-escalation"],
  "T1547.001": "Registry Run Keys / Startup Folder",
  "T1547.002": "Authentication Package",
  "T1547.003": "Time Providers",
  "T1547.004": "Winlogon Helper DLL",
  "T1547.005": "Security Support Provider",
  "T1547.006": "Kernel Modules and Extensions",
  "T1547.007": "Re-opened Applications",
  "T1547.008": "LSASS Driver",
  "T1547.009": "Shortcut Modification",
  "T1547.010": "Port Monitors",
  "T1547.012": "Print Processors",
  "T1547.013": "XDG Autostart Entries",
  "T1547.014": "Active Setup",
  "T1547.015": "Login Items",
  "T1548": ["Abuse Elevation Control Mechanism","privilege-escalation"],
  "T1548.001": "Setuid and Setgid",
  "T1548.002": "Bypass User Account Control",
  "T1548.003": "Sudo and Sudo Caching",
  "T1548.004": "Elevated Execution with Prompt",
  "T1548.005": "Temporary Elevated Cloud Access",
  "T1548.006": "TCC Manipulation",
  "T1550": ["Use Alternate Authentication Material","lateral-movement"],
  "T1550.001": "Application Access Token",
  "T1550.002": "Pass the Hash",
  "T1550.003": "Pass the Ticket",
  "T1550.004": "Web Session Cookie",
  "T1552": ["Unsecured Credentials","credential-access"],
  "T1552.001": "Credentials In Files",
  "T1552.002": "Credentials in Registry",
  "T1552.003": "Shell History",
  "T1552.004": "Private Keys",
  "T1552.005": "Cloud Instance Metadata API",
  "T1552.006": "Group Policy Preferences",
  "T1552.007": "Container API",
  "T1552.008": "Chat Messages",
  "T1553": ["Subvert Trust Controls","defense-impairment"],
  "T1553.001": "Gatekeeper Bypass",
  "T1553.002": "Code Signing",
  "T1553.003": "SIP and Trust Provider Hijacking",
  "T1553.004": "Install Root Certificate",
  "T1553.005": "Mark-of-the-Web Bypass",
  "T1553.006": "Code Signing Policy Modification",
  "T1554": ["Compromise Host Software Binary","persistence"],
  "T1555": ["Credentials from Password Stores","credential-access"],
  "T1555.001": "Keychain",
  "T1555.002": "Securityd Memory",
  "T1555.003": "Credentials from Web Browsers",
  "T1555.004": "Windows Credential Manager",
  "T1555.005": "Password Managers",
  "T1555.006": "Cloud Secrets Management Stores",
  "T1556": ["Modify Authentication Process","defense-impairment,persistence,credential-access"],
  "T1556.001": "Domain Controller Authentication",
  "T1556.002": "Password Filter DLL",
  "T1556.003": "Pluggable Authentication Modules",
  "T1556.004": "Network Device Authentication",
  "T1556.005": "Reversible Encryption",
  "T1556.006": "Multi-Factor Authentication",
  "T1556.007": "Hybrid Identity",
  "T1556.008": "Network Provider DLL",
  "T1556.009": "Conditional Access Policies",
  "T1557": ["Adversary-in-the-Middle","credential-access,collection"],
  "T1557.001": "Name Resolution Poisoning and SMB Relay",
  "T1557.002": "ARP Cache Poisoning",
  "T1557.003": "DHCP Spoofing",
  "T1557.004": "Evil Twin",
  "T1558": ["Steal or Forge Kerberos Tickets","credential-access"],
  "T1558.001": "Golden Ticket",
  "T1558.002": "Silver Ticket",
  "T1558.003": "Kerberoasting",
  "T1558.004": "AS-REP Roasting",
  "T1558.005": "Ccache Files",
  "T1559": ["Inter-Process Communication","execution"],
  "T1559.001": "Component Object Model",
  "T1559.002": "Dynamic Data Exchange",
  "T1559.003": "XPC Services",
  "T1560": ["Archive Collected Data","collection"],
  "T1560.001": "Archive via Utility",
  "T1560.002": "Archive via Library",
  "T1560.003": "Archive via Custom Method",
  "T1561": ["Disk Wipe","impact"],
  "T1561.001": "Disk Content Wipe",
  "T1561.002": "Disk Structure Wipe",
  "T1563": ["Remote Service Session Hijacking","lateral-movement"],
  "T1563.001": "SSH Hijacking",
  "T1563.002": "RDP Hijacking",
  "T1564": ["Hide Artifacts","stealth"],
  "T1564.001": "Hidden Files and Directories",
  "T1564.002": "Hidden Users",
  "T1564.003": "Hidden Window",
  "T1564.004": "NTFS File Attributes",
  "T1564.005": "Hidden File System",
  "T1564.006": "Run Virtual Instance",
  "T1564.007": "VBA Stomping",
  "T1564.008": "Email Hiding Rules",
  "T1564.009": "Resource Forking",
  "T1564.010": "Process Argument Spoofing",
  "T1564.011": "Ignore Process Interrupts",
  "T1564.012": "File/Path Exclusions",
  "T1564.013": "Bind Mounts",
  "T1564.014": "Extended Attributes",
  "T1565": ["Data Manipulation","impact"],
  "T1565.001": "Stored Data Manipulation",
  "T1565.002": "Transmitted Data Manipulation",
  "T1565.003": "Runtime Data Manipulation",
  "T1566": ["Phishing","initial-access"],
  "T1566.001": "Spearphishing Attachment",
  "T1566.002": "Spearphishing Link",
  "T1566.003": "Spearphishing via Service",
  "T1566.004": "Spearphishing Voice",
  "T1567": ["Exfiltration Over Web Service","exfiltration"],
  "T1567.001": "Exfiltration to Code Repository",
  "T1567.002": "Exfiltration to Cloud Storage",
  "T1567.003": "Exfiltration to Text Storage Sites",
  "T1567.004": "Exfiltration Over Webhook",
  "T1568": ["Dynamic Resolution","command-and-control"],
  "T1568.001": "Fast Flux DNS",
  "T1568.002": "Domain Generation Algorithms",
  "T1568.003": "DNS Calculation",
  "T1569": ["System Services","execution"],
  "T1569.001": "Launchctl",
  "T1569.002": "Service Execution",
  "T1569.003": "Systemctl",
  "T1570": ["Lateral Tool Transfer","lateral-movement"],
  "T1571": ["Non-Standard Port","command-and-control"],
  "T1572": ["Protocol Tunneling","command-and-control"],
  "T1573": ["Encrypted Channel","command-and-control"],
  "T1573.001": "Symmetric Cryptography",
  "T1573.002": "Asymmetric Cryptography",
  "T1574": ["Hijack Execution Flow","stealth,execution"],
  "T1574.001": "DLL",
  "T1574.004": "Dylib Hijacking",
  "T1574.005": "Executable Installer File Permissions Weakness",
  "T1574.006": "Dynamic Linker Hijacking",
  "T1574.007": "Path Interception by PATH Environment Variable",
  "T1574.008": "Path Interception by Search Order Hijacking",
  "T1574.009": "Path Interception by Unquoted Path",
  "T1574.010": "Services File Permissions Weakness",
  "T1574.011": "Services Registry Permissions Weakness",
  "T1574.012": "COR_PROFILER",
  "T1574.013": "KernelCallbackTable",
  "T1574.014": "AppDomainManager",
  "T1578": ["Modify Cloud Compute Infrastructure","defense-impairment"],
  "T1578.001": "Create Snapshot",
  "T1578.002": "Create Cloud Instance",
  "T1578.003": "Delete Cloud Instance",
  "T1578.004": "Revert Cloud Instance",
  "T1578.005": "Modify Cloud Compute Configurations",
  "T1580": ["Cloud Infrastructure Discovery","discovery"],
  "T1583": ["Acquire Infrastructure","resource-development"],
  "T1583.001": "Domains",
  "T1583.002": "DNS Server",
  "T1583.003": "Virtual Private Server",
  "T1583.004": "Server",
  "T1583.005": "Botnet",
  "T1583.006": "Web Services",
  "T1583.007": "Serverless",
  "T1583.008": "Malvertising",
  "T1584": ["Compromise Infrastructure","resource-development"],
  "T1584.001": "Domains",
  "T1584.002": "DNS Server",
  "T1584.003": "Virtual Private Server",
  "T1584.004": "Server",
  "T1584.005": "Botnet",
  "T1584.006": "Web Services",
  "T1584.007": "Serverless",
  "T1584.008": "Network Devices",
  "T1585": ["Establish Accounts","resource-development"],
  "T1585.001": "Social Media Accounts",
  "T1585.002": "Email Accounts",
  "T1585.003": "Cloud Accounts",
  "T1586": ["Compromise Accounts","resource-development"],
  "T1586.001": "Social Media Accounts",
  "T1586.002": "Email Accounts",
  "T1586.003": "Cloud Accounts",
  "T1587": ["Develop Capabilities","resource-development"],
  "T1587.001": "Malware",
  "T1587.002": "Code Signing Certificates",
  "T1587.003": "Digital Certificates",
  "T1587.004": "Exploits",
  "T1588": ["Obtain Capabilities","resource-development"],
  "T1588.001": "Malware",
  "T1588.002": "Tool",
  "T1588.003": "Code Signing Certificates",
  "T1588.004": "Digital Certificates",
  "T1588.005": "Exploits",
  "T1588.006": "Vulnerabilities",
  "T1588.007": "Artificial Intelligence",
  "T1589": ["Gather Victim Identity Information","reconnaissance"],
  "T1589.001": "Credentials",
  "T1589.002": "Email Addresses",
  "T1589.003": "Employee Names",
  "T1590": ["Gather Victim Network Information","reconnaissance"],
  "T1590.001": "Domain Properties",
  "T1590.002": "DNS",
  "T1590.003": "Network Trust Dependencies",
  "T1590.004": "Network Topology",
  "T1590.005": "IP Addresses",
  "T1590.006": "Network Security Appliances",
  "T1591": ["Gather Victim Org Information","reconnaissance"],
  "T1591.001": "Determine Physical Locations",
  "T1591.002": "Business Relationships",
  "T1591.003": "Identify Business Tempo",
  "T1591.004": "Identify Roles",
  "T1592": ["Gather Victim Host Information","reconnaissance"],
  "T1592.001": "Hardware",
  "T1592.002": "Software",
  "T1592.003": "Firmware",
  "T1592.004": "Client Configurations",
  "T1593": ["Search Open Websites/Domains","reconnaissance"],
  "T1593.001": "Social Media",
  "T1593.002": "Search Engines",
  "T1593.003": "Code Repositories",
  "T1594": ["Search Victim-Owned Websites","reconnaissance"],
  "T1595": ["Active Scanning","reconnaissance"],
  "T1595.001": "Scanning IP Blocks",
  "T1595.002": "Vulnerability Scanning",
  "T1595.003": "Wordlist Scanning",
  "T1596": ["Search Open Technical Databases","reconnaissance"],
  "T1596.001": "DNS/Passive DNS",
  "T1596.002": "WHOIS",
  "T1596.003": "Digital Certificates",
  "T1596.004": "CDNs",
  "T1596.005": "Scan Databases",
  "T1597": ["Search Closed Sources","reconnaissance"],
  "T1597.001": "Threat Intel Vendors",
  "T1597.002": "Purchase Technical Data",
  "T1598": ["Phishing for Information","reconnaissance"],
  "T1598.001": "Spearphishing Service",
  "T1598.002": "Spearphishing Attachment",
  "T1598.003": "Spearphishing Link",
  "T1598.004": "Spearphishing Voice",
  "T1599": ["Network Boundary Bridging","defense-impairment"],
  "T1599.001": "Network Address Translation Traversal",
  "T1600": ["Weaken Encryption","defense-impairment"],
  "T1600.001": "Reduce Key Space",
  "T1600.002": "Disable Crypto Hardware",
  "T1601": ["Modify System Image","defense-impairment"],
  "T1601.001": "Patch System Image",
  "T1601.002": "Downgrade System Image",
  "T1602": ["Data from Configuration Repository","collection"],
  "T1602.001": "SNMP (MIB Dump)",
  "T1602.002": "Network Device Configuration Dump",
  "T1606": ["Forge Web Credentials","credential-access"],
  "T1606.001": "Web Cookies",
  "T1606.002": "SAML Tokens",
  "T1608": ["Stage Capabilities","resource-development"],
  "T1608.001": "Upload Malware",
  "T1608.002": "Upload Tool",
  "T1608.003": "Install Digital Certificate",
  "T1608.004": "Drive-by Target",
  "T1608.005": "Link Target",
  "T1608.006": "SEO Poisoning",
  "T1609": ["Container Administration Command","execution"],
  "T1610": ["Deploy Container","execution"],
  "T1611": ["Escape to Host","privilege-escalation"],
  "T1612": ["Build Image on Host","stealth"],
  "T1613": ["Container and Resource Discovery","discovery"],
  "T1614": ["System Location Discovery","discovery"],
  "T1614.001": "System Language Discovery",
  "T1615": ["Group Policy Discovery","discovery"],
  "T1619": ["Cloud Storage Object Discovery","discovery"],
  "T1620": ["Reflective Code Loading","stealth"],
  "T1621": ["Multi-Factor Authentication Request Generation","credential-access"],
  "T1622": ["Debugger Evasion","stealth,discovery"],
  "T1647": ["Plist File Modification","defense-impairment"],
  "T1648": ["Serverless Execution","execution"],
  "T1649": ["Steal or Forge Authentication Certificates","credential-access"],
  "T1650": ["Acquire Access","resource-development"],
  "T1651": ["Cloud Administration Command","execution"],
  "T1652": ["Device Driver Discovery","discovery"],
  "T1653": ["Power Settings","persistence"],
  "T1654": ["Log Enumeration","discovery"],
  "T1657": ["Financial Theft","impact"],
  "T1659": ["Content Injection","initial-access,command-and-control"],
  "T1665": ["Hide Infrastructure","command-and-control"],
  "T1666": ["Modify Cloud Resource Hierarchy","defense-impairment"],
  "T1667": ["Email Bombing","impact"],
  "T1668": ["Exclusive Control","persistence"],
  "T1669": ["Wi-Fi Networks","initial-access"],
  "T1671": ["Cloud Application Integration","persistence"],
  "T1673": ["Virtual Machine Discovery","discovery"],
  "T1674": ["Input Injection","execution"],
  "T1675": ["ESXi Administration Command","execution"],
  "T1677": ["Poisoned Pipeline Execution","execution"],
  "T1678": ["Delay Execution","stealth"],
  "T1679": ["Selective Exclusion","stealth"],
  "T1680": ["Local Storage Discovery","discovery"],
  "T1681": ["Search Threat Vendor Data","reconnaissance"],
  "T1682": ["Query Public AI Services","reconnaissance"],
  "T1683": ["Generate Content","resource-development"],
  "T1683.001": "Written Content",
  "T1683.002": "Audio-Visual Content",
  "T1684": ["Social Engineering","stealth"],
  "T1684.001": "Impersonation",
  "T1684.002": "Email Spoofing",
  "T1685": ["Disable or Modify Tools","defense-impairment"],
  "T1685.001": "Disable or Modify Windows Event Log",
  "T1685.002": "Disable or Modify Cloud Log",
  "T1685.003": "Modify or Spoof Tool UI",
  "T1685.004": "Disable or Modify Linux Audit System Log",
  "T1685.005": "Clear Windows Event Logs",
  "T1685.006": "Clear Linux or Mac System Logs",
  "T1686": ["Disable or Modify System Firewall","defense-impairment"],
  "T1686.001": "Cloud Firewall",
  "T1686.002": "Network Device Firewall",
  "T1686.003": "Windows Host Firewall",
  "T1687": ["Exploitation for Defense Impairment","defense-impairment"],
  "T1688": ["Safe Mode Boot","defense-impairment"],
  "T1689": ["Downgrade Attack","defense-impairment"],
  "T1690": ["Prevent Command History Logging","defense-impairment"],
};
const isAttackId = (t) => /^T\d{4}(\.\d{3})?$/.test(String(t || "").toUpperCase().trim());
// id ("T1059" or "T1059.001") → { id, parent, name, parentName, tactics:[[TAxxxx, name, short]], known }
const attackLookup = (rawId) => {
  const id = String(rawId || "").toUpperCase().trim();
  const parent = id.split(".")[0];
  const p = ATTACK_TECH[parent];
  const own = ATTACK_TECH[id];
  const shorts = Array.isArray(p) ? String(p[1] || "").split(",").filter(Boolean) : [];
  const tactics = ATTACK_TACTICS.filter((t) => shorts.includes(t[2]));
  return {
    id, parent,
    name: Array.isArray(own) ? own[0] : (typeof own === "string" ? own : null),
    parentName: Array.isArray(p) ? p[0] : null,
    tactics, known: !!(own || p),
  };
};

// ============================================================
//  Registrable domain extraction (public suffix aware)
//  "evil.co.uk" → "evil.co.uk" (not "co.uk")
//  "sub.evil.com" → "evil.com"
//  Covers the multi-part suffixes seen in threat intel. The full
//  Public Suffix List has ~9k entries; this is the practical subset.
// ============================================================
const MULTI_PART_SUFFIXES = new Set([
  // United Kingdom
  "co.uk","org.uk","me.uk","ltd.uk","plc.uk","net.uk","sch.uk","ac.uk","gov.uk","nhs.uk","police.uk","mod.uk",
  // Australia
  "com.au","net.au","org.au","edu.au","gov.au","asn.au","id.au",
  // Brazil
  "com.br","net.br","org.br","gov.br","edu.br","art.br","blog.br",
  // Japan
  "co.jp","or.jp","ne.jp","ac.jp","ad.jp","ed.jp","go.jp","gr.jp","lg.jp",
  // China
  "com.cn","net.cn","org.cn","gov.cn","edu.cn","ac.cn",
  // India
  "co.in","net.in","org.in","gen.in","firm.in","ind.in","gov.in","ac.in","edu.in","res.in",
  // South Africa
  "co.za","net.za","org.za","gov.za","ac.za","web.za",
  // New Zealand
  "co.nz","net.nz","org.nz","govt.nz","ac.nz","school.nz","geek.nz","kiwi.nz",
  // South Korea
  "co.kr","or.kr","ne.kr","re.kr","pe.kr","go.kr","ac.kr","hs.kr","ms.kr","es.kr",
  // Mexico / LatAm
  "com.mx","net.mx","org.mx","gob.mx","edu.mx",
  "com.ar","net.ar","org.ar","gob.ar","edu.ar",
  "com.co","net.co","org.co","gov.co","edu.co",
  "com.pe","net.pe","org.pe","gob.pe","edu.pe",
  "com.ve","net.ve","org.ve","gob.ve","edu.ve",
  "com.ec","net.ec","org.ec","gob.ec","edu.ec",
  "com.uy","net.uy","org.uy","gub.uy","edu.uy",
  // Europe
  "com.es","org.es","nom.es","gob.es","edu.es",
  "com.pl","net.pl","org.pl","gov.pl","edu.pl","waw.pl","info.pl",
  "com.pt","net.pt","org.pt","gov.pt","edu.pt",
  "com.gr","net.gr","org.gr","gov.gr","edu.gr",
  "com.tr","net.tr","org.tr","gov.tr","edu.tr","bel.tr","k12.tr",
  "com.ua","net.ua","org.ua","gov.ua","edu.ua","kiev.ua",
  "com.ru","net.ru","org.ru","edu.ru","gov.ru","msk.ru","spb.ru",
  "co.rs","org.rs","edu.rs","gov.rs","in.rs",
  "com.hr","from.hr","iz.hr","name.hr",
  "com.cy","net.cy","org.cy","gov.cy","ac.cy",
  "com.mt","net.mt","org.mt","gov.mt","edu.mt",
  // Asia-Pacific
  "com.sg","net.sg","org.sg","gov.sg","edu.sg","per.sg",
  "com.my","net.my","org.my","gov.my","edu.my","mil.my","name.my",
  "com.hk","net.hk","org.hk","gov.hk","edu.hk","idv.hk",
  "com.tw","net.tw","org.tw","gov.tw","edu.tw","idv.tw","game.tw",
  "com.ph","net.ph","org.ph","gov.ph","edu.ph","ngo.ph",
  "co.th","in.th","go.th","ac.th","net.th","or.th","mi.th",
  "com.vn","net.vn","org.vn","gov.vn","edu.vn","ac.vn","biz.vn",
  "co.id","net.id","or.id","go.id","ac.id","sch.id","web.id","my.id",
  "com.pk","net.pk","org.pk","gov.pk","edu.pk","biz.pk","web.pk",
  "com.bd","net.bd","org.bd","gov.bd","edu.bd","ac.bd",
  "com.np","net.np","org.np","gov.np","edu.np",
  "com.lk","net.lk","org.lk","gov.lk","edu.lk","ac.lk",
  // Middle East
  "com.sa","net.sa","org.sa","gov.sa","edu.sa","med.sa","pub.sa",
  "co.ae","net.ae","org.ae","gov.ae","ac.ae","sch.ae","mil.ae",
  "co.il","net.il","org.il","gov.il","ac.il","k12.il","muni.il",
  "com.qa","net.qa","org.qa","gov.qa","edu.qa","mil.qa",
  "com.kw","net.kw","org.kw","gov.kw","edu.kw",
  "com.bh","net.bh","org.bh","gov.bh","edu.bh",
  "com.om","net.om","org.om","gov.om","edu.om","ac.om",
  "com.jo","net.jo","org.jo","gov.jo","edu.jo",
  "com.lb","net.lb","org.lb","gov.lb","edu.lb",
  "com.eg","net.eg","org.eg","gov.eg","edu.eg","sci.eg",
  // Africa
  "com.ng","net.ng","org.ng","gov.ng","edu.ng","sch.ng",
  "co.ke","ne.ke","or.ke","go.ke","ac.ke","sc.ke","me.ke",
  "com.gh","net.gh","org.gh","gov.gh","edu.gh",
  "co.tz","ne.tz","or.tz","go.tz","ac.tz","sc.tz",
  "co.ug","ne.ug","or.ug","go.ug","ac.ug","sc.ug",
  "com.dz","net.dz","org.dz","gov.dz","edu.dz",
  "co.ma","net.ma","org.ma","gov.ma","ac.ma",
  "com.tn","net.tn","org.tn","gov.tn","edu.tn","ens.tn",
  // Other
  "com.pa","net.pa","org.pa","gob.pa","edu.pa",
  "com.do","net.do","org.do","gob.do","edu.do",
  "com.gt","net.gt","org.gt","gob.gt","edu.gt",
  "com.sv","net.sv","org.sv","gob.sv","edu.sv",
  "com.hn","net.hn","org.hn","gob.hn","edu.hn",
  "com.ni","net.ni","org.ni","gob.ni","edu.ni",
  "com.bo","net.bo","org.bo","gob.bo","edu.bo",
  "com.py","net.py","org.py","gov.py","edu.py",
  "com.cu","net.cu","org.cu","gov.cu","edu.cu",
  "com.jm","net.jm","org.jm","gov.jm","edu.jm",
  "com.tt","net.tt","org.tt","gov.tt","edu.tt",
  "com.bz","net.bz","org.bz","gov.bz","edu.bz",
  // Hosting / dynamic-DNS suffixes commonly abused
  "s3.amazonaws.com","cloudfront.net","azurewebsites.net","blob.core.windows.net",
  "web.app","firebaseapp.com","github.io","gitlab.io","netlify.app","vercel.app",
  "herokuapp.com","pages.dev","workers.dev","r2.dev","glitch.me","repl.co",
  "duckdns.org","no-ip.org","ddns.net","hopto.org","zapto.org","serveo.net",
  "ngrok.io","ngrok-free.app","trycloudflare.com","loca.lt",
  "blogspot.com","wordpress.com","weebly.com","wixsite.com","squarespace.com",
]);

// Extract the registrable (billable) domain, honouring multi-part suffixes.
const registrableDomain = (host) => {
  const h = String(host).toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.+$/, "");
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  // Try the longest known suffix first (e.g. "s3.amazonaws.com" before "amazonaws.com")
  for (let take = Math.min(4, parts.length - 1); take >= 2; take--) {
    const suffix = parts.slice(-take).join(".");
    if (MULTI_PART_SUFFIXES.has(suffix)) {
      return parts.slice(-(take + 1)).join(".");
    }
  }
  return parts.slice(-2).join(".");
};

// ============================================================
//  Local IOC engine — refang + classify (fully client-side)
// ============================================================
const TYPE_COLORS = {
  IPV4: "#ff8a5c", IPV6: "#ffab85",
  DOMAIN: "#fcc24a", HOSTNAME: "#f5d57e",
  URL: "#b9a5ff", EMAIL: "#e86aa6",
  MD5: "#d4a5ff", SHA1: "#c18cff", SHA256: "#8fb4ff", SHA512: "#7a9cff",
  SSDEEP: "#f29ac9", IMPHASH: "#e9b44c", AUTHENTIHASH: "#dcc46a",
  CVE: "#f0a6ff", BTC: "#f7a531", XMR: "#ff7a3d", ETH: "#a9a4d9",
  ASN: "#9d8cff", MAC_ADDRESS: "#cbe27a",
  REGISTRY: "#e07bd9", FILE_NAME: "#b3abcf", FILE_PATH: "#a79ef2",
  SCHEDULED_TASK: "#f6a5d8", SERVICE: "#d6c8ff", COMMAND_LINE: "#fce38a",
  MITRE_ATTACK: "#9ad0ff", YARA: "#9fa8ff",
};
const FALLBACK_PALETTE = ["#ff8a5c","#fcc24a","#b9a5ff","#e86aa6","#ff6f91","#9d8cff","#f29ac9","#e9b44c","#c18cff","#ffab85"];
const colorFor = (cat) => {
  const key = String(cat).toUpperCase();
  if (TYPE_COLORS[key]) return TYPE_COLORS[key];
  let h = 0;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
  return FALLBACK_PALETTE[h % FALLBACK_PALETTE.length];
};

// Smart defang: only defangs IOC-like patterns (IPs, URLs, domains) in prose text,
// leaving normal sentences untouched (no replacing every . with [.])
const defangProse = (s) =>
  String(s)
    .replace(/https?:\/\/[^\s<>"]+/gi, (m) => defang(m))
    .replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\b/g, (m) => defang(m))
    .replace(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|top|xyz|info|biz|cc|tk|pw|ml|ga|cf|gq|co|me|pro|dev|app|cloud|online|site|live|store|tech|space|fun|icu|one|click)\b/gi, (m) => defang(m));

const defang = (s) =>
  String(s)
    .replace(/https?/gi, (m) => (m.toLowerCase() === "https" ? "hxxps" : "hxxp"))
    .replace(/:\/\//g, "[://]")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");

const refangSoft = (s) =>
  String(s)
    .replace(/hxxps/gi, "https")
    .replace(/hxxp/gi, "http")
    .replace(/\[:\/\/\]|\[:\/\/|:\/\/\]/g, "://")
    .replace(/\[\/\/\]/g, "//")
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, ".")
    .replace(/\[@\]|\(@\)|\{@\}|\[at\]|\(at\)/gi, "@")
    .replace(/\[:\]/g, ":")
    .replace(/\[\/\]/g, "/")
    .replace(/[\u200B\u200C\u200D\uFEFF]/g, "");

const trimTok = (s) => {
  if (isIPv6(s)) return s; // don't strip the leading/trailing "::" of "::1", "fe80::", etc.
  return s.replace(/^[.,;:!?'"`(){}<>\u201c\u201d\u2018\u2019]+/, "")
   .replace(/[.,;:!?'"`(){}<>\u201c\u201d\u2018\u2019]+$/, "");
};

// Drop leading scheme from URLs (http:// https:// ftp://) for display/copy/export.
// Defanged variants are refanged first so hxxp[://] forms are handled too.
const stripScheme = (s) => refangSoft(String(s)).replace(/^\s*(?:https?|ftp):\/\//i, "");
const stripUrlArray = (arr) => {
  const out = [], seen = new Set();
  arr.forEach((u) => {
    const s = stripScheme(u).replace(/\/+$/, ""); // strip trailing slash so domain.xyz/ → domain.xyz
    if (s && !seen.has(s.toLowerCase())) { seen.add(s.toLowerCase()); out.push(s); }
  });
  return out;
};

const FILE_EXT = /\.(exe|dll|sys|scr|pif|cpl|msi|msp|ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct|jar|py|pyc|pl|rb|elf|bin|deb|rpm|apk|dmg|lnk|inf|reg|iso|img|vhd|vmdk|ova|rar|7z|gz|tgz|bz2|xz|cab|ace|tar|txt|csv|tsv|xml|json|yaml|yml|eml|msg|pdf|rtf|docx?|docm|xlsx?|xlsm|xlsb|pptx?|pptm|odt|ods|odp|tmp|dat|log|db|sqlite|key|pem|crt|cer|p12|pfx|chm)$/i;

const isIPv4 = (t) => {
  const m = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  return m && m.slice(1).every((o) => +o >= 0 && +o <= 255);
};

// Validates full and "::"-compressed IPv6 notation — plain group-count math
// rather than one giant regex, so every valid compression point is covered.
const isIPv6 = (t) => {
  if (!t.includes(":")) return false;
  if (t.split("::").length > 2) return false; // at most one "::"
  let groups;
  if (t.includes("::")) {
    const [left, right] = t.split("::");
    const leftGroups = left ? left.split(":") : [];
    const rightGroups = right ? right.split(":") : [];
    groups = [...leftGroups, ...rightGroups];
    if (groups.length > 7) return false; // "::" must stand in for >=1 group
  } else {
    groups = t.split(":");
    if (groups.length !== 8) return false;
  }
  return groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g));
};

const ipCat = (t) => (t.includes(":") ? "IPV6" : "IPV4");

// Strip port suffix from an IP — "1.2.3.4:8080" → "1.2.3.4"
const stripPort = (t) => t.replace(/:\d{1,5}$/, "");

// Expand CIDR notation to individual IPs (max /24 = 256 hosts).
// Larger ranges are kept as-is (return null → caller keeps original token).
const expandCIDR = (cidr) => {
  const m = cidr.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
  if (!m) return null;
  const prefix = parseInt(m[2], 10);
  if (prefix < 24) return null; // too large to expand sensibly
  const parts = m[1].split(".").map(Number);
  if (parts.some((p) => p < 0 || p > 255)) return null;
  const base = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
  const count = Math.pow(2, 32 - prefix);
  const ips = [];
  for (let i = 1; i < count - 1; i++) { // skip network + broadcast
    const n = (base | i) >>> 0;
    ips.push(`${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`);
  }
  return ips.length ? ips : null;
};

// Expand last-octet IP ranges — "1.2.3.5-10" → ["1.2.3.5", ..., "1.2.3.10"]
// Also handles full-range "1.2.3.5-1.2.3.10"
const expandIPRange = (t) => {
  // Full range: 1.2.3.5-1.2.3.10
  const full = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-\d{1,3}\.\d{1,3}\.\d{1,3}\.(\d{1,3})$/);
  if (full) {
    const prefix = full[1], a = parseInt(full[2], 10), b = parseInt(full[3], 10);
    if (a > b || b > 255) return null;
    return Array.from({ length: b - a + 1 }, (_, i) => `${prefix}${a + i}`);
  }
  // Last-octet range: 1.2.3.5-10
  const last = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$/);
  if (last) {
    const prefix = last[1], a = parseInt(last[2], 10), b = parseInt(last[3], 10);
    if (a > b || b > 255) return null;
    return Array.from({ length: b - a + 1 }, (_, i) => `${prefix}${a + i}`);
  }
  return null;
};

// ============================================================
//  Registry / file-path structured extraction (pre-tokenization)
// ============================================================
const HIVE_FULL = {
  HKLM: "HKEY_LOCAL_MACHINE", HKCU: "HKEY_CURRENT_USER", HKCR: "HKEY_CLASSES_ROOT",
  HKU: "HKEY_USERS", HKCC: "HKEY_CURRENT_CONFIG",
};

const expandHive = (k) => {
  let s = String(k).trim()
    .replace(/^Registry::/i, "")
    .replace(/^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Za-z_]+):(?=\\|$)/i, "$1");
  const m = s.match(/^(HKLM|HKCU|HKCR|HKU|HKCC)(?=\\|$)/i);
  if (m) s = HIVE_FULL[m[1].toUpperCase()] + s.slice(m[1].length);
  s = s.replace(/^(hkey_[a-z_]+)/i, (h) => h.toUpperCase());
  return s.replace(/\\+$/, "");
};

const canonicalReg = (d) => {
  let s = d.key;
  if (d.valueName) s += "\\" + d.valueName;
  if (d.data !== undefined && d.data !== null && d.data !== "") s += " = " + d.data;
  if (d.valueType) s += " (" + String(d.valueType).toUpperCase() + ")";
  return s;
};

const unquote = (s) => String(s).replace(/^["']|["']$/g, "");

// Registry key: hive + backslash segments. Mid segments may contain up to 3 spaces
// (e.g. "Windows NT", "Internet Settings"); final segment has no spaces so prose
// after the key isn't swallowed.
const REG_KEY_RE = /(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKCC|HKU):?\\(?:[^\s\\/:*?"<>|,;\r\n]+(?: [^\s\\/:*?"<>|,;\r\n]+){0,3}\\)*[^\s\\/:*?"<>|,;'"`)\]]+/gi;

// reg add "<key>" /v name /t type /d data
const REG_ADD_RE = /\breg(?:\.exe)?\s+add\s+("[^"\r\n]+"|\S+)([^\r\n]*)/gi;

// Set-ItemProperty / New-ItemProperty -Path ... -Name ... -Value ...
const PS_REG_RE = /\b(?:Set-ItemProperty|New-ItemProperty)\b([^\r\n]*)/gi;

// Windows paths: C:\..., \\server\share\..., %ENVVAR%\...
const WIN_PATH_RE = /(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._$-]{1,64}\\|%[A-Za-z_][A-Za-z0-9_]*%\\)(?:[^\s\\/:*?"<>|,;\r\n]+(?: [^\s\\/:*?"<>|,;\r\n]+){0,3}\\)*[^\\/:*?"<>|,;\r\n]{0,180}/g;

// A new drive/UNC/env root embedded mid-match means the regex bridged two paths
// (e.g. "...payload.dll and %APPDATA%\..."). Cut before the second root.
const NEW_ROOT_RE = /\s+(?:[A-Za-z]:\\|%[A-Za-z_][A-Za-z0-9_]*%\\|\\\\[A-Za-z0-9._$-])/;

// Unix paths anchored to common roots
const UNIX_PATH_RE = /(^|[\s"'`(>])(\/(?:usr|etc|var|tmp|opt|home|bin|sbin|lib|lib64|dev|proc|srv|root|boot|Users|Library|Applications|System|private)\/[^\s"'`<>|,;)]+)/g;

const cleanupWinPath = (raw) => {
  let s = raw.replace(/[\s.,;:!?)'"`\]]+$/, "");
  // If the match bridged into a second path root, keep only the first path
  const nr = s.match(NEW_ROOT_RE);
  if (nr) s = s.slice(0, nr.index);
  s = s.replace(/[\s.,;:!?)'"`\]]+$/, "");
  const i = s.lastIndexOf("\\");
  if (i < 0) return null;
  let fin = s.slice(i + 1);
  if (/\s/.test(fin)) {
    // Keep spaces in the filename only when a known extension proves it's one
    // file — take the SHORTEST prefix ending in an extension so trailing prose
    // ("bad.vbs then ran evil.exe") isn't glued on.
    const toks = fin.split(" ");
    let acc = "", best = null;
    for (let j = 0; j < toks.length; j++) {
      acc = acc ? acc + " " + toks[j] : toks[j];
      if (FILE_EXT.test(acc)) { best = acc; break; }
    }
    fin = best || toks[0];
    s = s.slice(0, i + 1) + fin;
  }
  s = s.replace(/[.,;:!?)'"`\]]+$/, "");
  if (s.length < 4) return null;
  if (/^[A-Za-z]:\\?$/.test(s)) return null;
  if (/^%[A-Za-z_]+%\\?$/.test(s)) return null;
  return s;
};

const maybeFileFromData = (v, files) => {
  const s = String(v);
  if (/^(?:[A-Za-z]:\\|\\\\|%[A-Za-z_][A-Za-z0-9_]*%\\)/.test(s)) {
    const c = cleanupWinPath(s);
    if (c) files.push(c);
  }
};

// Extracts registry keys (incl. values) and file paths from full text BEFORE
// whitespace tokenization, blanking consumed matches so the tokenizer doesn't
// shred multi-word paths like `C:\Program Files\...` or `...\Windows NT\...`.
const extractStructured = (text) => {
  let work = text;
  const regs = [];
  const files = [];
  const blank = (m) => " ".repeat(m.length);

  // 1) reg add command lines (fully structured: key + /v + /t + /d)
  work = work.replace(REG_ADD_RE, (m, keyRaw, rest) => {
    const key = expandHive(unquote(keyRaw));
    if (!/^HKEY_/i.test(key)) return m;
    const v = rest.match(/\/v\s+("[^"]*"|\S+)/i);
    const t = rest.match(/\/t\s+(\S+)/i);
    const d = rest.match(/\/d\s+("[^"]*"|\S+)/i);
    const det = {
      key,
      valueName: v ? unquote(v[1]) : undefined,
      valueType: t ? t[1] : undefined,
      data: d ? unquote(d[1]) : undefined,
    };
    regs.push(det);
    if (det.data) maybeFileFromData(det.data, files);
    return blank(m);
  });

  // 2) PowerShell Set-ItemProperty / New-ItemProperty
  work = work.replace(PS_REG_RE, (m, rest) => {
    const p = rest.match(/-(?:Literal)?Path\s+("[^"]*"|'[^']*'|\S+)/i);
    if (!p) return m;
    let key = unquote(p[1]);
    if (!/^(Registry::)?(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_)/i.test(key)) return m;
    key = expandHive(key);
    const n = rest.match(/-Name\s+("[^"]*"|'[^']*'|\S+)/i);
    const v = rest.match(/-Value\s+("[^"]*"|'[^']*'|\S+)/i);
    const t = rest.match(/-(?:PropertyType|Type)\s+(\S+)/i);
    const det = {
      key,
      valueName: n ? unquote(n[1]) : undefined,
      valueType: t ? t[1] : undefined,
      data: v ? unquote(v[1]) : undefined,
    };
    regs.push(det);
    if (det.data) maybeFileFromData(det.data, files);
    return blank(m);
  });

  // 3) Plain registry keys + prose values (`key\Name = data`, `→ 0`, ` : 4`)
  {
    let rebuilt = "";
    let pos = 0;
    let mm;
    REG_KEY_RE.lastIndex = 0;
    while ((mm = REG_KEY_RE.exec(work))) {
      let keyStr = mm[0].replace(/[.,;:!?)'"`\]]+$/, "");
      let end = mm.index + keyStr.length;
      const ahead = work.slice(end, end + 260);
      const vm = ahead.match(/^\s*(?:=|→|->|:(?=\s))\s*("[^"\r\n]{1,200}"|'[^'\r\n]{1,200}'|[^\s,;"'<>|]{1,200})/);
      let det;
      if (vm) {
        const data = unquote(vm[1]).replace(/[.,;:!?]+$/, "");
        const full = expandHive(keyStr);
        const parts = full.split("\\");
        let key = full, valueName;
        if (parts.length > 2) { valueName = parts.pop(); key = parts.join("\\"); }
        det = { key, valueName, data };
        end += vm[0].length;
        maybeFileFromData(data, files);
      } else {
        det = { key: expandHive(keyStr) };
      }
      regs.push(det);
      rebuilt += work.slice(pos, mm.index) + " ";
      pos = end;
      REG_KEY_RE.lastIndex = end;
    }
    rebuilt += work.slice(pos);
    work = rebuilt;
  }

  // 4) Windows file paths (drive, UNC, %ENVVAR%). Consume ONLY the cleaned
  // path (always a prefix of the raw match) so a second path or filename in
  // the same greedy match is re-scanned instead of blanked away.
  {
    let rebuilt = "", pos = 0, mm;
    WIN_PATH_RE.lastIndex = 0;
    while ((mm = WIN_PATH_RE.exec(work))) {
      if (mm.index < pos) { WIN_PATH_RE.lastIndex = pos; continue; }
      const c = cleanupWinPath(mm[0]);
      if (c) {
        files.push(c);
        rebuilt += work.slice(pos, mm.index) + " ";
        pos = mm.index + c.length;
        WIN_PATH_RE.lastIndex = pos;
      }
    }
    rebuilt += work.slice(pos);
    work = rebuilt;
  }

  // 5) Unix paths
  work = work.replace(UNIX_PATH_RE, (m, pre, path) => {
    const c = path.replace(/[.,;:!?)'"`\]]+$/, "");
    if (c.length > 4) { files.push(c); return pre + blank(path); }
    return m;
  });

  // 6) Scheduled tasks and services (EDR-telemetry-visible persistence)
  const tasks = [];
  const services = [];

  // schtasks /create /tn "Name" [/tr "cmd"] [/sc daily] [/ru user]
  const SCHTASKS_RE = /\bschtasks(?:\.exe)?\s+[^"\n]{0,50}?\/create\s+([^\n]{5,500})/gi;
  work = work.replace(SCHTASKS_RE, (m, rest) => {
    const tn = rest.match(/\/tn\s+("[^"]{1,120}"|'[^']{1,120}'|[^\s]+)/i);
    const tr = rest.match(/\/tr\s+("[^"]{1,200}"|'[^']{1,200}'|[^\s]+)/i);
    if (tn) {
      const name = unquote(tn[1]);
      const target = tr ? unquote(tr[1]) : null;
      tasks.push({ name, target, source: "schtasks" });
    }
    return blank(m);
  });

  // PowerShell New-ScheduledTask, Register-ScheduledTask
  const PS_TASK_RE = /\b(?:Register|New)-ScheduledTask\s+([^\n]{5,500})/gi;
  work = work.replace(PS_TASK_RE, (m, rest) => {
    const tn = rest.match(/-TaskName\s+("[^"]{1,120}"|'[^']{1,120}'|\S+)/i);
    if (tn) {
      tasks.push({ name: unquote(tn[1]), source: "powershell" });
    }
    return blank(m);
  });

  // Prose: "creates a scheduled task named 'X'" / "task named X" / "Task Scheduler entry X"
  const PROSE_TASK_RE = /\b(?:scheduled\s+task|task\s+scheduler(?:\s+entry)?)\s+(?:named|called|entry)?\s*["'`]([^"'`\n]{3,120})["'`]/gi;
  let ptm;
  while ((ptm = PROSE_TASK_RE.exec(work))) {
    tasks.push({ name: ptm[1], source: "prose" });
  }

  // sc create / sc.exe create ServiceName binPath= "..."
  const SC_CREATE_RE = /\bsc(?:\.exe)?\s+create\s+(\S{3,80})\s+([^\n]{0,300})/gi;
  work = work.replace(SC_CREATE_RE, (m, name, rest) => {
    const bp = rest.match(/binPath\s*=\s*("[^"]{1,300}"|'[^']{1,300}'|\S+)/i);
    services.push({ name: unquote(name), binPath: bp ? unquote(bp[1]) : null, source: "sc" });
    return blank(m);
  });

  // PowerShell New-Service -Name X -BinaryPathName "..."
  const PS_SVC_RE = /\bNew-Service\s+([^\n]{5,300})/gi;
  work = work.replace(PS_SVC_RE, (m, rest) => {
    const n = rest.match(/-Name\s+("[^"]{1,80}"|'[^']{1,80}'|\S+)/i);
    if (n) {
      const bp = rest.match(/-BinaryPathName\s+("[^"]{1,300}"|'[^']{1,300}'|\S+)/i);
      services.push({ name: unquote(n[1]), binPath: bp ? unquote(bp[1]) : null, source: "powershell" });
    }
    return blank(m);
  });

  // High-value command lines: encoded PowerShell, LOLBin invocations, staging
  // These are separate from scheduled task / service creation commands, which
  // already get captured with their associated task/service above.
  const commands = [];
  const seenCmds = new Set();
  const addCmd = (c) => {
    const s = c.replace(/\s+/g, " ").trim();
    if (s.length > 8 && s.length < 2500 && !seenCmds.has(s)) {
      seenCmds.add(s);
      commands.push(s);
    }
  };

  // 1) Encoded PowerShell: powershell/pwsh with -enc / -encodedcommand / -e followed by base64
  const PS_ENC_RE = /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+[^\n]{0,300}?-(?:enc(?:odedcommand)?|e)\s+["']?([A-Za-z0-9+/=]{40,})/gi;
  work = work.replace(PS_ENC_RE, (m) => { addCmd(m); return blank(m); });

  // 2) PowerShell one-liners with download cradles (IEX + Net.WebClient / Invoke-WebRequest)
  const PS_CRADLE_RE = /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+[^\n]{0,50}?(?:IEX|Invoke-Expression|Invoke-WebRequest|Net\.WebClient|DownloadString|DownloadFile)[^\n]{0,400}/gi;
  work = work.replace(PS_CRADLE_RE, (m) => { addCmd(m); return blank(m); });

  // 3) cmd /c or cmd.exe /c with an executable invocation
  const CMD_EXEC_RE = /\bcmd(?:\.exe)?\s+\/[cCkK]\s+[^\n]{5,400}/gi;
  work = work.replace(CMD_EXEC_RE, (m) => {
    // Only capture if it contains a meaningful pattern (path, LOLBin, PowerShell, etc.)
    if (/(?:powershell|pwsh|certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|schtasks|sc\.exe|reg\s+add|cscript|wscript|http|\.exe|\.dll|\.bat|\.ps1|\.vbs|\.js)/i.test(m)) {
      addCmd(m);
      return blank(m);
    }
    return m;
  });

  // 4) Common LOLBins invoked with args (certutil -urlcache, bitsadmin /transfer, etc.)
  const LOLBIN_RE = /\b(?:certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|installutil|msbuild|msdt|forfiles|cmstp)(?:\.exe)?\s+[-/][a-z]+[^\n]{5,300}/gi;
  work = work.replace(LOLBIN_RE, (m) => { addCmd(m); return blank(m); });

  return { cleaned: work, regs, files, tasks, services, commands };
};

const classify = (t) => {
  if (/^CVE-\d{4}-\d{4,7}$/i.test(t)) return ["CVE", t.toUpperCase()];
  if (/^T\d{4}(?:\.\d{3})?$/.test(t)) return ["MITRE_ATTACK", t.toUpperCase()];
  if (/^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$/.test(t)) return ["EMAIL", t.toLowerCase()];
  if (/^(https?|ftp):\/\//i.test(t)) return ["URL", t];
  if (/^([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?\/\S+/i.test(t)) return ["URL", t];
  if (/^\d{1,6}:[A-Za-z0-9/+]{4,}:[A-Za-z0-9/+]{4,}$/.test(t)) return ["SSDEEP", t];
  if (/^0x[a-fA-F0-9]{40}$/.test(t)) return ["ETH", t];
  if (/^[a-fA-F0-9]{32}$/.test(t)) return ["MD5", t.toLowerCase()];
  if (/^[a-fA-F0-9]{40}$/.test(t)) return ["SHA1", t.toLowerCase()];
  if (/^[a-fA-F0-9]{64}$/.test(t)) return ["SHA256", t.toLowerCase()];
  if (/^[a-fA-F0-9]{128}$/.test(t)) return ["SHA512", t.toLowerCase()];
  // Strip port suffix before IPV4 check — "1.2.3.4:8080" → classify as IPV4 "1.2.3.4"
  // Port must be 1-65535; reject invalid ports like :99999
  const portMatch = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$/);
  if (portMatch && parseInt(portMatch[2], 10) <= 65535) {
    const bare = portMatch[1];
    if (isIPv4(bare)) return ["IPV4", bare];
  }
  if (isIPv4(t)) return ["IPV4", t]; // bare IP with no port
  if (/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(t) || /^(?:[0-9a-f]{2}-){5}[0-9a-f]{2}$/i.test(t)) return ["MAC_ADDRESS", t.toLowerCase()];
  if (isIPv6(t)) return ["IPV6", t.toLowerCase()];
  if (/^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?$/.test(t)) return ["XMR", t];
  if (/^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(t)) return ["BTC", t];
  if (/^ASN?\d{2,}$/i.test(t)) return ["ASN", t.toUpperCase().replace(/^ASN/, "AS")];
  if (/^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)[\\/]/i.test(t)) return ["REGISTRY", t];
  if (/\\/.test(t)) return ["FILE_PATH", t];
  // Country TLDs that overlap with file extensions (.pl=Poland/Perl, .py=Paraguay/Python, etc.)
  // If token looks like a domain AND its extension is a known country TLD, prefer DOMAIN
  if (FILE_EXT.test(t)) {
    const ext = t.split(".").pop().toLowerCase();
    const COUNTRY_TLD = new Set(["pl","py","sh","rs","md","ba","bg","by","cz","de","dk","ee","es","fi","fr","ge","gr","hr","hu","ie","il","in","is","it","jp","kg","kr","lt","lu","lv","mk","ml","mn","ms","mt","mx","my","nl","no","nz","pe","ph","pk","pt","ro","ru","se","sg","si","sk","su","th","tr","ua","uk","us","uz","vn","za"]);
    if (COUNTRY_TLD.has(ext) && /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2}$/i.test(t)) {
      return ["DOMAIN", t.toLowerCase()];
    }
    return ["FILE_NAME", t];
  }
  if (/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(t)) {
    const dom = t.toLowerCase().replace(/^www\./, "");
    return ["DOMAIN", dom];
  }
  return null;
};

const ORDER = ["IPV4","IPV6","DOMAIN","URL","EMAIL","MD5","SHA1","SHA256","SHA512","SSDEEP","IMPHASH","AUTHENTIHASH","CVE","MITRE_ATTACK","YARA","ASN","MAC_ADDRESS","BTC","XMR","ETH","REGISTRY","SCHEDULED_TASK","SERVICE","COMMAND_LINE","FILE_NAME","FILE_PATH"];

// Fixed on-screen card order: Domain, URL, IPs, all hashes first — then the rest.
// Static (not count-based) so discarding IOCs never shuffles box positions.
const DISPLAY_PRIORITY = ["DOMAIN","URL","IPV4","IPV6","MD5","SHA1","SHA256","SHA512","SSDEEP","IMPHASH"];
const catRank = (cat) => {
  const p = DISPLAY_PRIORITY.indexOf(cat);
  if (p !== -1) return p;
  const o = ORDER.indexOf(cat);
  return o === -1 ? 999 : 100 + o;
};

// Returns { data, registryDetails } — data is category → array of strings;
// registryDetails is [{ key, valueName?, valueType?, data? }] powering hunt queries.
const extractIocs = (text) => {
  const buckets = {};
  const add = (cat, val) => (buckets[cat] || (buckets[cat] = new Set())).add(val);
  const regDetails = [];
  const seenReg = new Set();
  const pushReg = (d) => {
    const c = canonicalReg(d);
    if (!seenReg.has(c)) { seenReg.add(c); regDetails.push(d); }
    add("REGISTRY", c);
  };

  let work = refangSoft(text);

  // Label-based extraction for IMPHASH / AUTHENTIHASH — these share the 32/40-hex
  // format with MD5/SHA1, so we can only distinguish them when explicitly labeled
  // (e.g. "imphash: abc123..." or "Authentihash: def456..."). Extract and strip
  // so they don't get misclassified as MD5/SHA1 in the general pass.
  work = work.replace(/\b(imphash|imp[_\s-]?hash)\s*[:=]\s*([a-fA-F0-9]{32})\b/gi, (_m, _l, h) => {
    add("IMPHASH", h.toLowerCase());
    return " ";
  });
  work = work.replace(/\b(authentihash|authenti[_\s-]?hash)\s*[:=]\s*([a-fA-F0-9]{40,64})\b/gi, (_m, _l, h) => {
    add("AUTHENTIHASH", h.toLowerCase());
    return " ";
  });

  work = work.replace(/\[([^\]\n]+)\]\(([^)\n]*)\)/g, (_m, label) => {
    const t = trimTok(label.trim());
    if (t) {
      const r = classify(t);
      if (r) {
        if (r[0] === "REGISTRY") pushReg({ key: expandHive(r[1].replace(/\//g, "\\")) });
        else add(r[0], r[1]);
      }
    }
    return "\n";
  });

  // Structured pass: registry keys w/ spaces + values, file paths — before tokenizing
  const structured = extractStructured(work);
  work = structured.cleaned;
  structured.regs.forEach(pushReg);
  structured.files.forEach((f) => add("FILE_PATH", f));

  // Scheduled tasks and services — structured artifacts for EDR hunting
  const taskDetails = [];
  const serviceDetails = [];
  const seenTasks = new Set();
  const seenSvcs = new Set();
  (structured.tasks || []).forEach((t) => {
    const canon = t.target ? `${t.name} → ${t.target}` : t.name;
    if (!seenTasks.has(canon)) { seenTasks.add(canon); taskDetails.push(t); add("SCHEDULED_TASK", canon); }
  });
  (structured.services || []).forEach((s) => {
    const canon = s.binPath ? `${s.name} → ${s.binPath}` : s.name;
    if (!seenSvcs.has(canon)) { seenSvcs.add(canon); serviceDetails.push(s); add("SERVICE", canon); }
  });
  (structured.commands || []).forEach((c) => add("COMMAND_LINE", c));

  const segments = work.replace(/[\[\]]/g, "").split(/[\n\r;,|]+/);

  for (let seg of segments) {
    let s = seg
      .replace(/^[\s\-*•·\u2022>]+/, "")
      .replace(/^\d+[.)]\s+/, "")
      .replace(/^["'`]+|["'`]+$/g, "")
      .trim();
    if (!s) continue;

    const tokens = s.split(/[\s"'`<>]+/).map(trimTok).filter(Boolean);
    const hasOtherIoc = tokens.some((t) => { const r = classify(t); return r && r[0] !== "FILE_NAME" && r[0] !== "FILE_PATH"; });
    const extTokens = tokens.filter((t) => FILE_EXT.test(t));

    // A filename containing spaces (e.g. "Financial Reports.vbs"). Rejects
    // segments with '=' (URL/query params like icid=...) or too many words,
    // which previously glued tracking junk onto the real filename.
    const spacedFilename =
      /\s/.test(s) && !s.includes("/") && !/:\/\//.test(s) && !s.includes("=") &&
      tokens.length <= 4 &&
      FILE_EXT.test(s) && !hasOtherIoc && extTokens.length === 1;

    if (spacedFilename) { add("FILE_NAME", s); continue; }

    for (const t of tokens) {
      // CIDR notation — expand ranges, handle /32 single-host as bare IP
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/.test(t)) {
        const prefix = parseInt(t.split("/")[1], 10);
        const bareIP = t.split("/")[0];
        if (prefix === 32) {
          // /32 = single host — strip the mask and add the bare IP
          if (isIPv4(bareIP)) { add("IPV4", bareIP); continue; }
        } else {
          const expanded = expandCIDR(t);
          if (expanded) { expanded.forEach((ip) => add("IPV4", ip)); continue; }
          // prefix < 24 — too large to expand, fall through to classify as-is
        }
      }
      // IP range expansion — "1.2.3.5-10" or "1.2.3.5-1.2.3.10"
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}-/.test(t)) {
        const expanded = expandIPRange(t);
        if (expanded) { expanded.filter(isIPv4).forEach((ip) => add("IPV4", ip)); continue; }
      }
      const r = classify(t);
      if (!r) continue;
      if (r[0] === "REGISTRY") pushReg({ key: expandHive(r[1].replace(/\//g, "\\")) });
      else add(r[0], r[1]);
    }
  }

  const out = {};
  ORDER.forEach((k) => { if (buckets[k]) out[k] = Array.from(buckets[k]); });
  Object.keys(buckets).forEach((k) => { if (!out[k]) out[k] = Array.from(buckets[k]); });
  if (out.URL) out.URL = stripUrlArray(out.URL);
  return { data: out, registryDetails: regDetails };
};

// Normalize API category names to the engine's, so merged results dedupe
const API_KEY_MAP = {
  "FILE_HASH_MD5": "MD5", "FILE_HASH_SHA1": "SHA1", "FILE_HASH_SHA256": "SHA256", "FILE_HASH_SHA512": "SHA512",
  "MITRE_ATT&CK": "MITRE_ATTACK", "BITCOIN_ADDRESS": "BTC", "EMAIL_ADDRESS": "EMAIL",
  "YARA_RULE": "YARA", "FILE_NAME": "FILE_NAME",
};
const normCat = (k) => {
  const u = String(k).toUpperCase().trim();
  return API_KEY_MAP[u] || u;
};

// Categories the API call is authoritative for. When the API succeeds, the local
// engine contributes ONLY the categories NOT in this set. FILE (filenames) is
// deliberately excluded so engine-found filenames merge with the API's FILE_NAME
// results; FILE_PATH, REGISTRY, SHA512, ssdeep, ASN, MAC & wallets are engine-only.
const API_SUPPORTED_CATS = new Set([
  "IPV4", "IPV6", "URL", "DOMAIN", "MD5", "SHA1", "SHA256", "EMAIL", "CVE", "MITRE_ATTACK", "YARA",
]);

const parseIocs = (raw) => {
  let d = raw;
  if (raw && typeof raw === "object" && raw.data && typeof raw.data === "object") d = raw.data;
  const out = {};
  if (d && typeof d === "object") {
    Object.entries(d).forEach(([k, v]) => {
      if (Array.isArray(v)) {
        const cat = normCat(k);
        const uniq = Array.from(new Set(v.map((x) => String(x).trim()).filter(Boolean)));
        if (uniq.length) out[cat] = Array.from(new Set([...(out[cat] || []), ...uniq]));
      }
    });
  }
  if (out.URL) out.URL = stripUrlArray(out.URL);
  return out;
};

// Light parser for registry strings pasted as JSON (canonical or bare-key form)
const parseCanonicalReg = (s) => {
  let t = refangSoft(String(s)).trim();
  let valueType;
  const tm = t.match(/\((REG_[A-Z_0-9]+|DWORD|QWORD|SZ|EXPAND_SZ|MULTI_SZ|BINARY)\)\s*$/i);
  if (tm) { valueType = tm[1]; t = t.slice(0, tm.index).trim(); }
  const eq = t.indexOf(" = ");
  if (eq > 0) {
    const left = expandHive(t.slice(0, eq).trim());
    const data = t.slice(eq + 3).trim();
    const parts = left.split("\\");
    let key = left, valueName;
    if (parts.length > 2) { valueName = parts.pop(); key = parts.join("\\"); }
    return { key, valueName, valueType, data };
  }
  return { key: expandHive(t), valueType };
};

// ============================================================
//  Dual-source merge (API call + local engine)
// ============================================================
const CASE_SENSITIVE_CATS = new Set(["FILE", "FILE_PATH", "REGISTRY", "URL", "BTC", "XMR", "ETH", "SSDEEP"]);
const normVal = (cat, v) => {
  let n = CASE_SENSITIVE_CATS.has(cat) ? v : String(v).toLowerCase();
  // Strip www. prefix from domains — it adds no intel value and creates duplicates
  if (cat === "DOMAIN") n = n.replace(/^www\./, "");
  return n;
};

const mergeIocs = (apiData, engData) => {
  const data = {};
  const origin = {};
  const maps = {};
  const put = (cat, v, src) => {
    if (!maps[cat]) { maps[cat] = new Map(); data[cat] = []; origin[cat] = {}; }
    const nk = normVal(cat, v);
    if (maps[cat].has(nk)) {
      const existing = maps[cat].get(nk);
      if (origin[cat][existing] !== src) origin[cat][existing] = "both";
    } else {
      maps[cat].set(nk, v);
      data[cat].push(v);
      origin[cat][v] = src;
    }
  };
  Object.entries(apiData).forEach(([c, arr]) => arr.forEach((v) => put(c, v, "api")));
  Object.entries(engData).forEach(([c, arr]) => arr.forEach((v) => put(c, v, "eng")));

  // Cross-category dedup: a URL with no path component is a DOMAIN, not a URL.
  // iocparser sometimes returns bare hostnames as URLs — move them to DOMAIN.
  if (data.URL) {
    const toPromote = [];
    data.URL = data.URL.filter((v) => {
      try {
        const u = new URL(v.includes("://") ? v : "https://" + v);
        const hasPath = u.pathname && u.pathname !== "/" && u.pathname !== "";
        const hasQuery = !!u.search;
        if (!hasPath && !hasQuery) { toPromote.push(u.hostname.toLowerCase()); return false; }
      } catch { /* keep on parse failure */ }
      return true;
    });
    if (!data.URL.length) delete data.URL;
    toPromote.forEach((dom) => put("DOMAIN", dom, "dedup"));
  }

  // Master dedup: remove a value from lower-priority categories if it already
  // exists in a higher-priority one. Priority: specific hash > DOMAIN > URL.
  // Main case: kawosyetw.gu.cc parsed as both DOMAIN and URL → keep DOMAIN only.
  if (data.DOMAIN && data.URL) {
    const domainSet = new Set(data.DOMAIN.map((d) => d.toLowerCase()));
    data.URL = data.URL.filter((u) => {
      try {
        const host = new URL(u.includes("://") ? u : "https://" + u).hostname.toLowerCase();
        return !domainSet.has(host);
      } catch { return true; }
    });
    if (!data.URL.length) delete data.URL;
  }

  const ordered = {};
  ORDER.forEach((k) => { if (data[k]) ordered[k] = data[k]; });
  Object.keys(data).forEach((k) => { if (!ordered[k]) ordered[k] = data[k]; });
  return { data: ordered, origin };
};


// ============================================================
//  Hunt query generators (per-entry clauses OR'd into one query)
// ============================================================
const uniqDetails = (details) => {
  const seen = new Set();
  return details.filter((d) => {
    const c = canonicalReg(d);
    if (seen.has(c)) return false;
    seen.add(c);
    return true;
  });
};
const stripHive = (k) => String(k).replace(/^HKEY_[A-Z_]+\\/i, "");
const kqlStr = (s) => `@"${String(s).replace(/"/g, '""')}"`;
const reEsc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// CrowdStrike epoch time formatter — appended to any query that produces
// FirstSeen/LastSeen timestamp fields so analysts see human-readable dates.
const CQL_TIME_FMT = (first = "FirstSeen", last = "LastSeen") =>
  `\n| ${first} := formatTime("%e %b %Y %r", field=${first}, locale=en_UAE, timezone="Asia/Dubai")\n| ${last}  := formatTime("%e %b %Y %r", field=${last}, locale=en_UAE, timezone="Asia/Dubai")`;

const buildKQL = (details) => {
  const clauses = uniqDetails(details).map((d) => {
    const parts = [`RegistryKey has ${kqlStr(d.key)}`];
    if (d.valueName) parts.push(`RegistryValueName =~ "${String(d.valueName).replace(/"/g, '\\"')}"`);
    if (d.data !== undefined && d.data !== null && d.data !== "") parts.push(`RegistryValueData has ${kqlStr(d.data)}`);
    return parts.length > 1 ? `(${parts.join(" and ")})` : parts[0];
  });
  return `DeviceRegistryEvents
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where ${clauses.join("\n    or ")}
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine`;
};

const buildCQL = (details) => {
  const clauses = uniqDetails(details).map((d) => {
    const parts = [`RegObjectName=/(${reEsc(stripHive(d.key))})$/i`];
    if (d.valueName) parts.push(`RegValueName=/^(${reEsc(d.valueName)})$/i`);
    if (d.data !== undefined && d.data !== null && d.data !== "") parts.push(`RegStringValue=/^(${reEsc(d.data)})$/i`);
    return parts.length > 1 ? `(${parts.join(" and ")})` : parts[0];
  });
  const body = clauses.length > 1 ? clauses.map((c) => `(${c})`).join("\n   or ") : clauses[0];
  return `#event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate|RegSystemConfigValueUpdate)$/
| ${body}
| table([@timestamp, ComputerName, ImageFileName, RegObjectName, RegValueName, RegStringValue])`;
};

const buildSPL = (details) => {
  const clauses = uniqDetails(details).map((d) => {
    const to = `TargetObject="*\\${stripHive(d.key)}${d.valueName ? "\\" + d.valueName : "\\*"}"`;
    return (d.data !== undefined && d.data !== null && d.data !== "")
      ? `(${to} Details="${String(d.data)}")`
      : to;
  });
  return `index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
    (${clauses.join("\n     OR ")})
| table _time, host, Image, TargetObject, Details`;
};

const AQL_BASE = `SELECT DATEFORMAT("startTime", 'dd MMM yyyy hh:mm a') AS 'Start Time', QIDNAME(qid) AS 'Event Name', logsourcename(logSourceId) AS 'Log Source', categoryname(category) AS 'Low Level Category'`;
const AQL_NET = `, "hostname" AS 'Domain', "URL" AS 'URL', "sourceIP" AS 'Source IP', "sourcePort" AS 'Source Port', "destinationIP" AS 'Destination IP', "destinationPort" AS 'Destination Port', "userName" AS 'Username', "eventCount" AS 'Event Count'`;
const AQL_TAIL = `\nORDER BY "Start Time" DESC LAST 30 DAYS`;
const aqlHashFields = (label, field) => `, "${field}" AS '${label}', "file hash" AS 'File Hash', "Command" AS 'CommandLine', "Process Path" AS 'Child Process Path', "Parent Process Path" AS 'Parent Process Path', "Parent Command" AS 'Parent CommandLine', "sourceIP" AS 'Source IP', "destinationIP" AS 'Destination IP', "userName" AS 'Username', "eventCount" AS 'Event Count'`;
const ilikeOr = (field, arr) => arr.map((v) => `"${field}" ILIKE '%${v.replace(/'/g, "''")}%'`).join("\n    OR ");

const buildAQL = (details) => {
  const clauses = uniqDetails(details).map((d) => {
    const keyEsc = stripHive(d.key).replace(/'/g, "''");
    const parts = [`"payload" ILIKE '%${keyEsc}%'`];
    if (d.valueName) parts.push(`"payload" ILIKE '%${String(d.valueName).replace(/'/g, "''")}%'`);
    if (d.data !== undefined && d.data !== null && d.data !== "") parts.push(`"payload" ILIKE '%${String(d.data).replace(/'/g, "''")}%'`);
    return parts.length > 1 ? `(${parts.join(" AND ")})` : parts[0];
  });
  return `${AQL_BASE}${AQL_NET} FROM events WHERE ${clauses.join("\n    OR ")}${AQL_TAIL}`;
};

// ---- Universal hunt query builders: per-category KQL / CQL / SPL / AQL ----
const kqlList = (arr) => arr.map((v) => `"${v.replace(/"/g, '\\"')}"`).join(", ");
const cqlPat = (arr) => arr.map((v) => reEsc(v)).join("|");

// CrowdStrike hash hunt template — coalesces written-file vs process image,
// groups across event types, and renders First/Last seen in Asia/Dubai time.
const cqlHashHunt = (field, arr) => {
  const vals = arr.map((v) => `"${v}"`).join(",");
  return `| in(field="${field}", values=[${vals}], ignoreCase=true)\n|ImageFileName:=coalesce(TargetFileName,ImageFileName)\n| groupBy([#event_simpleName,ComputerName,ContextImageFileName, ImageFileName, CommandLine, ${field}], function=stats([count(as=Total), min(@timestamp, as=FirstTime), max(@timestamp, as=LastTime)]), limit=max)\n| FirstTime := formatTime("%e %b %Y %r", field=FirstTime, locale=en_UAE, timezone="Asia/Dubai")\n| LastTime  := formatTime("%e %b %Y %r", field=LastTime, locale=en_UAE, timezone="Asia/Dubai")`;
};

const huntKQL = (cat, arr) => {
  const dyn = `dynamic([${kqlList(arr)}])`;
  switch (cat) {
    case "IPV4": case "IPV6":
      return `DeviceNetworkEvents\n| where RemoteIP in (${kqlList(arr)})\n| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine`;
    case "DOMAIN":
      return `let IOCs=${dyn};\nDeviceNetworkEvents\n| where RemoteUrl has_any (IOCs) or AdditionalFields has_any (IOCs)\n| where ActionType has_any (\n    "HttpConnectionInspected",\n    "SslConnectionInspected",\n    "DnsConnectionInspected",\n    "ConnectionSuccess",\n    "ConnectionFailed"\n  )\n| extend AF = parse_json(AdditionalFields)\n| extend Host = case(\n    ActionType == "HttpConnectionInspected",  tostring(AF["host"]),\n    ActionType == "SslConnectionInspected",   tostring(AF["server_name"]),\n    ActionType == "DnsConnectionInspected",   tostring(AF["query"]),\n    ""\n  )\n| extend URI = case(\n      ActionType == "HttpConnectionInspected",   tostring(AF["uri"]),\n    ""\n  )\n| extend HTTPMethod = case(\n      ActionType == "HttpConnectionInspected",   tostring(AF["method"]),\n    ""\n  )\n| extend Direction = case(\n      ActionType == "HttpConnectionInspected",   tostring(AF["direction"]),\n    ""\n  )\n|extend RemoteUrl=coalesce(RemoteUrl,Host)\n| summarize ActionType=make_set(ActionType),URI=make_set(URI),FirstTime=min(Timestamp), LastTime=max(Timestamp),Direction=make_set(Direction),HTTPMethod=make_set(HTTPMethod) by DeviceName,RemoteUrl`;
    case "URL": {
      const hostExtract = arr.map((u) => { try { const h = u.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0]; return h; } catch { return u; } });
      const hosts = [...new Set(hostExtract)];
      const hostsDyn = `dynamic([${hosts.map((h) => `"${h}"`).join(", ")}])`;
      return `let IOCs = ${dyn};\nlet IOC_Hosts = ${hostsDyn};\nDeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where ActionType has_any (\n    "HttpConnectionInspected",\n    "SslConnectionInspected",\n    "DnsConnectionInspected",\n    "ConnectionSuccess",\n    "ConnectionFailed"\n  )\n| where RemoteUrl has_any (IOC_Hosts)\n    or AdditionalFields has_any (IOC_Hosts)\n| extend AF = parse_json(AdditionalFields)\n| extend\n    Host       = case(\n        ActionType == "HttpConnectionInspected", tostring(AF["host"]),\n        ActionType == "SslConnectionInspected",  tostring(AF["server_name"]),\n        ActionType == "DnsConnectionInspected",  tostring(AF["query"]),\n        ""),\n    URI        = tostring(AF["uri"]),\n    HTTPMethod = tostring(AF["method"]),\n    Direction  = tostring(AF["direction"])\n| extend ReconstructedURL = strcat(Host, URI)\n| extend EffectiveURL = iff(isnotempty(RemoteUrl), RemoteUrl, ReconstructedURL)\n| where EffectiveURL has_any (IOCs)\n    or (EffectiveURL has_any (IOC_Hosts))\n| project\n    Timestamp,\n    DeviceName,\n    AccountName              = InitiatingProcessAccountName,\n    ActionType,\n    EffectiveURL,\n    ReconstructedURL,\n    Host,\n    URI,\n    HTTPMethod,\n    Direction,\n    RemoteIP,\n    RemotePort,\n    InitiatingProcessFileName,\n    InitiatingProcessCommandLine`;
    }
    case "MD5": case "SHA1": case "SHA256": {
      const hashField = cat;
      const initField = `InitiatingProcess${cat}`;
      const varName = `${cat}_IOCs`;
      const hashDyn = `dynamic([${kqlList(arr)}])`;
      return `let ${varName} = ${hashDyn};\nlet ProcEvents =\n    DeviceProcessEvents\n    | where Timestamp > ago(30d)\n    | where ${hashField} in~ (${varName}) or ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = iff(${hashField} in~ (${varName}), ${hashField}, ${initField}),\n        MatchedField = iff(${hashField} in~ (${varName}), "${hashField}", "${initField}"),\n        Detail       = strcat(FolderPath, FileName),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName, " > ", FileName)\n    | project Timestamp, DeviceName, AccountName, SourceTable="DeviceProcessEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = ProcessCommandLine;\nlet FileEvents =\n    DeviceFileEvents\n    | where Timestamp > ago(30d)\n    | where ${hashField} in~ (${varName}) or ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = iff(${hashField} in~ (${varName}), ${hashField}, ${initField}),\n        MatchedField = iff(${hashField} in~ (${varName}), "${hashField}", "${initField}"),\n        Detail       = strcat(FolderPath, FileName),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, InitiatingProcessAccountName, SourceTable="DeviceFileEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nlet ImageLoadEvents =\n    DeviceImageLoadEvents\n    | where Timestamp > ago(30d)\n    | where ${hashField} in~ (${varName}) or ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = iff(${hashField} in~ (${varName}), ${hashField}, ${initField}),\n        MatchedField = iff(${hashField} in~ (${varName}), "${hashField}", "${initField}"),\n        Detail       = strcat(FolderPath, FileName),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, InitiatingProcessAccountName, SourceTable="DeviceImageLoadEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nlet NetworkEvents =\n    DeviceNetworkEvents\n    | where Timestamp > ago(30d)\n    | where ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = ${initField},\n        MatchedField = "${initField}",\n        Detail       = strcat(RemoteIP, ":", tostring(RemotePort), " ", RemoteUrl),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, InitiatingProcessAccountName, SourceTable="DeviceNetworkEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nlet RegistryEvents =\n    DeviceRegistryEvents\n    | where Timestamp > ago(30d)\n    | where ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = ${initField},\n        MatchedField = "${initField}",\n        Detail       = strcat(RegistryKey, " \\\\ ", RegistryValueName),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, InitiatingProcessAccountName, SourceTable="DeviceRegistryEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nlet LogonEvents =\n    DeviceLogonEvents\n    | where Timestamp > ago(30d)\n    | where ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = ${initField},\n        MatchedField = "${initField}",\n        Detail       = strcat(LogonType, " | ", RemoteIP),\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName, SourceTable="DeviceLogonEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nlet MiscEvents =\n    DeviceEvents\n    | where Timestamp > ago(30d)\n    | where ${initField} in~ (${varName})\n    | extend\n        MatchedHash  = ${initField},\n        MatchedField = "${initField}",\n        Detail       = ActionType,\n        ProcessTree  = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName, SourceTable="DeviceEvents",\n        MatchedHash, MatchedField, Detail, ProcessTree,\n        CommandLine = InitiatingProcessCommandLine;\nunion ProcEvents, FileEvents, ImageLoadEvents,\n      NetworkEvents, RegistryEvents, LogonEvents, MiscEvents\n| summarize\n    FirstSeen    = min(Timestamp),\n    LastSeen     = max(Timestamp),\n    EventCount   = count(),\n    Accounts     = make_set(AccountName),\n    Details      = make_set(Detail),\n    ProcessTrees = make_set(ProcessTree),\n    CommandLines = make_set(CommandLine)\n    by DeviceName, SourceTable, MatchedHash, MatchedField\n| sort by FirstSeen desc`;
    }
    case "FILE_NAME":
      return `DeviceFileEvents\n| where FileName in~ (${kqlList(arr)})\n| project-reorder Timestamp, DeviceName, FileName, FolderPath, SHA256, ActionType, InitiatingProcessFileName;\nunion DeviceProcessEvents\n| where FileName in~ (${kqlList(arr)}) or ProcessCommandLine has_any (${kqlList(arr)})\n| project-reorder Timestamp, DeviceName, FileName, ProcessCommandLine, SHA256`;
    case "FILE_PATH": {
      const pathDyn = `dynamic([${arr.map((p) => `@"${p.replace(/"/g, '\\"')}"`).join(", ")}])`;
      return `let ScopedPaths = ${pathDyn};\nlet ProcEvents =\n    DeviceProcessEvents\n    | where Timestamp > ago(30d)\n    | where FolderPath has_any (ScopedPaths) or InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = strcat(FolderPath, FileName),\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName, " > ", FileName)\n    | project Timestamp, DeviceName, AccountName, SourceTable="DeviceProcessEvents",\n        Detail, ProcessTree, CommandLine = ProcessCommandLine,\n        SHA256, InitiatingProcessSHA256;\nlet FileEvents =\n    DeviceFileEvents\n    | where Timestamp > ago(30d)\n    | where FolderPath has_any (ScopedPaths) or InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = strcat(FolderPath, FileName),\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, SourceTable="DeviceFileEvents",\n        Detail, ProcessTree, CommandLine = InitiatingProcessCommandLine,\n        SHA256, InitiatingProcessSHA256;\nlet ImageLoadEvents =\n    DeviceImageLoadEvents\n    | where Timestamp > ago(30d)\n    | where FolderPath has_any (ScopedPaths) or InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = strcat(FolderPath, FileName),\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, SourceTable="DeviceImageLoadEvents",\n        Detail, ProcessTree, CommandLine = InitiatingProcessCommandLine,\n        SHA256, InitiatingProcessSHA256;\nlet NetworkEvents =\n    DeviceNetworkEvents\n    | where Timestamp > ago(30d)\n    | where InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = strcat(RemoteIP, ":", tostring(RemotePort), " ", RemoteUrl),\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, SourceTable="DeviceNetworkEvents",\n        Detail, ProcessTree, CommandLine = InitiatingProcessCommandLine,\n        SHA256 = "", InitiatingProcessSHA256;\nlet RegistryEvents =\n    DeviceRegistryEvents\n    | where Timestamp > ago(30d)\n    | where InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = strcat(RegistryKey, " \\\\ ", RegistryValueName),\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, SourceTable="DeviceRegistryEvents",\n        Detail, ProcessTree, CommandLine = InitiatingProcessCommandLine,\n        SHA256 = "", InitiatingProcessSHA256;\nlet MiscEvents =\n    DeviceEvents\n    | where Timestamp > ago(30d)\n    | where InitiatingProcessFolderPath has_any (ScopedPaths)\n    | extend\n        Detail      = ActionType,\n        ProcessTree = strcat(InitiatingProcessParentFileName, " > ", InitiatingProcessFileName)\n    | project Timestamp, DeviceName, AccountName, SourceTable="DeviceEvents",\n        Detail, ProcessTree, CommandLine = InitiatingProcessCommandLine,\n        SHA256 = "", InitiatingProcessSHA256;\nunion ProcEvents, FileEvents, ImageLoadEvents, NetworkEvents, RegistryEvents, MiscEvents\n| summarize\n    FirstSeen    = min(Timestamp),\n    LastSeen     = max(Timestamp),\n    EventCount   = count(),\n    Accounts     = make_set(AccountName),\n    Details      = make_set(Detail),\n    CommandLines = make_set(CommandLine),\n    SHA256s      = make_set(SHA256)\n    by DeviceName, SourceTable, ProcessTree\n| sort by FirstSeen desc`;
    }
    case "EMAIL":
      return `EmailEvents\n| where SenderFromAddress in~ (${kqlList(arr)})\n| project Timestamp, Subject, SenderFromAddress, RecipientEmailAddress, DeliveryAction, NetworkMessageId`;
    case "CVE":
      return `DeviceTvmSoftwareVulnerabilities\n| where CveId has_any (${kqlList(arr)})\n| summarize make_list(CveId) by DeviceName, OSPlatform`;
    case "SCHEDULED_TASK": {
      // Extract names from "Name" or "Name → target" canonical strings
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `let TaskNames = dynamic([${names.map((n) => `"${n.replace(/"/g, '\\"')}"`).join(", ")}]);\nDeviceProcessEvents\n| where FileName in~ ("schtasks.exe", "at.exe", "wmic.exe", "powershell.exe", "pwsh.exe")\n| where ProcessCommandLine has_any (TaskNames)\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine\nunion (\n    DeviceRegistryEvents\n    | where RegistryKey has "Schedule\\\\TaskCache\\\\Tasks"\n    | where RegistryValueData has_any (TaskNames) or RegistryValueName has_any (TaskNames)\n    | project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName\n)`;
    }
    case "SERVICE": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `let SvcNames = dynamic([${names.map((n) => `"${n.replace(/"/g, '\\"')}"`).join(", ")}]);\nDeviceProcessEvents\n| where FileName in~ ("sc.exe", "powershell.exe", "pwsh.exe","cmd.exe", "services.exe")\n| where ProcessCommandLine has_any (SvcNames)\n| project-reorder Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName;\nunion (\n    DeviceRegistryEvents\n    | where RegistryKey has "SYSTEM\\\\CurrentControlSet\\\\Services"\n    | where RegistryKey has_any (SvcNames)\n    | project-reorder Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, ActionType, InitiatingProcessFileName\n)`;
    }
    case "COMMAND_LINE": {
      // Extract distinctive tokens: quoted strings, paths, flags after / or -
      const tokens = new Set();
      arr.forEach((cl) => {
        const s = String(cl);
        // Quoted strings
        (s.match(/"[^"]{4,80}"/g) || []).forEach(m => tokens.add(m.slice(1, -1)));
        // Paths
        (s.match(/[A-Za-z]:\\[^\s"']{3,150}/g) || []).forEach(m => tokens.add(m));
        (s.match(/%[A-Z_]+%\\[^\s"']{2,100}/gi) || []).forEach(m => tokens.add(m));
        // Distinctive flags / suffixes
        (s.match(/\/tn\s+\S+/gi) || []).forEach(m => tokens.add(m));
      });
      const distinctive = [...tokens].filter((t) => t.length > 3 && !/^\/?[a-z]+$/i.test(t)).slice(0, 20);
      const search = distinctive.length ? distinctive : arr.slice(0, 10);
      return `let CmdPatterns = dynamic([${search.map((t) => `"${String(t).replace(/"/g, '\\"')}"`).join(", ")}]);\nDeviceProcessEvents\n| where ProcessCommandLine has_any (CmdPatterns) or InitiatingProcessCommandLine has_any (CmdPatterns)\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine`;
    }
    default: return null;
  }
};

const huntCQL = (cat, arr) => {
  const cqlIn = (field) => `in(field="${field}", values=[${arr.map((v) => `"${v}"`).join(",")}], ignoreCase=true)`;
  const cqlInWild = (field) => `in(field="${field}", values=[${arr.map((v) => `"*${v}*"`).join(",")}], ignoreCase=true)`;
  switch (cat) {
    case "IPV4":
      return `#event_simpleName=NetworkConnectIP4\n| ${cqlIn("RemoteAddressIP4")}\n| groupBy([ComputerName, RemoteAddressIP4, RemotePort, ImageFileName], function=stats([count(as=Total), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)]), limit=max)${CQL_TIME_FMT()}`;
    case "IPV6":
      return `#event_simpleName=NetworkConnectIP6\n| ${cqlIn("RemoteAddressIP6")}\n| groupBy([ComputerName, RemoteAddressIP6, RemotePort, ImageFileName], function=stats([count(as=Total), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)]), limit=max)${CQL_TIME_FMT()}`;
    case "DOMAIN":
      return `#event_simpleName=DnsRequest\n| ${cqlInWild("DomainName")}\n| groupBy([ComputerName, DomainName, RespondingDnsServer, ImageFileName], function=stats([count(as=Total), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)]), limit=max)${CQL_TIME_FMT()}`;
    case "URL": {
      // defineTable-based URL hunt: builds an in-memory URLHunt lookup from the
      // IOC URLs, then correlates DnsRequest (domain match) and HttpRequest
      // (full URL match, query string excluded) against it.
      const withScheme = arr.map((u) => (u.includes("://") ? u : "https://" + u));
      const urlList = withScheme.map((u) => `        "${u.replace(/"/g, '\\"')}"`).join(",\n");
      return `defineTable(query={\n| createEvents([\n${urlList}\n      ])\n|parseUrl(@rawstring)\n|rename(field="@rawstring.host", as="DomainName")\n|rename(field="@rawstring.path", as="Uri")\n|rename(field="@rawstring", as="IOC-Reference")\n}, include=["IOC-Reference",DomainName,Uri], name="URLHunt")\n|#event_simpleName=/HttpRequest|DnsRequest/iF\n|case{\n  #event_simpleName=HttpRequest |rename(field="FileName", as="ContextBaseFileName")|FullURL:= format(format="htps://%s%s", field=[HttpHost,HttpPath])|parseUrl(FullURL);*\n}\n|case{\n  #event_simpleName=/DnsRequest/iF |match(file="URLHunt", field=[DomainName],column=[DomainName],ignoreCase=true,nrows=max,strict=true)|drop([Uri])|Hunt1:=" Domain Match ";\n  #event_simpleName=/HttpRequest/iF |match(file="URLHunt", field=[HttpHost,FullURL.path],column=[DomainName,Uri],ignoreCase=true,nrows=max,strict=true)|Hunt2:=" Full URL Match (except query) ";\n  // #event_simpleName=/HttpRequest/iF |match(file="URLHunt", field=[HttpHost],column=[DomainName],ignoreCase=true,nrows=max,strict=true)|Hunt3:="  Domain Match  "; //Uncomment for advanced Hunting (Only domain match for HttpRequest)\n}\n|Hunt:=concat(Hunt1,Hunt2,Hunt3)\n|DomainName:=coalesce(DomainName,HttpHost)\n|groupBy([@timestamp,ComputerName,ContextBaseFileName,#event_simpleName,DomainName,HttpPath,HttpMethod],function=collect([Hunt]),limit=max)`;
    }
    case "MD5":
      return cqlHashHunt("MD5HashData", arr);
    case "SHA1":
      return cqlHashHunt("SHA1HashData", arr);
    case "SHA256":
      return cqlHashHunt("SHA256HashData", arr);
    case "FILE_NAME":
      return `#event_simpleName=/ProcessRollup2|Written/iF\n|case{\n\t#event_simpleName=/Written/iF| FileName=/(${cqlPat(arr)})/iF |HuntObject:= FileName |HuntLogic:= "File written to disk";\n\t#event_simpleName=/ProcessRollup2/iF| CommandLine=/(${cqlPat(arr)})/iF |HuntObject:= CommandLine |HuntLogic:= "File / Payload execution via commandline";\n}\n|groupBy([@timetamp,ComputerName,UserName,HuntLogic,HuntObject,ContextBaseFileName,IsOnRemovableDisk,ZoneIdentifier,ParentBaseFileName], limit=max)`;
    case "FILE_PATH": {
      // CrowdStrike doesn't log drive letters — strip C:\ D:\ etc. from paths
      const cqlPaths = arr.map((p) => p.replace(/^[A-Za-z]:\\/, "\\\\"));
      return `#event_simpleName=ProcessRollup2 OR #event_simpleName=NewExecutableWritten\n| ImageFileName=/(${cqlPaths.map(reEsc).join("|")})/i\n| groupBy([ComputerName, ImageFileName, CommandLine, SHA256HashData], function=stats([count(as=Total), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)]), limit=max)${CQL_TIME_FMT()}`;
    }
    case "EMAIL":
      return `#event_simpleName=UserLogon OR #event_simpleName=SSOLogin\n| ${cqlIn("UserPrincipal")}\n| groupBy([ComputerName, UserPrincipal, LogonType], function=stats([count(as=Total), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)]), limit=max)${CQL_TIME_FMT()}`;
    case "SCHEDULED_TASK": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      const namePat = names.map(reEsc).join("|");
      return `#event_simpleName=/ProcessRollup2/iF\n|case{\n\tImageFileName=/(schtasks\\.exe|at\\.exe|wmic\\.exe|powershell\\.exe|pwsh\\.exe)/iF| CommandLine=/(${namePat})/iF |HuntObject:= CommandLine |HuntLogic:= "Scheduled task created/modified via commandline";\n}\n|groupBy([@timestamp,ComputerName,UserName,HuntLogic,HuntObject,ImageFileName,ParentBaseFileName], limit=max)`;
    }
    case "SERVICE": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      const namePat = names.map(reEsc).join("|");
      return `#event_simpleName=/ProcessRollup2/iF\n|case{\n\tImageFileName=/(sc\\.exe|powershell\\.exe|pwsh\\.exe)/iF| CommandLine=/(${namePat})/iF |HuntObject:= CommandLine |HuntLogic:= "Service created/modified via commandline";\n}\n|groupBy([@timestamp,ComputerName,UserName,HuntLogic,HuntObject,ImageFileName,ParentBaseFileName], limit=max)`;
    }
    case "COMMAND_LINE": {
      // Extract distinctive tokens for regex hunting
      const tokens = new Set();
      arr.forEach((cl) => {
        const s = String(cl);
        (s.match(/"[^"]{4,80}"/g) || []).forEach(m => tokens.add(m.slice(1, -1)));
        (s.match(/[A-Za-z]:\\[^\s"']{3,150}/g) || []).forEach(m => tokens.add(m));
      });
      const distinctive = [...tokens].filter((t) => t.length > 3).slice(0, 15);
      const pat = (distinctive.length ? distinctive : arr.slice(0, 10)).map(reEsc).join("|");
      return `#event_simpleName=/ProcessRollup2/iF\n| CommandLine=/(${pat})/iF\n|groupBy([@timestamp,ComputerName,UserName,ImageFileName,CommandLine,ParentBaseFileName], limit=max)`;
    }
    default: return null;
  }
};

const huntSPL = (cat, arr) => {
  const quoted = arr.map((v) => `"${v}"`).join(", ");
  switch (cat) {
    case "IPV4": case "IPV6":
      return `index=* (dest_ip IN (${quoted}) OR src_ip IN (${quoted}))\n| table _time, host, src_ip, dest_ip, dest_port, process_name, app`;
    case "DOMAIN":
      return `index=* sourcetype=stream:dns OR sourcetype=dns\n| search query IN (${arr.map((d) => `"*${d}*"`).join(", ")})\n| table _time, host, query, answer, src_ip`;
    case "URL":
      return `index=* sourcetype=proxy OR sourcetype=web\n| search url IN (${arr.map((u) => `"*${u}*"`).join(", ")})\n| table _time, host, url, dest_ip, status, user`;
    case "MD5":
      return `index=* (file_hash IN (${quoted}) OR MD5 IN (${quoted}))\n| table _time, host, file_name, file_path, file_hash, process_name`;
    case "SHA1":
      return `index=* (file_hash IN (${quoted}) OR SHA1 IN (${quoted}))\n| table _time, host, file_name, file_path, file_hash, process_name`;
    case "SHA256":
      return `index=* (file_hash IN (${quoted}) OR SHA256 IN (${quoted}))\n| table _time, host, file_name, file_path, file_hash, process_name`;
    case "FILE_NAME": case "FILE_PATH":
      return `index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"\n| search (TargetFilename IN (${arr.map((f) => `"*${f}*"`).join(", ")}) OR Image IN (${arr.map((f) => `"*${f}*"`).join(", ")}))\n| table _time, host, Image, TargetFilename, EventCode`;
    case "EMAIL":
      return `index=* sourcetype=ms:o365:management:activity OR sourcetype=exchange\n| search (SenderAddress IN (${quoted}) OR UserId IN (${quoted}))\n| table _time, SenderAddress, RecipientAddress, Subject, Operation`;
    case "CVE":
      return `index=* sourcetype=tenable:sc:vuln OR sourcetype=qualys\n| search cve IN (${quoted})\n| table _time, host, cve, severity, plugin_name`;
    case "SCHEDULED_TASK": {
      const names = arr.map((v) => `"*${v.split(" → ")[0].trim()}*"`).join(", ");
      return `index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1\n| search (Image="*schtasks.exe" OR Image="*at.exe" OR Image="*powershell.exe" OR Image="*wmic.exe")\n| search CommandLine IN (${names})\n| table _time, host, Image, CommandLine, ParentImage, User`;
    }
    case "SERVICE": {
      const names = arr.map((v) => `"*${v.split(" → ")[0].trim()}*"`).join(", ");
      return `index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1\n| search (Image="*sc.exe" OR Image="*powershell.exe")\n| search CommandLine IN (${names})\n| table _time, host, Image, CommandLine, ParentImage, User`;
    }
    case "COMMAND_LINE": {
      const tokens = new Set();
      arr.forEach((cl) => {
        (String(cl).match(/"[^"]{4,80}"/g) || []).forEach(m => tokens.add(m.slice(1, -1)));
        (String(cl).match(/[A-Za-z]:\\[^\s"']{3,150}/g) || []).forEach(m => tokens.add(m));
      });
      const distinctive = [...tokens].filter((t) => t.length > 3).slice(0, 15);
      const patterns = (distinctive.length ? distinctive : arr.slice(0, 10)).map((t) => `"*${t}*"`).join(", ");
      return `index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1\n| search CommandLine IN (${patterns})\n| table _time, host, Image, CommandLine, ParentImage, User`;
    }
    default: return null;
  }
};

const huntAQL = (cat, arr) => {
  const ql = (a) => a.map((v) => `'${v.replace(/'/g, "''")}'`).join(", ");
  switch (cat) {
    case "IPV4": case "IPV6":
      return `${AQL_BASE}${AQL_NET} FROM events WHERE sourceip IN (${ql(arr)}) OR destinationip IN (${ql(arr)})${AQL_TAIL}`;
    case "DOMAIN":
      return `${AQL_BASE}${AQL_NET} FROM events WHERE (${ilikeOr("url", arr)})\n    OR (${ilikeOr("hostname", arr)})${AQL_TAIL}`;
    case "URL": {
      const hosts = [...new Set(arr.map((u) => { try { return u.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0]; } catch { return u; } }))];
      const allTerms = [...new Set([...arr, ...hosts])];
      return `${AQL_BASE}${AQL_NET} FROM events WHERE (${ilikeOr("url", allTerms)})\n    OR (${ilikeOr("hostname", hosts)})${AQL_TAIL}`;
    }
    case "MD5":
      return `${AQL_BASE}${aqlHashFields("MD5", "MD5 Hash")} FROM events WHERE (${arr.map((v) => `"MD5 Hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})\n    OR (${arr.map((v) => `"file hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})${AQL_TAIL}`;
    case "SHA1":
      return `${AQL_BASE}${aqlHashFields("SHA1", "SHA1 Hash")} FROM events WHERE (${arr.map((v) => `"SHA1 Hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})\n    OR (${arr.map((v) => `"file hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})${AQL_TAIL}`;
    case "SHA256":
      return `${AQL_BASE}${aqlHashFields("SHA256", "SHA256 Hash")} FROM events WHERE (${arr.map((v) => `"SHA256 Hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})\n    OR (${arr.map((v) => `"file hash" ILIKE '${v.replace(/'/g, "''")}'`).join("\n    OR ")})${AQL_TAIL}`;
    case "EMAIL":
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("userName", arr)}${AQL_TAIL}`;
    case "FILE_NAME": case "FILE_PATH":
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("payload", arr)}${AQL_TAIL}`;
    case "CVE":
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("payload", arr)}${AQL_TAIL}`;
    case "SCHEDULED_TASK": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("payload", names)}${AQL_TAIL}`;
    }
    case "SERVICE": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("payload", names)}${AQL_TAIL}`;
    }
    case "COMMAND_LINE": {
      const tokens = new Set();
      arr.forEach((cl) => {
        (String(cl).match(/"[^"]{4,80}"/g) || []).forEach((m) => tokens.add(m.slice(1, -1)));
        (String(cl).match(/[A-Za-z]:\\[^\s"']{3,150}/g) || []).forEach((m) => tokens.add(m));
      });
      const distinctive = [...tokens].filter((t) => t.length > 3).slice(0, 15);
      const patterns = distinctive.length ? distinctive : arr.slice(0, 10);
      return `${AQL_BASE}${AQL_NET} FROM events WHERE ${ilikeOr("payload", patterns)}${AQL_TAIL}`;
    }
    default: return null;
  }
};

// Sigma — generic, SIEM-agnostic detection format (SigmaHQ taxonomy).
// Only covers categories with a well-established, unambiguous Sigma logsource
// category. EMAIL and CVE are deliberately omitted: Sigma has no single
// universally-standard mail logsource category, and Sigma is a log-matching
// format (not applicable to CVE/vulnerability-database matching) — returning
// null here (same as CQL already does for CVE) beats fabricating a
// non-standard mapping.
const huntSigma = (cat, arr, sourceUrl) => {
  const yamlList = (items, indent = "        ") =>
    items.map((v) => `${indent}- '${String(v).replace(/'/g, "''")}'`).join("\n");
  const sourceLabel = (sourceUrl && sourceUrl !== "(pasted JSON)" && sourceUrl !== "(raw paste)")
    ? defang(stripScheme(sourceUrl)) : "threat intelligence enrichment";

  switch (cat) {
    case "IPV4": case "IPV6":
      return `title: Network Connection to Known-Malicious IP
status: experimental
description: Detects network connections to IP(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: network_connection
detection:
    selection:
        DestinationIp:
${yamlList(arr)}
    condition: selection
falsepositives:
    - Legitimate connections to shared/CDN/cloud infrastructure
level: high`;

    case "DOMAIN":
      return `title: DNS Query for Known-Malicious Domain
status: experimental
description: Detects DNS resolution of domain(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: dns_query
detection:
    selection:
        query|contains:
${yamlList(arr)}
    condition: selection
falsepositives:
    - Unknown
level: high`;

    case "URL": {
      const hosts = [...new Set(arr.map((u) => { try { return u.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0]; } catch { return u; } }))];
      return `title: Proxy Request to Known-Malicious URL
status: experimental
description: Detects HTTP(S) requests matching URL(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: proxy
detection:
    selection_url:
        c-uri|contains:
${yamlList(arr)}
    selection_host:
        cs-host:
${yamlList(hosts)}
    condition: 1 of selection_*
falsepositives:
    - Unknown
level: high`;
    }

    case "MD5": case "SHA1": case "SHA256": {
      return `title: Process Creation Matching Known-Malicious ${cat} Hash
status: experimental
description: Detects process creation events where the file hash matches (a) known-malicious ${cat}(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Hashes|contains:
${yamlList(arr)}
    condition: selection
falsepositives:
    - Unknown
level: high`;
    }

    case "FILE_NAME":
      return `title: Process Creation Matching Known-Malicious File Name
status: experimental
description: Detects process creation events where the image file name matches (a) known-malicious file name(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
${yamlList(arr.map((f) => `\\${f}`))}
    condition: selection
falsepositives:
    - Legitimate file sharing the same name in a different location
level: high`;

    case "FILE_PATH":
      return `title: File Event Matching Known-Malicious File Path
status: experimental
description: Detects file creation/write events matching (a) known-malicious file path(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|contains:
${yamlList(arr)}
    condition: selection
falsepositives:
    - Unknown
level: high`;

    case "SCHEDULED_TASK": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `title: Scheduled Task Creation/Modification Matching Known-Malicious Task Name
status: experimental
description: Detects scheduled task creation/modification via schtasks.exe/at.exe/PowerShell matching task name(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: process_creation
    product: windows
detection:
    selection_tools:
        Image|endswith:
            - '\\schtasks.exe'
            - '\\at.exe'
            - '\\powershell.exe'
            - '\\pwsh.exe'
    selection_name:
        CommandLine|contains:
${yamlList(names)}
    condition: all of selection_*
falsepositives:
    - Legitimate scheduled task administration
level: high`;
    }

    case "SERVICE": {
      const names = arr.map((v) => v.split(" → ")[0].trim());
      return `title: Service Creation/Modification Matching Known-Malicious Service Name
status: experimental
description: Detects service creation/modification via sc.exe/PowerShell matching service name(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: process_creation
    product: windows
detection:
    selection_tools:
        Image|endswith:
            - '\\sc.exe'
            - '\\powershell.exe'
            - '\\pwsh.exe'
    selection_name:
        CommandLine|contains:
${yamlList(names)}
    condition: all of selection_*
falsepositives:
    - Legitimate service administration
level: high`;
    }

    case "COMMAND_LINE": {
      const tokens = new Set();
      arr.forEach((cl) => {
        (String(cl).match(/"[^"]{4,80}"/g) || []).forEach((m) => tokens.add(m.slice(1, -1)));
        (String(cl).match(/[A-Za-z]:\\[^\s"']{3,150}/g) || []).forEach((m) => tokens.add(m));
      });
      const distinctive = [...tokens].filter((t) => t.length > 3).slice(0, 15);
      const patterns = distinctive.length ? distinctive : arr.slice(0, 10);
      return `title: Process Creation Matching Known-Malicious Command Line
status: experimental
description: Detects process creation events where the command line matches pattern(s) sourced from ${sourceLabel}
references:
    - Intel Extractor enrichment via hxxps[://]aamir-muhammad[.]github[.]io/Intel-Extractor
author: Aamir Muhammad
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
${yamlList(patterns)}
    condition: selection
falsepositives:
    - Unknown
level: high`;
    }

    default: return null;
  }
};

// Categories that support hunt queries
const HUNT_CATS = new Set(["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","FILE_NAME","FILE_PATH","EMAIL","CVE","SCHEDULED_TASK","SERVICE","COMMAND_LINE"]);

// ============================================================
//  Page scrape helpers
// ============================================================
// Extract just the article body from raw HTML, stripping navigation chrome,
// footers, sidebars, cookie banners etc. so the AI summarizer gets clean
// prose instead of menu text. IOC extraction still uses the full-page text.
const extractArticleBody = (html) => {
  let h = html;
  // 1) Strip elements that are never article content
  h = h.replace(/<(script|style|noscript|iframe|svg|form|button|input|select|textarea|label)\b[\s\S]*?<\/\1>/gi, " ");
  h = h.replace(/<(nav|header|footer|aside|menu|menuitem)\b[\s\S]*?<\/\1>/gi, " ");
  // 2) Strip common non-content class/id patterns (cookie banners, share widgets, nav bars)
  h = h.replace(/<[^>]+(?:class|id)=["'][^"']*(?:cookie|consent|gdpr|banner|popup|modal|sidebar|widget|share|social|newsletter|subscribe|comment|ad-|advertisement|masthead|top-bar|site-header|site-footer|breadcrumb|pagination|related-post|recommended)[^"']*["'][^>]*>[\s\S]*?<\/[^>]+>/gi, " ");
  // 3) Find ALL <article> blocks and pick the LONGEST. The old lazy *? grabbed the
  // shortest match — on sites with nested <article> cards (related posts, sidebars)
  // that returned a tiny blurb, which produced < 300 chars and no API call fired.
  const articleAll = [...h.matchAll(/<article\b[^>]*>([\s\S]*?)<\/article>/gi)];
  if (articleAll.length) {
    const longest = articleAll.reduce((a, b) => (a[1].length >= b[1].length ? a : b));
    if (longest[1].length > 500) return htmlToText(longest[1]);
  }
  // 4) Same for <main>
  const mainAll = [...h.matchAll(/<main\b[^>]*>([\s\S]*?)<\/main>/gi)];
  if (mainAll.length) {
    const longest = mainAll.reduce((a, b) => (a[1].length >= b[1].length ? a : b));
    if (longest[1].length > 500) return htmlToText(longest[1]);
  }
  // 5) Try role="main" or role="article"
  const roleMatch = h.match(/<[^>]+role=["'](?:main|article)["'][^>]*>([\s\S]*?)<\/[^>]+>/i);
  if (roleMatch && roleMatch[1].length > 500) return htmlToText(roleMatch[1]);
  // 6) Fallback: return the stripped HTML (nav/header/footer already removed above)
  return htmlToText(h);
};

const htmlToText = (html) =>
  html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<a\b[^>]*?href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, " $2 $1 ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(td|th|tr|p|div|li|h[1-6]|pre|blockquote|section|table)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
    .replace(/&#0?39;|&apos;/gi, "'").replace(/&quot;/gi, '"')
    .replace(/&#92;|&bsol;/gi, "\\")
    .replace(/[ \t]+\n/g, "\n");

// PDF text extraction using pdf.js loaded from CDN at runtime (no bundling — the
// dynamic import URL is resolved by the browser, never by Rollup, so the build
// never tries to resolve a "pdfjs-dist" package). Extracts the PDF's real text
// layer — unlike ASCII scraping which can't see compressed content.
const PDFJS_CDN = "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/4.7.76";
let pdfjsPromise = null;
const loadPdfJs = () => {
  if (typeof window !== "undefined" && window.pdfjsLib) return Promise.resolve(window.pdfjsLib);
  if (pdfjsPromise) return pdfjsPromise;
  pdfjsPromise = import(/* @vite-ignore */ `${PDFJS_CDN}/pdf.min.mjs`)
    .then((mod) => {
      const lib = mod && mod.getDocument ? mod : (typeof window !== "undefined" ? window.pdfjsLib : null);
      if (!lib) throw new Error("pdf.js module has no getDocument");
      lib.GlobalWorkerOptions.workerSrc = `${PDFJS_CDN}/pdf.worker.min.mjs`;
      return lib;
    })
    .catch((e) => { pdfjsPromise = null; console.warn("pdf.js CDN load failed:", e.message || e); return null; });
  return pdfjsPromise;
};

const extractPdfText = async (arrayBuffer) => {
  try {
    if (!arrayBuffer || arrayBuffer.byteLength < 1000) return null; // too small to be a real PDF
    const pdfjs = await loadPdfJs();
    if (!pdfjs) return null;
    const loadingTask = pdfjs.getDocument({ data: arrayBuffer, isEvalSupported: false });
    const pdf = await loadingTask.promise;
    const parts = [];
    for (let i = 1; i <= pdf.numPages; i++) {
      const page = await pdf.getPage(i);
      const content = await page.getTextContent();
      const line = content.items.map((it) => (typeof it.str === "string" ? it.str : "")).join(" ");
      if (line.trim()) parts.push(line);
    }
    const out = parts.join("\n\n");
    // Guard: a scanned/image-only PDF has no text layer — return null so the
    // caller falls back cleanly instead of surfacing an empty result.
    return out.trim().length > 40 ? out : null;
  } catch (e) {
    console.warn("pdf.js extraction failed:", e.message || e);
    return null;
  }
};

// DOCX text extraction using mammoth.js loaded from CDN at runtime
const MAMMOTH_CDN = "https://cdnjs.cloudflare.com/ajax/libs/mammoth/1.8.0/mammoth.browser.min.js";
let mammothPromise = null;
const loadMammoth = () => {
  if (typeof window !== "undefined" && window.mammoth) return Promise.resolve(window.mammoth);
  if (mammothPromise) return mammothPromise;
  mammothPromise = new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = MAMMOTH_CDN;
    s.onload = () => resolve(window.mammoth);
    s.onerror = () => { mammothPromise = null; reject(new Error("mammoth CDN load failed")); };
    document.head.appendChild(s);
  });
  return mammothPromise;
};

const extractDocxText = async (arrayBuffer) => {
  try {
    const mammoth = await loadMammoth();
    if (!mammoth) return null;
    const result = await mammoth.extractRawText({ arrayBuffer });
    const text = result?.value || "";
    return text.trim().length > 40 ? text : null;
  } catch (e) {
    console.warn("DOCX extraction failed:", e.message || e);
    return null;
  }
};

// PPTX text extraction using JSZip loaded from CDN at runtime
// PPTX files are ZIP archives with XML slides containing text in <a:t> tags
const JSZIP_CDN = "https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js";
let jszipPromise = null;
const loadJSZip = () => {
  if (typeof window !== "undefined" && window.JSZip) return Promise.resolve(window.JSZip);
  if (jszipPromise) return jszipPromise;
  jszipPromise = new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = JSZIP_CDN;
    s.onload = () => resolve(window.JSZip);
    s.onerror = () => { jszipPromise = null; reject(new Error("JSZip CDN load failed")); };
    document.head.appendChild(s);
  });
  return jszipPromise;
};

const extractPptxText = async (arrayBuffer) => {
  try {
    const JSZip = await loadJSZip();
    if (!JSZip) return null;
    const zip = await JSZip.loadAsync(arrayBuffer);
    const parts = [];
    // Iterate slide XML files in order (slide1.xml, slide2.xml, ...)
    const slideFiles = Object.keys(zip.files)
      .filter((n) => /^ppt\/slides\/slide\d+\.xml$/i.test(n))
      .sort((a, b) => {
        const na = parseInt(a.match(/slide(\d+)/i)?.[1] || "0");
        const nb = parseInt(b.match(/slide(\d+)/i)?.[1] || "0");
        return na - nb;
      });
    for (const name of slideFiles) {
      const xml = await zip.files[name].async("text");
      // Extract text from <a:t>...</a:t> tags
      const texts = [];
      xml.replace(/<a:t[^>]*>([^<]*)<\/a:t>/gi, (_, t) => { if (t.trim()) texts.push(t.trim()); return ""; });
      if (texts.length) parts.push(texts.join(" "));
    }
    // Also check notesSlides for speaker notes (often contain IOCs)
    const noteFiles = Object.keys(zip.files).filter((n) => /^ppt\/notesSlides\/notesSlide\d+\.xml$/i.test(n));
    for (const name of noteFiles) {
      const xml = await zip.files[name].async("text");
      const texts = [];
      xml.replace(/<a:t[^>]*>([^<]*)<\/a:t>/gi, (_, t) => { if (t.trim()) texts.push(t.trim()); return ""; });
      if (texts.length) parts.push(texts.join(" "));
    }
    const out = parts.join("\n\n");
    return out.trim().length > 40 ? out : null;
  } catch (e) {
    console.warn("PPTX extraction failed:", e.message || e);
    return null;
  }
};

// XLSX text extraction using SheetJS (already bundled)
const extractXlsxText = (arrayBuffer) => {
  try {
    const wb = XLSX.read(arrayBuffer, { type: "array" });
    const parts = [];
    wb.SheetNames.forEach((name) => {
      const ws = wb.Sheets[name];
      const csv = XLSX.utils.sheet_to_csv(ws, { blankrows: false });
      if (csv.trim()) parts.push(csv);
    });
    const out = parts.join("\n\n");
    return out.trim().length > 10 ? out : null;
  } catch (e) {
    console.warn("XLSX extraction failed:", e.message || e);
    return null;
  }
};

// Supported upload formats and their MIME/extension mapping
const UPLOAD_ACCEPT = ".pdf,.txt,.csv,.md,.html,.htm,.json,.eml,.docx,.xlsx,.xls,.pptx";

const SCRAPE_DENY = ["w3.org","schema.org","googleapis.com","gstatic.com","google.com","google-analytics.com","googletagmanager.com","doubleclick.net","facebook.com","twitter.com","x.com","t.co","linkedin.com","youtube.com","youtu.be","instagram.com","cloudflare.com","cloudfront.net","jsdelivr.net","cdnjs.com","fontawesome.com","wordpress.org","wp.com","gravatar.com","cookiebot.com","onetrust.com","gmpg.org","bit.ly","gist.github.com"];
const hostOf = (s) => {
  try { return new URL(s.includes("://") ? s : "http://" + s).hostname.toLowerCase(); }
  catch { return String(s).toLowerCase(); }
};
const filterScraped = (data, articleUrl) => {
  const self = hostOf(articleUrl);
  const deny = (h) => h === self || SCRAPE_DENY.some((d) => h === d || h.endsWith("." + d));
  const out = {};
  Object.entries(data).forEach(([k, arr]) => {
    let v = arr;
    if (k === "DOMAIN") v = arr.filter((x) => !deny(x));
    if (k === "URL") v = arr.filter((x) => !deny(hostOf(x)));
    if (v.length) out[k] = v;
  });
  return out;
};

// ============================================================
//  Export helpers
// ============================================================
const csvCell = (v) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
const toCSV = (rows) => rows.map((r) => r.map(csvCell).join(",")).join("\n");
const downloadBlob = (blob, filename) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
};
const sanitizeSheet = (name, used) => {
  let n = String(name).replace(/[\\/?*[\]:]/g, "_").slice(0, 28) || "Sheet";
  let base = n, i = 1;
  while (used.has(n)) n = `${base}_${i++}`.slice(0, 31);
  used.add(n); return n;
};
const buildWorkbook = (sheets) => {
  const wb = XLSX.utils.book_new();
  const used = new Set();
  sheets.forEach(({ name, rows }) => {
    const ws = XLSX.utils.aoa_to_sheet(rows);
    XLSX.utils.book_append_sheet(wb, ws, sanitizeSheet(name, used));
  });
  const out = XLSX.write(wb, { bookType: "xlsx", type: "array" });
  return new Blob([out], { type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" });
};

export default function App() {
  const [mode, setMode] = useState("url");

  // Set custom favicon on mount
  useEffect(() => { setFavicon(); }, []);
  const [url, setUrl] = useState("https://securelist.com/whatsapp-vbs-rmm-campaign/120290/");
  const [jsonText, setJsonText] = useState("");
  const [rawText, setRawText] = useState("");
  const [iocData, setIocData] = useState(null);
  const [originData, setOriginData] = useState(null);           // cat → { value: "api"|"eng"|"both"|"pivot:x"|"article:N"|"custom" }
  // Ordered list of every source merged into the current result set — index 0
  // is always the very first article/source, which the AI summary/report
  // keep referring to even after more sources are added on top of it.
  const [articleSources, setArticleSources] = useState([]);     // [{ label: "Article 1", url }]
  const [showAddArticle, setShowAddArticle] = useState(false);
  const [showAddCustom, setShowAddCustom] = useState(false);
  const [addArticleUrl, setAddArticleUrl] = useState("");
  const [addArticleLoading, setAddArticleLoading] = useState(false);
  const [addCustomText, setAddCustomText] = useState("");
  const [registryDetails, setRegistryDetails] = useState([]);   // [{ key, valueName?, valueType?, data? }]
  const [meta, setMeta] = useState(null);                       // { title, description, url, tags[] }
  const [aiSummary, setAiSummary] = useState(null);             // { headline, summary, recommendations[] }
  const [aiState, setAiState] = useState("idle");               // idle | loading | done | error
  const [aiOpen, setAiOpen] = useState(false);
  const [aiScanOpen, setAiScanOpen] = useState(false);
  const [retryCount, setRetryCount] = useState(0);
  const [cooldown, setCooldown] = useState(0);                  // seconds until retry re-enabled
  const [enrichCache, setEnrichCache] = useState({});             // {iocKey: {loading,data,error}}
  const [aiScanState, setAiScanState] = useState("idle");         // idle | loading | done | error
  const [aiScanCounts, setAiScanCounts] = useState(null);         // {scheduled_tasks, services, registry_ops, command_lines, file_paths}
  const [aiScanError, setAiScanError] = useState("");
  const [references, setReferences] = useState([]);               // URLs pulled from IOC card as references

  // ---- AI Scan: on-demand deep artifact extraction ----
  // Sends article text to Worker /artifacts which uses same 4-tier model chain as /summarize.
  // Merges AI-found artifacts into existing IOC categories, deduped against regex-extracted ones.
  const runAIScan = async () => {
    const text = (articleClean || rawArticle || "").trim();
    if (!text || text.length < 300) {
      setAiScanError("Not enough article text to scan.");
      setAiScanState("error");
      return;
    }
    setAiScanState("loading");
    setAiScanError("");
    try {
      const res = await workerFetch(`${WORKER_BASE}/artifacts`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text.slice(0, 16000) }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = await res.json();
      if (j.error) throw new Error(j.error);

      // Merge into iocData + registryDetails
      let added = { scheduled_tasks: 0, services: 0, registry_ops: 0, command_lines: 0, file_paths: 0 };
      setIocData((prev) => {
        const out = { ...prev };
        const push = (cat, val) => {
          const existing = out[cat] || [];
          if (!existing.some((e) => e.toLowerCase() === String(val).toLowerCase())) {
            out[cat] = [...existing, val];
            return true;
          }
          return false;
        };

        // Scheduled tasks: canonical string "name → target" or just "name"
        (j.scheduled_tasks || []).forEach((t) => {
          if (!t || !t.name) return;
          let canon = String(t.name);
          if (t.target) canon += ` → ${t.target}`;
          if (t.trigger) canon += ` [${t.trigger}]`;
          if (push("SCHEDULED_TASK", canon)) added.scheduled_tasks++;
          if (t.command_line) push("COMMAND_LINE", String(t.command_line));
        });

        // Services
        (j.services || []).forEach((s) => {
          if (!s || !s.name) return;
          let canon = String(s.name);
          if (s.bin_path) canon += ` → ${s.bin_path}`;
          if (push("SERVICE", canon)) added.services++;
          if (s.command_line) push("COMMAND_LINE", String(s.command_line));
        });

        // Registry ops
        (j.registry_ops || []).forEach((r) => {
          if (!r || !r.key) return;
          let canon = String(r.key);
          if (r.value_name) canon += "\\" + r.value_name;
          if (r.data !== undefined && r.data !== null && r.data !== "") canon += " = " + r.data;
          if (r.value_type) canon += " (" + String(r.value_type).toUpperCase() + ")";
          if (push("REGISTRY", canon)) added.registry_ops++;
          if (r.command_line) push("COMMAND_LINE", String(r.command_line));
        });

        // Standalone command lines
        (j.command_lines || []).forEach((cl) => {
          if (typeof cl === "string" && cl.trim().length > 3) {
            if (push("COMMAND_LINE", cl.trim())) added.command_lines++;
          }
        });

        // File paths (only if legitimate — reject URL-like and short garbage)
        (j.file_paths || []).forEach((fp) => {
          if (typeof fp === "string" && fp.trim().length > 3) {
            const s = fp.trim();
            // Basic sanity: must look like a path
            if (/^[A-Za-z]:\\/.test(s) || s.startsWith("\\\\") || s.startsWith("%") || /^\/[^/].+\/[^/]+/.test(s)) {
              if (push("FILE_PATH", s)) added.file_paths++;
            }
          }
        });

        // Reorder by ORDER
        const ordered = {};
        ORDER.forEach((k) => { if (out[k]?.length) ordered[k] = out[k]; });
        Object.keys(out).forEach((k) => { if (!ordered[k] && out[k]?.length) ordered[k] = out[k]; });
        return applyWhitelist(ordered);
      });

      // Also merge structured registry details for hunt queries
      setRegistryDetails((prev) => {
        const seen = new Set(prev.map((d) => canonicalReg(d)));
        const added = [];
        (j.registry_ops || []).forEach((r) => {
          if (!r || !r.key) return;
          const det = { key: r.key, valueName: r.value_name || undefined, valueType: r.value_type || undefined, data: r.data !== undefined && r.data !== null ? String(r.data) : undefined };
          const c = canonicalReg(det);
          if (!seen.has(c)) { seen.add(c); added.push(det); }
        });
        return added.length ? [...prev, ...added] : prev;
      });

      setAiScanCounts(added);
      setAiScanState("done");
    } catch (e) {
      setAiScanError(e.message || String(e));
      setAiScanState("error");
    }
  };

  // ---- File upload: parse any supported format locally ----
  const fileInputRef = useRef(null);
  const [uploadDragging, setUploadDragging] = useState(false);

  const runUpload = async (file) => {
    if (!file) return;
    resetResults();
    setLoading(true);
    const ext = (file.name.split(".").pop() || "").toLowerCase();
    const fileName = file.name;
    let text = null;
    let isJson = false;

    try {
      if (ext === "pdf") {
        const buf = await file.arrayBuffer();
        text = await extractPdfText(buf);
        if (!text) throw new Error("Could not extract text from this PDF. It may be scanned/image-only.");
      } else if (ext === "docx") {
        const buf = await file.arrayBuffer();
        text = await extractDocxText(buf);
        if (!text) throw new Error("Could not extract text from this DOCX file.");
      } else if (ext === "pptx") {
        const buf = await file.arrayBuffer();
        text = await extractPptxText(buf);
        if (!text) throw new Error("Could not extract text from this PPTX file.");
      } else if (ext === "xlsx" || ext === "xls") {
        const buf = await file.arrayBuffer();
        text = extractXlsxText(buf);
        if (!text) throw new Error("Could not extract data from this spreadsheet.");
      } else if (ext === "json") {
        text = await file.text();
        isJson = true;
      } else if (["html", "htm"].includes(ext)) {
        const raw = await file.text();
        text = htmlToText(raw);
      } else {
        // txt, csv, md, eml — plain text
        text = await file.text();
      }

      if (!text || text.trim().length < 10) throw new Error("File appears empty or contains no extractable text.");

      // JSON files → try parseIocs first (MISP, STIX, iocparser.com exports)
      if (isJson) {
        try {
          const parsed = parseIocs(JSON.parse(text));
          if (Object.keys(parsed).length) {
            const origin = {};
            Object.entries(parsed).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "eng"; }); });
            { const { data: wd, refs: wr } = applyWhitelistAndRefs(parsed); setIocData(wd); setReferences(wr); }
            setOriginData(origin);
            setMeta({ title: fileName });
            setSourceUrl(`(uploaded: ${fileName})`);
            setRawArticle(text);
            setArticleClean(text);
            setLoading(false);
            return;
          }
        } catch { /* not structured IOC JSON — fall through to regex */ }
      }

      // Run local regex engine on extracted text
      const ex = extractIocs(text);
      const data = ex.data;
      if (!Object.keys(data).length) {
        throw new Error("No recognizable IOCs found in this file.");
      }

      const origin = {};
      Object.entries(data).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "eng"; }); });
      { const { data: wd, refs: wr } = applyWhitelistAndRefs(data); setIocData(wd); setReferences(wr); }
      setOriginData(origin);
      setRegistryDetails(ex.registryDetails);
      setMeta({ title: fileName });
      setSourceUrl(`(uploaded: ${fileName})`);
      setRawArticle(text);
      setArticleClean(text);
    } catch (e) {
      setError(e.message || "Failed to process uploaded file.");
    }
    setLoading(false);
  };

  const handleFileDrop = (e) => {
    e.preventDefault();
    setUploadDragging(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) runUpload(file);
  };

  const handleFileSelect = (e) => {
    const file = e.target?.files?.[0];
    if (file) runUpload(file);
    if (e.target) e.target.value = ""; // allow re-uploading same file
  };

  // ---- IOC Enrichment: ThreatFox + URLhaus + MalwareBazaar via Worker proxy ----
  // opts.fresh: Refresh button. Re-runs every engine and tells the worker to skip
  // its edge/D1 cache (no_cache) so the analyst gets live provider data.
  const enrichIOC = async (cat, value, opts = {}) => {
    const key = `${cat}::${value}`;
    if (!opts.fresh && enrichCache[key] && !enrichCache[key].error) return;
    setEnrichCache((c) => ({ ...c, [key]: { loading: true } }));
    const results = {};
    const _t0 = Date.now();
    const _apiLog = [];

    // Push partial results to the cache immediately as each engine completes,
    // so the card renders progressively rather than waiting for all engines.
    const setPartial = () => {
      setEnrichCache((c) => ({ ...c, [key]: { loading: true, data: Object.keys(results).length > 0 ? { ...results } : null } }));
    };
    const callEnrich = async (api, otxType, otxSection, overrideValue, extra) => {
      const body = { api, value: overrideValue || value, cat, session_id: SESSION_ID }; // cat + session_id for server-side D1 logging
      if (opts.fresh) body.no_cache = true;
      if (otxType) body.otx_type = otxType;
      if (otxSection) body.otx_section = otxSection;
      if (extra && typeof extra === "object") Object.assign(body, extra);
      const _apiT0 = Date.now();
      const r = await workerFetch(`${WORKER_BASE}/enrich`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      _apiLog.push({ api, status: r.status, ms: Date.now() - _apiT0 });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const text = await r.text();
      // Debug aid: the last raw payload per engine+value is kept in memory so a
      // response can be inspected from the console (copy(JSON.stringify(__IE_RAW))).
      try { (window.__IE_RAW = window.__IE_RAW || {})[`${api}${otxSection ? ":" + otxSection : ""}::${body.value}`] = text.length > 250000 ? text.slice(0, 250000) : text; } catch { /* ignore */ }
      let parsed;
      try { parsed = JSON.parse(text); } catch {
        throw new Error(text.slice(0, 100));
      }
      const cacheHdr = r.headers.get("X-IE-Cache");
      if (cacheHdr && parsed && typeof parsed === "object") {
        try { Object.defineProperty(parsed, "__ieCache", { value: cacheHdr, enumerable: false }); } catch { /* frozen? ignore */ }
      }
      return parsed;
    };

    // ═══════════════════════════════════════════════════════════════
    // CVE: CISA KEV (confirmed active exploitation), EPSS (predicted
    // 30-day exploitation probability), NVD (CVSS severity + description).
    // ═══════════════════════════════════════════════════════════════
    if (cat === "CVE") {
      try {
        const kevj = await callEnrich("cisa_kev");
        if (kevj && !kevj.error) {
          results.cisaKev = {
            listed: !!kevj.listed,
            dateAdded: kevj.dateAdded || null,
            dueDate: kevj.dueDate || null,
            ransomwareUse: kevj.ransomwareUse && kevj.ransomwareUse !== "Unknown" ? kevj.ransomwareUse : null,
            vendorProject: kevj.vendorProject || null,
            product: kevj.product || null,
          };
        }
      } catch (e) { console.warn("Enrich CISA KEV failed:", e.message); }
      setPartial();

      try {
        const epssj = await callEnrich("epss");
        const row = epssj?.data?.[0];
        if (row) {
          results.epss = {
            score: Math.round(parseFloat(row.epss) * 1000) / 10,       // percentage, 1 decimal
            percentile: Math.round(parseFloat(row.percentile) * 1000) / 10,
          };
        }
      } catch (e) { console.warn("Enrich EPSS failed:", e.message); }
      setPartial();

      try {
        const nvdj = await callEnrich("nvd");
        const vuln = nvdj?.vulnerabilities?.[0]?.cve;
        if (vuln) {
          const metrics = vuln.metrics || {};
          const cvssEntry = (metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2 || [])[0];
          const cvssData = cvssEntry?.cvssData;
          const desc = (vuln.descriptions || []).find(d => d.lang === "en")?.value || null;
          results.nvd = {
            cvss: cvssData?.baseScore ?? null,
            severity: cvssData?.baseSeverity || cvssEntry?.baseSeverity || null,
            description: desc,
            published: vuln.published ? vuln.published.split("T")[0] : null,
            ...parseNvdBrief(vuln),
          };
        }
      } catch (e) { console.warn("Enrich NVD failed:", e.message); }
      setPartial();
    }

    // ═══════════════════════════════════════════════════════════════
    // PRE-FLIGHT: For MD5/SHA1, run Tri.age then Kaspersky first.
    // If either resolves to a canonical SHA256 that's already in the
    // IOC list → short-circuit: skip all remaining calls, transfer
    // data to the SHA256 card, trigger collapse animation.
    // ═══════════════════════════════════════════════════════════════
    if (["MD5","SHA1"].includes(cat)) {
      try {
        // Step 1: Tri.age hash search
        const triageAlgo = { MD5: "md5", SHA1: "sha1" }[cat];
        const tj = await callEnrich("triage", triageAlgo, null);
        if (tj && !tj.error && tj.found) {
          // Cache under SHA256 immediately so SHA256 enrichment reuses it
          const tSHA256 = (tj.sha256 || tj.SHA256 || "").toLowerCase();
          if (tSHA256) {
            const sha256Key = `SHA256::${tSHA256}`;
            results._canonicalSHA256 = tSHA256;
            results.triage = {
              sampleId: tj.sampleId, score: tj.score, families: tj.families || [],
              tags: tj.tags || [], filename: tj.filename || null,
              submitted: tj.submitted ? tj.submitted.split("T")[0] : null,
              completed: tj.completed ? tj.completed.split("T")[0] : null,
              c2Urls: tj.c2Urls || [], triageUrl: tj.triageUrl,
              ttps: tj.ttps || [], signatures: tj.signatures || [], config: tj.config || null,
            };
            // Pre-cache the Triage result for the SHA256 key
            setEnrichCache((c) => ({
              ...c,
              [sha256Key]: c[sha256Key] || { loading: false, data: { triage: results.triage, _preflightSource: key }, error: false },
            }));
          }
        }
      } catch (e) { console.warn("Pre-flight Tri.age failed:", e.message); }

      // Step 2: Kaspersky (only if Tri.age didn't resolve)
      if (!results._canonicalSHA256) {
        try {
          const kType = "hash";
          const kj = await callEnrich("kaspersky", null, null, undefined, { kaspersky_type: kType });
          if (kj && !kj.error && kj.Zone) {
            const generalInfo = kj.FileGeneralInfo || {};
            const kSHA256 = (generalInfo.SHA256 || generalInfo.Sha256 || kj.SHA256 || "").toLowerCase();
            if (kSHA256) results._canonicalSHA256 = kSHA256;
            // Sibling hashes for cross-type dedup
            if (generalInfo.MD5) results._siblingMD5 = String(generalInfo.MD5).toLowerCase();
            if (generalInfo.SHA1) results._siblingSHA1 = String(generalInfo.SHA1).toLowerCase();
            // Store Kaspersky result so we don't call it again in the full flow
            const zone = String(kj.Zone).toLowerCase();
            const detections = (kj.DetectionsInfo || []).map(d => d.DetectionName).filter(Boolean).slice(0,3);
            const categories = Array.isArray(kj.CategoriesWithZone)
              ? kj.CategoriesWithZone.map(c => c.Name).filter(Boolean).slice(0,3)
              : (Array.isArray(kj.Categories) ? kj.Categories.slice(0,3) : []);
            results.kaspersky = {
              zone, fileStatus: generalInfo.FileStatus || null,
              signer: generalInfo.Signer || null, productName: generalInfo.ProductName || null,
              firstSeen: generalInfo.FirstSeen ? String(generalInfo.FirstSeen).split("T")[0] : null,
              lastSeen: generalInfo.LastSeen ? String(generalInfo.LastSeen).split("T")[0] : null,
              hits: typeof generalInfo.HitsCount === "number" ? generalInfo.HitsCount : null,
              detections: detections.length ? detections.join(", ") : null,
              categories: categories.length ? categories.join(", ") : null,
              size: generalInfo.Size ? `${Math.round(Number(generalInfo.Size)/1024)}KB` : null,
            };
          }
        } catch (e) { console.warn("Pre-flight Kaspersky failed:", e.message); }
      }

      // Step 3: Hybrid Analysis /search/hash (last pre-flight — cheap SHA256 resolver)
      // Uses lightweight search/hash endpoint; overview/{sha256} is called later
      // for the SHA256 card's full behavioral data. Only resolves canonical SHA256
      // and sibling hashes here — verdict data comes from main enrichment.
      if (!results._canonicalSHA256) {
        try {
          const hj = await callEnrich("hybrid_analysis", null, null, undefined, { ha_type: "hash" });
          if (hj && !hj.error && Array.isArray(hj) && hj.length > 0) {
            const best = hj.find(r => r && r.sha256) || hj[0];
            if (best?.sha256) results._canonicalSHA256 = String(best.sha256).toLowerCase();
            if (best?.md5) results._siblingMD5 = results._siblingMD5 || String(best.md5).toLowerCase();
            if (best?.sha1) results._siblingSHA1 = results._siblingSHA1 || String(best.sha1).toLowerCase();
          }
        } catch (e) { console.warn("Pre-flight Hybrid Analysis failed:", e.message); }
      }

      // If canonical SHA256 found, check if it's in the current IOC list
      if (results._canonicalSHA256) {
        const canonical = results._canonicalSHA256;
        const currentSHA256s = (Object.keys(iocData || {}).includes("SHA256")
          ? (iocData.SHA256 || []) : []).map(v => v.toLowerCase());
        if (currentSHA256s.includes(canonical)) {
          // ✅ SHORT-CIRCUIT: SHA256 already in list — transfer enrichment and stop
          const sha256Key = `SHA256::${canonical}`;
          // Transfer our partial results to the SHA256 card with provenance
          setEnrichCache((c) => ({
            ...c,
            [key]: { loading: false, data: { ...results, _verdict: "Unknown", _transferredTo: sha256Key }, error: false },
            [sha256Key]: {
              loading: false,
              data: {
                ...(c[sha256Key]?.data || {}),
                ...results,
                _verdict: "Unknown",
                _sourcedFrom: { cat, value, label: `${cat} ${value.slice(0,12)}…` },
              },
              error: false,
            },
          }));
          // Trigger merge dedup
          setMergedHashes(m => {
            const entry = m[canonical] || { removed: [], sources: [] };
            if (entry.removed.some(r => r.cat === cat && r.value.toLowerCase() === value.toLowerCase())) return m;
            return { ...m, [canonical]: { removed: [...entry.removed, { cat, value }], sources: [...new Set([...entry.sources, cat])] } };
          });
          // Fire the guaranteed-visible toast immediately
          fireDedupToast(cat, value, canonical);
          // Trigger graph arc animation (500ms delay for nodes to render)
          // Keep source node in iocData during the arc, remove only after animation ends.
          setTimeout(() => {
            setHashCollapseAnims(a => [...a, {
              fromId: value.toLowerCase(), toId: canonical, startTime: Date.now(), id: `${value}->${canonical}`,
            }]);
            // Blast animation on the card row
            setBlastNodes(s => new Set([...s, value]));
            // Remove source from IOC list AFTER arc animation completes (1400ms + buffer)
            setTimeout(() => {
              // Identify sibling weak hash to also remove
              const otherCat = cat === "MD5" ? "SHA1" : "MD5";
              const otherHash = cat === "MD5" ? results._siblingSHA1 : results._siblingMD5;
              setIocData(prev => {
                if (!prev) return prev;
                const next = { ...prev };
                if (next[cat]) {
                  next[cat] = next[cat].filter(v => v.toLowerCase() !== value.toLowerCase());
                  if (!next[cat].length) delete next[cat];
                }
                // Also remove sibling weak hash (e.g. SHA1 when MD5 was enriched)
                if (otherHash && next[otherCat]) {
                  const siblingFound = next[otherCat].some(v => v.toLowerCase() === otherHash);
                  if (siblingFound) {
                    next[otherCat] = next[otherCat].filter(v => v.toLowerCase() !== otherHash);
                    if (!next[otherCat].length) delete next[otherCat];
                  }
                }
                if (!next.SHA256) next.SHA256 = [canonical];
                else if (!next.SHA256.map(v=>v.toLowerCase()).includes(canonical)) next.SHA256 = [...next.SHA256, canonical];
                return next;
              });
              // Toast + blast for sibling weak hash
              if (otherHash) {
                setMergedHashes(m => {
                  const entry = m[canonical] || { removed: [], sources: [] };
                  if (entry.removed.some(r => r.cat === otherCat && r.value.toLowerCase() === otherHash)) return m;
                  return { ...m, [canonical]: { removed: [...entry.removed, { cat: otherCat, value: otherHash }], sources: [...new Set([...entry.sources, otherCat])] } };
                });
                fireDedupToast(otherCat, otherHash, canonical);
                setBlastNodes(s => new Set([...s, otherHash]));
                setTimeout(() => setBlastNodes(s => { const n = new Set(s); n.delete(otherHash); return n; }), 950);
              }
              setBlastNodes(s => { const n = new Set(s); n.delete(value); return n; });
              // Clean up animation after another 600ms
              setTimeout(() => setHashCollapseAnims(a => a.filter(x => x.id !== `${value}->${canonical}`)), 600);
              // Auto-trigger SHA256 enrichment after consolidation — clear the
              // partial pre-flight snapshot first so the full cascade isn't
              // blocked by its own "already has non-error data" cache entry.
              setTimeout(() => {
                setEnrichCache((c) => { const n = { ...c }; delete n[sha256Key]; return n; });
                enrichIOC("SHA256", canonical);
              }, 500);
            }, 1600); // wait for arc to finish (1400ms) + 200ms buffer
          }, 500);
          return; // ← SHORT-CIRCUIT: skip all remaining enrichment calls
        }
      }
    }
    // End pre-flight

    // Generic OTX tags to filter out (low signal)
    const GENERIC_TAGS = new Set(["malware","threat","ioc","indicator","phishing","spam","suspicious",
      "malicious","trojan","virus","botnet","c2","cnc","rat","apt","exploit","attack","campaign",
      "cybercrime","hacking","intel","osint","scan","scanner","scanning",
      "nothreats","no_threats","clean","safe","benign","legitimate","whitelisted","trusted",
      "harmless","undetected","not_malicious","false_positive","good","allowed"]);

    try {
      // ThreatFox — IPs, domains, URLs, hashes
      if (["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512"].includes(cat)) {
        try {
          const j = await callEnrich("threatfox");
          // ThreatFox's search_ioc endpoint does a loose match rather than an
          // exact one — querying a bare IP has been observed matching an
          // unrelated "ip:port" record purely because the port digits appear
          // in the ioc string (e.g. querying "::1201" matched
          // "177.22.88.133:1201"). Verify the returned ioc actually IS (or is
          // "ioc:port"/"ioc/path" prefixed by) the value we searched for
          // before trusting it — reject anything else as a false match.
          if (j.query_status === "ok" && Array.isArray(j.data) && j.data.length > 0) {
            const d = j.data[0];
            const iocLower = String(d.ioc || "").toLowerCase();
            const valueLower = String(value).toLowerCase();
            const isRealMatch = iocLower === valueLower || iocLower.startsWith(`${valueLower}:`) || iocLower.startsWith(`${valueLower}/`);
            if (!isRealMatch) {
              console.warn(`ThreatFox returned unrelated ioc "${d.ioc}" for query "${value}" — discarding as a false match`);
            } else {
              // Port is part of the ioc string ("1.2.3.4:443") — a C2 port is
              // directly huntable. Every record for this exact IOC is considered,
              // not just data[0], so conflicting/multiple families aren't hidden.
              const portM = iocLower.startsWith(`${valueLower}:`) ? iocLower.slice(valueLower.length + 1).match(/^\d{1,5}/) : null;
              const exactRecs = j.data.filter((r) => {
                const il = String(r.ioc || "").toLowerCase();
                return il === valueLower || il.startsWith(`${valueLower}:`) || il.startsWith(`${valueLower}/`);
              });
              results.threatfox = {
                malware: d.malware_printable || d.malware || "—",
                threat: d.threat_type_desc || d.threat_type || "—",
                confidence: d.confidence_level,
                first: d.first_seen ? d.first_seen.split(" ")[0] : null,
                last: d.last_seen ? d.last_seen.split(" ")[0] : null,
                tags: Array.isArray(d.tags) ? d.tags.filter((t) => t && !GENERIC_TAGS.has(t.toLowerCase())).slice(0, 4).join(", ") : null,
                port: portM ? portM[0] : null,
                families: uniqCI(exactRecs.map((r) => r.malware_printable || r.malware)).slice(0, 4),
                aliases: d.malware_alias ? String(d.malware_alias).split(",").map((x) => x.trim()).filter(Boolean).slice(0, 4) : [],
                malpedia: d.malware_malpedia || null,
                reference: d.reference || null,
                reporter: d.reporter || null,
                recordCount: exactRecs.length,
                link: d.id ? `https://threatfox.abuse.ch/ioc/${d.id}/` : null,
              };
            }
          }
        } catch (e) { console.warn("Enrich ThreatFox failed:", e.message); }
        setPartial();
      }
      // URLhaus — host lookup (IPs, domains)
      if (["IPV4","DOMAIN"].includes(cat)) {
        try {
          const j = await callEnrich("urlhaus_host");
          if (j.query_status === "ok" && j.urls && j.urls.length > 0) {
            const online = j.urls.filter((u) => u.url_status === "online").length;
            const offline = j.urls.filter((u) => u.url_status === "offline").length;
            // Extract earliest/latest dates from URL entries
            const uhDates = j.urls.map((u) => u.dateadded).filter(Boolean).sort();
            const bl = j.blacklists && typeof j.blacklists === "object" ? j.blacklists : {};
            const blListed = Object.entries(bl).filter(([, v]) => v && v !== "not listed").map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`);
            results.urlhaus = {
              urls_total: j.urls.length, online, offline,
              status: online > 0 ? "online" : "offline",
              tags: [...new Set(j.urls.flatMap((u) => u.tags || []).filter((t) => t && !GENERIC_TAGS.has(t.toLowerCase())))].slice(0, 4).join(", ") || null,
              first: uhDates.length ? uhDates[0].split(" ")[0] : null,
              last: uhDates.length > 1 ? uhDates[uhDates.length - 1].split(" ")[0] : null,
              blacklists: blListed,
              topUrls: j.urls.slice().sort((a, b) => (a.url_status === "online" ? 0 : 1) - (b.url_status === "online" ? 0 : 1)).slice(0, 4)
                .map((u) => ({ url: u.url, status: u.url_status, threat: u.threat || null, added: u.dateadded ? String(u.dateadded).split(" ")[0] : null })),
            };
          }
        } catch (e) { console.warn("Enrich URLhaus failed:", e.message); }
        setPartial();
      }
      // URLhaus — URL lookup
      if (cat === "URL") {
        try {
          const j = await callEnrich("urlhaus_url");
          if (j.query_status !== "no_results" && j.id) {
            results.urlhaus = {
              status: j.url_status || "unknown",
              threat: j.threat || null,
              tags: Array.isArray(j.tags) ? j.tags.filter((t) => t && !GENERIC_TAGS.has(t.toLowerCase())).slice(0, 4).join(", ") : null,
              payloads: Array.isArray(j.payloads) ? j.payloads.length : 0,
              first: j.date_added ? j.date_added.split(" ")[0] : null,
              last: j.last_online ? j.last_online.split(" ")[0] : null,
              blacklists: Object.entries(j.blacklists && typeof j.blacklists === "object" ? j.blacklists : {}).filter(([, v]) => v && v !== "not listed").map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`),
              payloadList: (Array.isArray(j.payloads) ? j.payloads : []).slice(0, 4).map((p) => ({
                filename: p.filename || null, fileType: p.file_type || null, sha256: p.response_sha256 || null,
                signature: p.signature || null, vtPercent: p.virustotal?.percent ?? null,
              })).filter((p) => p.sha256),
            };
          }
        } catch (e) { console.warn("Enrich URLhaus URL failed:", e.message); }
        setPartial();
      }
      // PhishTank — anonymous checkurl (no account required; new-user
      // registration has been closed since 2020, so no app_key is sent).
      // A "verified" + "valid" hit is a human-confirmed phishing report —
      // high-confidence enough to feed the verdict as Malicious.
      if (cat === "URL") {
        try {
          const pj = await callEnrich("phishtank");
          const pr = pj?.results;
          if (pr && pr.in_database) {
            results.phishtank = {
              verified: !!pr.verified,
              valid: !!pr.valid,
              verifiedAt: pr.verified_at || null,
              submittedAt: pr.submitted_at || null,
              detailPage: pr.phish_detail_page || null,
            };
          }
        } catch (e) { console.warn("Enrich PhishTank failed:", e.message); }
        setPartial();
      }
      // MalwareBazaar — hashes (includes vendor_intel for detection names)
      if (["MD5","SHA1","SHA256","SHA512"].includes(cat)) {
        try {
          const j = await callEnrich("malwarebazaar");
          if (j.query_status === "ok" && Array.isArray(j.data) && j.data.length > 0) {
            const d = j.data[0];
            // Extract detection names from vendor_intel (e.g. Trojan.Win32.Agentb.tpwa)
            // Skip untrusted vendors entirely; filter "clean" detections when any
            // suspicious/malicious detection exists (so infostealers don't show "Legit File")
            // Individual vendor verdicts are IGNORED for verdict derivation —
            // MalwareBazaar only indexes confirmed malware, so existence = Malicious.
            const SKIP_VENDORS = new Set(["YOROI_YOMI"]);
            const CLEAN_LABELS = new Set(["legit file","clean","safe","benign","legitimate","no threat","no_threat","not malicious","whitelisted","trusted","harmless","undetected"]);
            let detections = [];
            if (d.vendor_intel && typeof d.vendor_intel === "object") {
              Object.entries(d.vendor_intel).forEach(([vendor, info]) => {
                if (SKIP_VENDORS.has(vendor)) return;
                if (!info || typeof info !== "object") return;
                // Handle array-format vendors (ANY.RUN, Spamhaus_HBL, UnpacMe)
                if (Array.isArray(info)) {
                  info.forEach((entry) => {
                    if (entry?.malware_family) detections.push(entry.malware_family);
                    if (entry?.verdict && !["suspicious","malicious activity"].includes(entry.verdict.toLowerCase())) detections.push(entry.verdict);
                    if (Array.isArray(entry?.detections)) detections.push(...entry.detections);
                  });
                  return;
                }
                // Standard detection/detections fields
                if (Array.isArray(info.detections)) detections.push(...info.detections);
                else if (typeof info.detection === "string" && info.detection) detections.push(info.detection);
                // ReversingLabs: threat_name field
                if (typeof info.threat_name === "string" && info.threat_name) detections.push(info.threat_name);
                // Triage: malware_family field
                if (typeof info.malware_family === "string" && info.malware_family) detections.push(info.malware_family);
              });
            }
            detections = [...new Set(detections.filter(Boolean))];
            // If ANY detection is suspicious/malicious, drop all clean/benign labels
            const hasMalicious = detections.some((det) => !CLEAN_LABELS.has(det.toLowerCase()));
            if (hasMalicious) detections = detections.filter((det) => !CLEAN_LABELS.has(det.toLowerCase()));
            detections = detections.slice(0, 3);
            // Code signing extraction — signed malware is a real thing
            // (stolen certs, LOLBIN wrappers). Publisher CN is the useful field.
            let codeSign = null;
            if (Array.isArray(d.code_sign) && d.code_sign.length) {
              const cs = d.code_sign[0];
              if (cs && (cs.subject_cn || cs.issuer_cn)) {
                codeSign = {
                  subject: cs.subject_cn || null,
                  issuer: cs.issuer_cn || null,
                  algorithm: cs.algorithm || null,
                  serial: cs.serial_number || null,
                };
              }
            }
            results.malwarebazaar = {
              family: d.signature || "unknown",
              type: d.file_type || "—",
              size: d.file_size ? `${Math.round(d.file_size / 1024)}KB` : null,
              first: d.first_seen ? d.first_seen.split(" ")[0] : null,
              last: d.last_seen ? d.last_seen.split(" ")[0] : null,
              delivery: d.delivery_method || null,
              tags: Array.isArray(d.tags) ? d.tags.filter((t) => t && !GENERIC_TAGS.has(t.toLowerCase())).slice(0, 4).join(", ") : null,
              detections: detections.length ? detections.join(" | ") : null,
              fileName: d.file_name || null,
              codeSign,
              yara: (Array.isArray(d.yara_rules) ? d.yara_rules : []).map((y) => y?.rule_name).filter(Boolean).slice(0, 5),
              clamav: (Array.isArray(d.intelligence?.clamav) ? d.intelligence.clamav : []).filter(Boolean).slice(0, 4),
              originCountry: d.origin_country || null,
              reporter: d.reporter || null,
              imphash: d.imphash || null,
              ssdeep: d.ssdeep || null,
              tlsh: d.tlsh || null,
            };
            // Canonical SHA256 from MalwareBazaar — case-insensitive
            const mbSHA256 = d.sha256_hash || d.SHA256 || null;
            if (mbSHA256 && ["MD5","SHA1"].includes(cat)) {
              results._canonicalSHA256 = mbSHA256.toLowerCase();
            }
            // Sibling hashes for cross-type dedup (MD5↔SHA1↔SHA256)
            if (d.md5_hash) results._siblingMD5 = results._siblingMD5 || String(d.md5_hash).toLowerCase();
            if (d.sha1_hash) results._siblingSHA1 = results._siblingSHA1 || String(d.sha1_hash).toLowerCase();
            if (d.sha256_hash) results._siblingSHA256 = results._siblingSHA256 || String(d.sha256_hash).toLowerCase();
          }
        } catch (e) { console.warn("Enrich MalwareBazaar failed:", e.message); }
        setPartial();

        // CIRCL hashlookup — proxied through Worker (CIRCL tightened CORS in 2026,
        // direct browser fetch now blocked). No API key, Worker just relays.
        // Whitelist-oriented: NSRL + community databases of known-legit files.
        try {
          const algo = { MD5: "md5", SHA1: "sha1", SHA256: "sha256" }[cat];
          if (algo) {
            const cj = await callEnrich("circl", algo, null);
            // 404s come back as null/error from callEnrich; real hits have FileName/MD5.
            if (cj && !cj.message && !cj.error && (cj.FileName || cj.SHA1 || cj["SHA-1"] || cj.MD5)) {
              const trust = typeof cj["hashlookup:trust"] === "number" ? cj["hashlookup:trust"] : null;
              const pc = cj.ProductCode || {};
              // Find the most informative parent — prefer one with PackageMaintainer/PackageName
              const parents = Array.isArray(cj.parents) ? cj.parents : [];
              const bestParent = parents.find(p => p.PackageMaintainer || p.PackageName)
                || parents.find(p => p["snap-name"])
                || parents[0] || null;
              results.circl = {
                fileName: cj.FileName || null,
                fileSize: cj.FileSize ? `${Math.round(Number(cj.FileSize) / 1024)}KB` : null,
                trust,
                legit: trust != null && trust > 50,
                // Package info from CIRCL response
                productName: pc.ProductName || bestParent?.PackageName || null,
                packageVersion: bestParent?.PackageVersion || null,
                // PackageMaintainer / maintainer org — strong legitimacy signal
                maintainer: bestParent?.PackageMaintainer
                  ? bestParent.PackageMaintainer.replace(/<[^>]+>/g, "").trim() // strip email angle brackets
                  : (bestParent?.["snap-name"] ? `Canonical Snap: ${bestParent["snap-name"]}` : null),
                productType: pc.ApplicationType || null,
                os: cj.OpSystemCode?.OpSystemName || null,
                mimetype: cj.mimetype || null,
                // How many parent packages contain this file — high count = widely distributed = legit
                parentTotal: typeof cj["hashlookup:parent-total"] === "number" ? cj["hashlookup:parent-total"] : null,
                // Package description (first line only)
                description: bestParent?.PackageDescription
                  ? bestParent.PackageDescription.split("\n")[0].trim()
                  : null,
                source: cj.source ? String(cj.source).split(":")[0] : null, // "snap", "debian" etc.
              };
              // Canonical SHA256 from CIRCL — enables MD5/SHA1 → SHA256 dedup
              const cSHA256 = cj["SHA-256"] || cj["SHA256"] || null;
              if (cSHA256 && ["MD5","SHA1"].includes(cat)) {
                results._canonicalSHA256 = cSHA256.toLowerCase();
              }
              // Sibling hashes for cross-type dedup
              if (cj.MD5) results._siblingMD5 = results._siblingMD5 || String(cj.MD5).toLowerCase();
              if (cj["SHA-1"]) results._siblingSHA1 = results._siblingSHA1 || String(cj["SHA-1"]).toLowerCase();
              if (cSHA256) results._siblingSHA256 = results._siblingSHA256 || cSHA256.toLowerCase();
            } // end if (cj && ...)
          } // end if (algo)
          // 404 = hash unknown to CIRCL (not an error, just quiet)
        } catch (e) { console.warn("Enrich CIRCL failed:", e.message); }
        setPartial();

        // Tri.age (Recorded Future Sandbox) — hash lookup + C2 extraction.
        // Two-step: search → overview+summary. Only proceeds if the hash exists
        // in Triage's public corpus. Extracts: family, behavioral score, tags, C2 URLs.
        // Skip if pre-flight already ran Tri.age for this IOC (MD5/SHA1 that didn't short-circuit).
        try {
          const triageAlgo = { MD5: "md5", SHA1: "sha1", SHA256: "sha256" }[cat];
          const preflightRanTriage = ["MD5","SHA1"].includes(cat) && !!results.triage;
          if (triageAlgo && !preflightRanTriage) {
            const tj = await callEnrich("triage", triageAlgo, null);
            if (tj && !tj.error && tj.found) {
              results.triage = {
                sampleId: tj.sampleId,
                score: tj.score, // 0-10 (10 = max malicious)
                families: tj.families || [],
                tags: tj.tags || [],
                filename: tj.filename || null,
                submitted: tj.submitted ? tj.submitted.split("T")[0] : null,
                completed: tj.completed ? tj.completed.split("T")[0] : null,
                c2Urls: tj.c2Urls || [],
                triageUrl: tj.triageUrl,
                ttps: tj.ttps || [], signatures: tj.signatures || [], config: tj.config || null,
              };
              // Canonical SHA256 from Tri.age — case-insensitive
              const tSHA256 = tj.sha256 || tj.SHA256 || null;
              if (tSHA256 && ["MD5","SHA1"].includes(cat)) {
                results._canonicalSHA256 = tSHA256.toLowerCase();
              }
            }
          }
        } catch (e) { console.warn("Enrich Tri.age failed:", e.message); }
        setPartial();

        // VirusTotal — pivot metadata (execution parents, contacted domains/
        // IPs, threat classification, Sigma/YARA hits) PLUS the multi-vendor
        // detection ratio, which does feed the verdict cascade below (weak/
        // strong tiers by detection count) — everything else here (threat
        // label, capabilities, signature info) stays context-only, same
        // principle as the "signed" chip elsewhere. Three free keys are
        // rotated server-side; vtPaced keeps combined client call volume
        // well under their shared per-minute ceiling.
        try {
          const vj = await vtPaced(() => callEnrich("virustotal"));
          const vAttr = vj?.data?.attributes;
          if (vAttr) {
            const ptc = vAttr.popular_threat_classification;
            const sigma = vAttr.sigma_analysis_results;
            const yara = vAttr.crowdsourced_yara_results;
            const stats = vAttr.last_analysis_stats || {};
            const vt = {
              threatLabel: ptc?.suggested_threat_label || null,
              threatCategory: Array.isArray(ptc?.popular_threat_category) ? ptc.popular_threat_category.map((t) => t.value).filter(Boolean).slice(0, 3) : [],
              capabilities: Array.isArray(vAttr.capabilities_tags) ? vAttr.capabilities_tags.slice(0, 6) : [],
              sigmaHits: Array.isArray(sigma) ? sigma.length : 0,
              yaraHits: Array.isArray(yara) ? yara.map((y) => y.rule_name).filter(Boolean).slice(0, 3) : [],
              timesSubmitted: typeof vAttr.times_submitted === "number" ? vAttr.times_submitted : null,
              firstSubmission: vAttr.first_submission_date ? new Date(vAttr.first_submission_date * 1000).toISOString().split("T")[0] : null,
              lastSubmission: vAttr.last_submission_date ? new Date(vAttr.last_submission_date * 1000).toISOString().split("T")[0] : null,
              signatureVerified: vAttr.signature_info?.verified || null,
              signatureSigners: vAttr.signature_info?.signers || null,
              // Multi-vendor detection ratio — was fetched but never surfaced,
              // which is exactly why the verdict could show Unknown even after
              // a VT record came back. Now feeds the cascade below (weak/strong
              // tiers by detection count), same as it does for domains.
              detectionStats: {
                malicious: stats.malicious || 0, suspicious: stats.suspicious || 0,
                harmless: stats.harmless || 0, undetected: stats.undetected || 0,
              },
            };
            // Graph-pivot relationships — descriptor ids are directly usable:
            // a file descriptor's id is its SHA256, domain/ip descriptor ids
            // are the literal string. (Note: contacted_urls' id is a SHA256
            // of the URL, not the URL itself, so it's not requested here —
            // would need a separate full-object call to be pivot-usable.)
            const rel = vj?.data?.relationships;
            const execParents = rel?.execution_parents?.data;
            const cDomains = rel?.contacted_domains?.data;
            // Sandbox-artifact addresses (the detonation VM's own NIC, its
            // gateway, loopback) are private/reserved ranges — never real
            // attacker infrastructure, so they're dropped before display.
            const cIPs = (rel?.contacted_ips?.data || []).filter((p) => p?.id && !isPrivateOrReservedIP(p.id));
            if (Array.isArray(execParents) && execParents.length) {
              vt.executionParents = execParents.map((p) => p.id).filter(Boolean).slice(0, 20);
            }
            if (Array.isArray(cDomains) && cDomains.length) {
              vt.contactedDomains = cDomains.map((d) => d.id).filter(Boolean).slice(0, 20);
            }
            if (cIPs.length) {
              vt.contactedIPs = cIPs.map((p) => p.id).filter(Boolean).slice(0, 20);
            }
            // Identity / per-vendor / rule detail that used to be dropped.
            Object.assign(vt, parseVtFileExtras(vAttr));
            // VT had a record for this hash (vAttr exists) but nothing notable
            // came back — say so explicitly rather than showing nothing, so
            // "checked, unremarkable" isn't confused with "never checked".
            vt.noNotableData = !(vt.threatLabel || vt.capabilities.length || vt.sigmaHits || vt.yaraHits.length || vt.signatureVerified || vt.executionParents || vt.contactedDomains || vt.contactedIPs || vt.detectionStats.malicious || vt.detectionStats.suspicious || vt.detectionStats.harmless);
            results.virustotal = vt;
          }
        } catch (e) { console.warn("Enrich VirusTotal failed:", e.message); }
        setPartial();
      }
      // Hybrid Analysis (Falcon Sandbox) — hash lookup with behavioral analysis.
      // SHA256: uses /overview/{sha256} for full behavioral data (verdict, threat_score,
      //         MITRE, family, contacted infra, siblings).
      // MD5/SHA1/SHA512: uses /search/hash for sibling extraction — pre-flight already
      //                  ran /search/hash for MD5/SHA1, so we skip duplicate call.
      // Rate limit: 200/min, 2000/hr — generous, no throttling needed.
      if (cat === "SHA256") {
        try {
          const hj = await callEnrich("hybrid_analysis", null, null, undefined, { ha_type: "overview" });
          if (hj && !hj.error && hj.sha256) {
            const best = hj;
            const haVerdict = best.verdict || null;
            const threatScore = typeof best.threat_score === "number" ? best.threat_score : null;
            const avDetect = best.av_detect != null ? String(best.av_detect) : null;
            const family = best.vx_family || null;
            const tags = Array.isArray(best.tags) ? best.tags.filter(Boolean).slice(0, 8) : [];
            const classifTags = Array.isArray(best.classification_tags) ? best.classification_tags.filter(Boolean).slice(0, 5) : [];
            const mitreAttacks = Array.isArray(best.mitre_attcks) ? best.mitre_attcks.map(m => m.technique || m.tactic || m).filter(Boolean).slice(0, 6) : [];
            const domains = Array.isArray(best.domains) ? best.domains.filter(Boolean).slice(0, 10) : [];
            const hosts = Array.isArray(best.hosts) ? best.hosts.filter(Boolean).slice(0, 10) : [];
            const compromised = Array.isArray(best.compromised_hosts) ? best.compromised_hosts.filter(Boolean).slice(0, 5) : [];
            const fileName = best.submit_name || null;
            const fileType = best.type || null;
            const typeShort = Array.isArray(best.type_short) ? best.type_short.filter(Boolean) : [];
            const fileSize = best.size ? `${Math.round(best.size / 1024)}KB` : null;
            const envDesc = best.environment_description || null;
            const analysisTime = best.analysis_start_time ? best.analysis_start_time.split(" ")[0] : null;
            const netConns = best.total_network_connections || 0;
            const totalProcs = best.total_processes || 0;
            const totalSigs = best.total_signatures || 0;
            const impHash = best.imphash || null;
            const ssdeepHash = best.ssdeep || null;
            const authentiHash = best.authentihash || null;
            // submit_context — URLs the sample was originally downloaded from.
            // Filter for real URL/domain strings; drop empty/non-URL entries.
            const submitContext = Array.isArray(best.submit_context)
              ? best.submit_context.filter(s => typeof s === "string" && s.trim() && /[.:\/]/.test(s)).slice(0, 8)
              : [];

            results.hybridAnalysis = {
              verdict: haVerdict, threatScore, avDetect, family,
              tags: tags.length ? tags.join(", ") : null,
              classifTags: classifTags.length ? classifTags.join(", ") : null,
              mitreAttacks: mitreAttacks.length ? mitreAttacks : null,
              mitreDetail: Array.isArray(best.mitre_attcks) ? best.mitre_attcks.map((m) => ({ id: m?.attck_id || "", name: m?.technique || "" })).filter((m) => m.id).slice(0, 12) : [],
              domains: domains.length ? domains : null,
              hosts: hosts.length ? hosts : null,
              compromised: compromised.length ? compromised : null,
              submitContext: submitContext.length ? submitContext : null,
              fileName,
              fileType: typeShort.length ? typeShort.join("/") : fileType,
              fileSize, envDesc, analysisTime,
              netConns, totalProcs, totalSigs,
              impHash, ssdeepHash, authentiHash,
              reportUrl: best.sha256 ? `https://www.hybrid-analysis.com/sample/${best.sha256}` : null,
            };

            // Sibling hashes
            if (best.md5) results._siblingMD5 = results._siblingMD5 || String(best.md5).toLowerCase();
            if (best.sha1) results._siblingSHA1 = results._siblingSHA1 || String(best.sha1).toLowerCase();
            if (best.sha256) results._siblingSHA256 = results._siblingSHA256 || String(best.sha256).toLowerCase();

            // CrowdStrike Falcon Static Analysis (ML) — one of HA's bundled AV
            // scanners. Treated as authoritative: its verdict supersedes every
            // other engine below (see verdict cascade), so it gets its own card
            // rather than being folded into the generic HA summary.
            const csScanner = Array.isArray(best.scanners)
              ? best.scanners.find(s => typeof s?.name === "string" && s.name.toLowerCase().includes("crowdstrike"))
              : null;
            if (csScanner) {
              results.crowdstrike = {
                name: csScanner.name,
                status: (csScanner.status || "").toLowerCase(),
                statusRaw: csScanner.status_raw || null,
                positives: typeof csScanner.positives === "number" ? csScanner.positives : null,
                total: typeof csScanner.total === "number" ? csScanner.total : null,
                avResults: Array.isArray(csScanner.anti_virus_results) ? csScanner.anti_virus_results.slice(0, 3) : [],
              };
            }
          }
        } catch (e) { console.warn("Enrich Hybrid Analysis (overview) failed:", e.message); }
        setPartial();
      }
      // MD5/SHA1: /search/hash was already called in pre-flight — reuse if not
      // present via a lightweight second call for behavioral data (verdict, family).
      // SHA512: full search/hash call (no pre-flight coverage).
      else if (["MD5","SHA1","SHA512"].includes(cat)) {
        try {
          const hj = await callEnrich("hybrid_analysis", null, null, undefined, { ha_type: "hash" });
          if (hj && !hj.error && Array.isArray(hj) && hj.length > 0) {
            const best = hj.filter(r => r && typeof r === "object").sort((a, b) => (b.threat_score || 0) - (a.threat_score || 0))[0];
            if (best) {
              const haVerdict = best.verdict || null;
              const threatScore = typeof best.threat_score === "number" ? best.threat_score : null;
              const avDetect = best.av_detect != null ? String(best.av_detect) : null;
              const family = best.vx_family || null;
              const tags = Array.isArray(best.tags) ? best.tags.filter(Boolean).slice(0, 8) : [];
              const classifTags = Array.isArray(best.classification_tags) ? best.classification_tags.filter(Boolean).slice(0, 5) : [];
              const mitreAttacks = Array.isArray(best.mitre_attcks) ? best.mitre_attcks.map(m => m.technique || m.tactic || m).filter(Boolean).slice(0, 6) : [];
              const domains = Array.isArray(best.domains) ? best.domains.filter(Boolean).slice(0, 10) : [];
              const hosts = Array.isArray(best.hosts) ? best.hosts.filter(Boolean).slice(0, 10) : [];
              const compromised = Array.isArray(best.compromised_hosts) ? best.compromised_hosts.filter(Boolean).slice(0, 5) : [];
              const submitContext = Array.isArray(best.submit_context)
                ? best.submit_context.filter(s => typeof s === "string" && s.trim() && /[.:\/]/.test(s)).slice(0, 8)
                : [];
              const fileName = best.submit_name || null;
              const fileType = best.type || null;
              const typeShort = Array.isArray(best.type_short) ? best.type_short.filter(Boolean) : [];
              const fileSize = best.size ? `${Math.round(best.size / 1024)}KB` : null;

              results.hybridAnalysis = {
                verdict: haVerdict, threatScore, avDetect, family,
                tags: tags.length ? tags.join(", ") : null,
                classifTags: classifTags.length ? classifTags.join(", ") : null,
                mitreAttacks: mitreAttacks.length ? mitreAttacks : null,
              mitreDetail: Array.isArray(best.mitre_attcks) ? best.mitre_attcks.map((m) => ({ id: m?.attck_id || "", name: m?.technique || "" })).filter((m) => m.id).slice(0, 12) : [],
                domains: domains.length ? domains : null,
                hosts: hosts.length ? hosts : null,
                compromised: compromised.length ? compromised : null,
                submitContext: submitContext.length ? submitContext : null,
                fileName,
                fileType: typeShort.length ? typeShort.join("/") : fileType,
                fileSize,
                envDesc: best.environment_description || null,
                netConns: best.total_network_connections || 0,
                totalProcs: best.total_processes || 0,
                totalSigs: best.total_signatures || 0,
                impHash: best.imphash || null,
                ssdeepHash: best.ssdeep || null,
                authentiHash: best.authentihash || null,
                reportUrl: best.sha256 ? `https://www.hybrid-analysis.com/sample/${best.sha256}` : null,
              };
              if (best.md5) results._siblingMD5 = results._siblingMD5 || String(best.md5).toLowerCase();
              if (best.sha1) results._siblingSHA1 = results._siblingSHA1 || String(best.sha1).toLowerCase();
              if (best.sha256) {
                results._siblingSHA256 = results._siblingSHA256 || String(best.sha256).toLowerCase();
                if (["MD5","SHA1"].includes(cat)) {
                  results._canonicalSHA256 = results._canonicalSHA256 || String(best.sha256).toLowerCase();
                }
              }
            }
          }
        } catch (e) { console.warn("Enrich Hybrid Analysis (search/hash) failed:", e.message); }
        setPartial();
      }
      // IMPHASH / SSDEEP / AUTHENTIHASH — hunt for related samples via search/terms
      if (["IMPHASH","SSDEEP","AUTHENTIHASH"].includes(cat)) {
        try {
          const termField = cat === "IMPHASH" ? "imp_hash" : cat === "SSDEEP" ? "ssdeep" : "authentihash";
          const hj = await callEnrich("hybrid_analysis", null, null, undefined, { ha_type: "terms", ha_term_field: termField });
          const haArr = Array.isArray(hj) ? hj : (hj && Array.isArray(hj.result) ? hj.result : []);
          if (haArr.length > 0) {
            const valid = haArr.filter(r => r && typeof r === "object");
            const malCount = valid.filter(r => r.verdict === "malicious").length;
            const suspCount = valid.filter(r => r.verdict === "suspicious").length;
            const families = [...new Set(valid.map(r => r.vx_family).filter(Boolean))].slice(0, 4);
            const bestScore = valid.reduce((m, r) => Math.max(m, r.threat_score || 0), 0);
            const avgScore = valid.length ? Math.round(valid.reduce((s, r) => s + (r.threat_score || 0), 0) / valid.length) : 0;
            const relatedSHA256s = [...new Set(valid.map(r => r.sha256).filter(Boolean))].slice(0, 6);
            // Verdict: real reading of the aggregate, not defaulting to "no specific threat"
            let hv = null;
            if (malCount > 0 || bestScore >= 70) hv = "malicious";
            else if (suspCount > 0 || bestScore >= 30) hv = "suspicious";
            else if (valid.length > 0) hv = "seen but no verdict";
            results.hybridAnalysis = {
              submissions: valid.length, malicious: malCount, suspicious: suspCount,
              threatScore: bestScore > 0 ? bestScore : null, avgScore: avgScore || null,
              families: families.length ? families.join(", ") : null,
              relatedSHA256s: relatedSHA256s.length ? relatedSHA256s : null,
              verdict: hv,
            };
          }
        } catch (e) { console.warn("Enrich Hybrid Analysis (terms/hash-code) failed:", e.message); }
        setPartial();
      }
      // Hybrid Analysis — domain/IP/URL: samples that contacted this infra.
      // Fixed verdict logic — reads real threat data, not always "no specific threat".
      if (["IPV4","IPV6","DOMAIN","URL"].includes(cat)) {
        try {
          const haType = ["IPV4","IPV6"].includes(cat) ? "host"
            : cat === "URL" ? "url" : "domain";
          const hj = await callEnrich("hybrid_analysis", null, null, undefined, { ha_type: "terms", ha_term_field: haType });
          const haArr = Array.isArray(hj) ? hj : (hj && Array.isArray(hj.result) ? hj.result : []);
          if (haArr.length > 0) {
            const valid = haArr.filter(r => r && typeof r === "object");
            const malCount = valid.filter(r => r.verdict === "malicious").length;
            const suspCount = valid.filter(r => r.verdict === "suspicious").length;
            const families = [...new Set(valid.map(r => r.vx_family).filter(Boolean))].slice(0, 4);
            const bestScore = valid.reduce((m, r) => Math.max(m, r.threat_score || 0), 0);
            const avgScore = valid.length ? Math.round(valid.reduce((s, r) => s + (r.threat_score || 0), 0) / valid.length) : 0;
            const relatedSHA256s = [...new Set(valid.map(r => r.sha256).filter(Boolean))].slice(0, 6);
            // Real verdict aggregation
            let hv = null;
            if (malCount > 0 || bestScore >= 70) hv = "malicious";
            else if (suspCount > 0 || bestScore >= 30) hv = "suspicious";
            else if (valid.length > 0) hv = "seen but no verdict";
            results.hybridAnalysis = {
              submissions: valid.length, malicious: malCount, suspicious: suspCount,
              threatScore: bestScore > 0 ? bestScore : null, avgScore: avgScore || null,
              families: families.length ? families.join(", ") : null,
              relatedSHA256s: relatedSHA256s.length ? relatedSHA256s : null,
              verdict: hv,
            };
          }
        } catch (e) { console.warn("Enrich Hybrid Analysis (domain/IP) failed:", e.message); }
        setPartial();
      }
      // AlienVault OTX — general (pulses, reputation, ASN, country, high-fidelity tags)
      if (["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512","CVE"].includes(cat)) {
        try {
          const otxTypeMap = { IPV4: "IPv4", IPV6: "IPv6", DOMAIN: "domain", URL: "url", CVE: "cve",
            MD5: "file", SHA1: "file", SHA256: "file", SHA512: "file" };
          let j = await callEnrich("otx", otxTypeMap[cat]);

          // For subdomains with 0 pulses AND no tags AND no validation, query
          // the parent/base domain as fallback. If the FQDN itself has tags or
          // validation flags, keep FQDN data — even with 0 pulses it's specific.
          const fqdnTags = (j?.pulse_info?.pulses || []).flatMap((p) => p.tags || []).filter(Boolean);
          const fqdnVal = Array.isArray(j?.validation) ? j.validation.filter(Boolean) : [];
          if (cat === "DOMAIN" && j && !j.error && (j.pulse_info?.count ?? 0) === 0 && fqdnTags.length === 0 && fqdnVal.length === 0) {
            const parentDomain = registrableDomain(value);
            if (parentDomain && parentDomain !== value.toLowerCase()) {
              try {
                const pj = await callEnrich("otx", "domain", null, parentDomain);
                // Use parent data if it has more pulses
                if (pj && !pj.error && (pj.pulse_info?.count ?? 0) > 0) {
                  // Keep the original response but merge parent pulse data
                  j = { ...j, pulse_info: pj.pulse_info, country_name: pj.country_name || j.country_name,
                    country_code: pj.country_code || j.country_code,
                    asn: pj.asn || j.asn, as: pj.as || j.as, _parentFallback: parentDomain };
                }
              } catch {}
            }
          }

          if (j && !j.error) {
            // High-fidelity tags: collect from pulses, filter generics
            const pulseTags = (j.pulse_info?.pulses || [])
              .flatMap((p) => [...(p.tags || []), ...(p.targeted_countries || []), p.name || ""])
              .filter(Boolean);
            const hiFiTags = [...new Set(pulseTags)]
              .filter((t) => t.length > 2 && !GENERIC_TAGS.has(t.toLowerCase()))
              .slice(0, 5);

            // Check validation array for malicious indicators (DGA, blocklist, etc.)
            const valFlags = Array.isArray(j.validation)
              ? j.validation.map((v) => typeof v === "string" ? v : v?.source || "").filter(Boolean)
              : [];

            const cc = j.country_code2 || j.country_code || null;
            results.otx = {
              pulses: j.pulse_info?.count ?? 0,
              reputation: j.reputation ?? null,
              country: j.country_name || cc || null,
              countryCode: cc,
              flag: countryFlag(cc),
              // ASN info intentionally omitted from OTX chip — shown in dedicated WHOIS/ASN chip instead
              tags: hiFiTags.length ? hiFiTags.join(", ") : null,
              whitelisted: j.whitelisted ?? null,
              validation: valFlags.length ? valFlags.join(", ") : null,
              parentDomain: j._parentFallback || null,
              ...parseOtxPulseDetail(j),
            };
          }
        } catch (e) { console.warn("Enrich OTX failed:", e.message); }
        setPartial();

        // OTX Passive DNS — historical resolution records for infrastructure pivoting.
        // Domain query returns every IP the domain resolved to (with dates).
        // IP query returns every hostname that pointed to the IP.
        // Free-tier friendly — uses the existing OTX key.
        if (["IPV4","IPV6","DOMAIN"].includes(cat)) {
          try {
            const otxTypeMap = { IPV4: "IPv4", IPV6: "IPv6", DOMAIN: "domain" };
            const pd = await callEnrich("otx", otxTypeMap[cat], "passive_dns");
            if (pd && !pd.error && Array.isArray(pd.passive_dns) && pd.passive_dns.length) {
              const rawTotal = pd.count || pd.passive_dns.length;
              // For DOMAIN queries the useful pivot is the IP it resolved to (A/AAAA).
              // NS/SOA/CNAME/MX/TXT point at DNS infrastructure (often shared, e.g.
              // Cloudflare nameservers) — noise for hunting, so we drop them.
              // NXDOMAIN entries are failed lookups with no usable target.
              const KEEP_TYPES = new Set(["A", "AAAA", null, ""]); // null = IP-query results (hostnames)
              const cleaned = pd.passive_dns.filter((r) => {
                const rt = (r.record_type || "").toUpperCase();
                if (rt === "NXDOMAIN") return false;
                // For domain queries keep only A/AAAA. For IP queries record_type is
                // usually absent and the field of interest is hostname.
                if (cat === "DOMAIN") return rt === "A" || rt === "AAAA";
                return !!r.hostname;
              });
              // Group by the pivot target (address for domain-queries, hostname for IP-queries),
              // merging multiple observation windows into one first→last span.
              const groups = new Map();
              cleaned.forEach((r) => {
                const target = cat === "DOMAIN" ? r.address : r.hostname;
                if (!target) return;
                const key = String(target).toLowerCase();
                const first = r.first ? String(r.first).split("T")[0] : null;
                const last = r.last ? String(r.last).split("T")[0] : null;
                const g = groups.get(key) || {
                  hostname: cat === "DOMAIN" ? null : target,
                  address: cat === "DOMAIN" ? target : null,
                  recordType: (r.record_type || (cat === "DOMAIN" ? "A" : null)),
                  first, last, obs: 0, asn: null, country: null,
                  _latestLast: null, // track which record contributed ASN/country
                  windows: [],
                };
                if (first && (!g.first || first < g.first)) g.first = first;
                if (last && (!g.last || last > g.last)) g.last = last;
                // Use ASN/country from the MOST RECENT observation (latest 'last' date).
                // An IP can change ASN over time (reassigned ranges); the current
                // observation's ASN is what matters — not whatever record happened
                // to be iterated first.
                const isMoreRecent = last && (!g._latestLast || last > g._latestLast);
                if (isMoreRecent && (r.asn || r.flag_title)) {
                  g.asn = r.asn || g.asn;
                  g.country = r.flag_title || g.country;
                  g._latestLast = last;
                } else {
                  if (!g.asn && r.asn) g.asn = r.asn;
                  if (!g.country && r.flag_title) g.country = r.flag_title;
                }
                g.obs += 1;
                if ((first || last) && !g.windows.some((w) => w.first === first && w.last === last)) {
                  g.windows.push({ first, last });
                }
                groups.set(key, g);
              });
              const grouped = Array.from(groups.values())
                .map((g) => {
                  // Current = last observation within ~30 days of today; else Historical.
                  let current = false;
                  if (g.last) {
                    const lastMs = new Date(g.last).getTime();
                    if (!isNaN(lastMs)) current = (Date.now() - lastMs) <= 30 * 86400000;
                  }
                  return { ...g, current, windows: g.windows.sort((a, b) => String(b.last || "").localeCompare(String(a.last || ""))) };
                })
                // Current first, then by most-recent last-seen
                .sort((a, b) => (b.current - a.current) || String(b.last || "").localeCompare(String(a.last || "")))
                .slice(0, 40);
              if (grouped.length) {
                const currentCount = grouped.filter((g) => g.current).length;
                results.otxPDNS = { total: rawTotal, unique: grouped.length, currentCount, records: grouped };
              }
            }
          } catch (e) { console.warn("Enrich OTX Passive DNS failed:", e.message); }
        }
      }
      // Dedicated WHOIS/ASN + Geo lookup for IP addresses via IPLocate.io
      // Returns country (full name), city, ASN, company, and threat flags (VPN/proxy/hosting)
      if (["IPV4","IPV6"].includes(cat)) {
        try {
          const g = await callEnrich("iplocate");
          if (g && !g.error && g.country_code) {
            const cc = g.country_code || null;
            const privacyFlags = [];
            if (g.privacy?.is_vpn) privacyFlags.push("VPN");
            if (g.privacy?.is_proxy) privacyFlags.push("Proxy");
            if (g.privacy?.is_tor) privacyFlags.push("Tor");
            if (g.privacy?.is_hosting) privacyFlags.push("Hosting");
            results.whoisASN = {
              asn: g.asn?.asn || null,
              asnOrg: g.asn?.name || g.asn?.org || g.company?.name || null,
              country: g.country || cc || null,
              countryCode: cc,
              flag: countryFlag(cc),
              city: g.city || null,
              region: g.region || null,
              privacy: privacyFlags.length ? privacyFlags.join(", ") : null,
              // Previously dropped — same response, no extra call.
              asnName: g.asn?.name || null,
              asnType: g.asn?.type || null,
              route: g.asn?.route || null,
              netname: g.asn?.netname || null,
              rir: g.asn?.rir || null,
              company: g.company?.name || null,
              companyType: g.company?.type || null,
              hostingProvider: g.hosting?.provider || null,
              anycast: !!g.is_anycast,
              timezone: g.time_zone || null,
              flags: [
                ...privacyFlags,
                ...(g.privacy?.is_abuser ? ["Known Abuser"] : []),
                ...(g.privacy?.is_anonymous ? ["Anonymizer"] : []),
                ...(g.privacy?.is_icloud_relay ? ["iCloud Relay"] : []),
                ...(g.privacy?.is_bogon ? ["Bogon"] : []),
              ],
              abuse: g.abuse && typeof g.abuse === "object" ? {
                name: g.abuse.name || null, email: g.abuse.email || null, phone: g.abuse.phone || null,
                address: g.abuse.address || null, network: g.abuse.network || null,
              } : null,
            };
          }
        } catch (e) { console.warn("Enrich IPLocate failed:", e.message); }

        // Live reverse DNS (PTR) over DNS-over-HTTPS: Cloudflare, then Google if a
        // proxy blocks it. Free, keyless, CORS *, no quota. The other rDNS sources
        // (AbuseIPDB, Shodan, urlscan) only have it if they've seen the IP.
        // Display-only: the IP owner controls its PTR, so it never drives a verdict.
        try {
          const qn = ptrQueryName(value);
          if (qn) {
            const resolvers = [
              `https://cloudflare-dns.com/dns-query?name=${qn}&type=PTR`,
              `https://dns.google/resolve?name=${qn}&type=PTR`,
            ];
            for (const url of resolvers) {
              try {
                const ctl = new AbortController();
                const t = setTimeout(() => ctl.abort(), 4000);
                const r = await fetch(url, { headers: { Accept: "application/dns-json" }, signal: ctl.signal });
                clearTimeout(t);
                if (!r.ok) continue;
                const j = await r.json();
                const names = (j.Answer || []).filter((a) => a.type === 12 && a.data)
                  .map((a) => String(a.data).replace(/\.$/, "")).filter(Boolean);
                if (names.length) results.ptr = { names: names.slice(0, 4), resolver: url.includes("google") ? "Google DNS" : "Cloudflare DNS" };
                break; // answered (even NXDOMAIN): don't ask the second resolver
              } catch { /* blocked / timed out: try the next resolver */ }
            }
          }
        } catch (e) { console.warn("Enrich PTR failed:", e.message); }

        // Shodan InternetDB — no key, permissive CORS, free non-commercial.
        // Adds open ports, tags, CPEs (services running), and known CVEs.
        // Weekly refresh cadence, so it's exposure snapshot, not real-time.
        try {
          const r = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(value)}`, {
            headers: { "Accept": "application/json" },
          });
          if (r.ok) {
            const sj = await r.json();
            const ports = Array.isArray(sj.ports) ? sj.ports : [];
            const vulns = Array.isArray(sj.vulns) ? sj.vulns : [];
            const tags = Array.isArray(sj.tags) ? sj.tags : [];
            const cpes = Array.isArray(sj.cpes) ? sj.cpes : [];
            const hostnames = Array.isArray(sj.hostnames) ? sj.hostnames : [];
            if (ports.length || vulns.length || tags.length || cpes.length || hostnames.length) {
              results.shodan = {
                ports: ports.slice(0, 20),
                vulns: vulns.slice(0, 20),
                tags: tags.slice(0, 10),
                // Trim cpe:/a:vendor:product:version → vendor:product for readability
                cpes: cpes.slice(0, 10).map((c) => {
                  const parts = String(c).replace(/^cpe:[\/2].?:/, "").split(":");
                  return parts.slice(0, 3).filter(Boolean).join(":");
                }).filter(Boolean),
                hostnames: hostnames.slice(0, 5),
              };
            }
          }
          // 404 = no data on this IP (not an error, just quiet)
        } catch (e) { console.warn("Enrich Shodan InternetDB failed:", e.message); }
        setPartial();

        // SANS ISC / DShield — crowd-sourced firewall log submissions.
        // "attacks" = distinct targets that reported this IP, not a normalized
        // score, so it's treated as a soft signal (Suspicious ceiling only,
        // same restraint as AbuseIPDB's own Suspicious tier).
        try {
          const sj = await callEnrich("sans_isc");
          const ipInfo = sj?.ip;
          const sansFeeds = ipInfo && ipInfo.threatfeeds && typeof ipInfo.threatfeeds === "object"
            ? Object.entries(ipInfo.threatfeeds).map(([name, v]) => ({ name, first: v?.firstseen || null, last: v?.lastseen || null }))
            : [];
          if (ipInfo && (ipInfo.count || ipInfo.attacks || sansFeeds.length)) {
            results.sansIsc = {
              attacks: parseInt(ipInfo.attacks, 10) || 0,
              count: parseInt(ipInfo.count, 10) || 0,
              minDate: ipInfo.mindate || null,
              maxDate: ipInfo.maxdate || null,
              threatFeeds: sansFeeds.map((f) => f.name),
              feeds: sansFeeds,
              asn: ipInfo.as || null,
              asName: ipInfo.asname || null,
              network: ipInfo.network || null,
              abuseContact: ipInfo.asabusecontact || null,
              maxRisk: ipInfo.maxrisk ?? null,
              comment: ipInfo.comment || null,
            };
          }
        } catch (e) { console.warn("Enrich SANS ISC failed:", e.message); }
        setPartial();
      }

      // Kaspersky OpenTIP — hash / IP / domain / URL enrichment.
      // Free tier 500/day. Zone (Red/Yellow/Green) is the headline signal.
      // Returns 401 when token expired, 429 when rate-limited — both silent.
      // Skip for MD5/SHA1 if pre-flight already ran Kaspersky (avoids double-billing).
      const kMap = { MD5: "hash", SHA1: "hash", SHA256: "hash", IPV4: "ip", IPV6: "ip", DOMAIN: "domain", URL: "url" };
      const kType = kMap[cat];
      const preflightRanKaspersky = ["MD5","SHA1"].includes(cat) && !!results.kaspersky;
      if (kType && !preflightRanKaspersky) {
        try {
          const kj = await callEnrich("kaspersky", null, null, undefined, { kaspersky_type: kType });
          if (kj && !kj.error && kj.Zone) {
            // Extract shape-varying fields per IOC type into a normalised chip.
            const zone = String(kj.Zone).toLowerCase(); // "red" | "yellow" | "green" | "grey"
            const generalInfo = kj.FileGeneralInfo || kj.IpGeneralInfo || kj.DomainGeneralInfo || kj.UrlGeneralInfo || {};
            const detections = kj.DetectionsInfo || [];
            const detectionNames = Array.isArray(detections)
              ? detections.map((d) => d.DetectionName).filter(Boolean).slice(0, 3)
              : [];
            const categories = Array.isArray(kj.CategoriesWithZone)
              ? kj.CategoriesWithZone.map((c) => c.Name).filter(Boolean).slice(0, 3)
              : (Array.isArray(kj.Categories) ? kj.Categories.slice(0, 3) : []);
            results.kaspersky = {
              zone, // red/yellow/green/grey
              fileStatus: generalInfo.FileStatus || null,     // hash only
              signer: generalInfo.Signer || null,             // hash only
              productName: generalInfo.ProductName || null,   // hash only
              firstSeen: generalInfo.FirstSeen ? String(generalInfo.FirstSeen).split("T")[0] : null,
              lastSeen: generalInfo.LastSeen ? String(generalInfo.LastSeen).split("T")[0] : null,
              hits: typeof generalInfo.HitsCount === "number" ? generalInfo.HitsCount : null,
              country: generalInfo.CountryCode || generalInfo.Country || null, // ip/domain
              detections: detectionNames.length ? detectionNames.join(", ") : null,
              categories: categories.length ? categories.join(", ") : null,
              size: generalInfo.Size ? `${Math.round(Number(generalInfo.Size) / 1024)}KB` : null,
            };
            // Canonical SHA256 from Kaspersky (case-insensitive — API may return any case)
            const kSHA256 = generalInfo.SHA256 || generalInfo.Sha256 || kj.SHA256 || kj.Sha256 || null;
            if (kSHA256 && ["MD5","SHA1"].includes(cat)) results._canonicalSHA256 = kSHA256.toLowerCase();
            // Sibling hashes for cross-type dedup
            if (generalInfo.MD5) results._siblingMD5 = results._siblingMD5 || String(generalInfo.MD5).toLowerCase();
            if (generalInfo.SHA1) results._siblingSHA1 = results._siblingSHA1 || String(generalInfo.SHA1).toLowerCase();
            if (kSHA256) results._siblingSHA256 = results._siblingSHA256 || kSHA256.toLowerCase();
          }
          // 401/403 = expired/invalid key; 404 = not in DB; 429 = rate limited — all silent
        } catch (e) { console.warn("Enrich Kaspersky failed:", e.message); }
        setPartial();
      }
      // Rocky Raccoon — Windows process behavioral intelligence (EchoTrail
      // dataset: millions of real-world process executions). Context only,
      // does not feed the verdict cascade — LOLBin status and "unexpected
      // parent" are investigative leads for an analyst, not a malware verdict
      // by themselves (legit admin tools get flagged as LOLBins too).
      if (cat === "FILE_NAME") {
        try {
          const rj = await callEnrich("rockyraccoon");
          if (rj && !rj.error) {
            const intel = rj.intel || {};
            const classification = rj.classification || {};
            const executions = rj.executions || {};
            results.rockyRaccoon = {
              description: rj.description || null,
              category: classification.category || null,
              publisher: classification.publisher || null,
              isLOLBin: !!classification.is_lolbin || !!classification.lolbin,
              riskLevel: classification.risk_level || null,
              expectedParent: classification.expected_parent || null,
              suspiciousIndicators: Array.isArray(intel.suspicious_indicators) ? intel.suspicious_indicators.slice(0, 5) : [],
              abusePatterns: Array.isArray(intel.abuse_patterns) ? intel.abuse_patterns.slice(0, 5) : [],
              mitreAttacks: Array.isArray(intel.mitre_attack_techniques) ? intel.mitre_attack_techniques.slice(0, 5) : [],
              executionsTotal: typeof executions.total === "number" ? executions.total : null,
              confidence: rj.confidence || executions.confidence || null,
            };
          }
        } catch (e) { console.warn("Enrich Rocky Raccoon failed:", e.message); }
        setPartial();
      }
      // OTX WHOIS for domains — registrant org, country, registration age
      if (cat === "DOMAIN") {
        try {
          const w = await callEnrich("otx", "domain", "whois");
          // OTX WHOIS returns data in varying formats — check multiple field names
          let whoisData = null;
          if (w && w.data && Array.isArray(w.data) && w.data.length > 0) {
            whoisData = w.data[0];
          } else if (w && typeof w === "object" && (w.registrar || w.creation_date || w.registrant)) {
            whoisData = w;
          }
          if (whoisData) {
            const regOrg = whoisData.registrant_org || whoisData.admin_org || whoisData.registrar ||
              whoisData.registrant?.organization || whoisData.registrant?.name || null;
            const regCountry = whoisData.registrant_country || whoisData.admin_country ||
              whoisData.registrant?.country || null;
            const created = whoisData.creation_date || whoisData.create_date || whoisData.created || null;
            let ageDays = null;
            if (created) {
              const d = new Date(created);
              if (!isNaN(d)) ageDays = (Date.now() - d.getTime()) / 86400000;
            }
            if (regOrg || regCountry || ageDays !== null) {
              results.whois = { org: regOrg, country: regCountry, ageDays };
            }
          }
        } catch (e) { console.warn("Enrich OTX WHOIS failed:", e.message); }
      }

      // AbuseIPDB — community abuse reports for IP addresses
      if (["IPV4","IPV6"].includes(cat)) {
        try {
          const aj = await callEnrich("abuseipdb");
          if (aj && aj.data && !aj.errors) {
            const d = aj.data;
            const categories = Array.isArray(d.reports)
              ? [...new Set(d.reports.flatMap((r) => r.categories || []).map((c) => {
                  const CAT_MAP = {1:"DNS Compromise",2:"DNS Poisoning",3:"Fraud Orders",4:"DDoS Attack",5:"FTP Brute-Force",
                    6:"Ping of Death",7:"Phishing",8:"Fraud VoIP",9:"Open Proxy",10:"Web Spam",11:"Email Spam",
                    12:"Blog Spam",13:"VPN IP",14:"Port Scan",15:"Hacking",16:"SQL Injection",17:"Spoofing",
                    18:"Brute-Force",19:"Bad Web Bot",20:"Exploited Host",21:"Web App Attack",22:"SSH",23:"IoT Targeted"};
                  return CAT_MAP[c] || null;
                }).filter(Boolean))].slice(0, 4)
              : [];
            if (d.abuseConfidenceScore != null || d.totalReports > 0) {
              results.abuseipdb = {
                score: d.abuseConfidenceScore,
                reports: d.totalReports || 0,
                lastReported: d.lastReportedAt ? d.lastReportedAt.split("T")[0] : null,
                isp: d.isp || null,
                usageType: d.usageType || null,
                // isPublic: false is AbuseIPDB's own authoritative "this is a
                // special-purpose/reserved range" flag — used to short-circuit
                // the whole card down to a single "non-routable" line.
                isPublic: typeof d.isPublic === "boolean" ? d.isPublic : null,
                categories: categories.length ? categories.join(", ") : null,
                distinctReporters: typeof d.numDistinctUsers === "number" ? d.numDistinctUsers : null,
                isWhitelisted: d.isWhitelisted === true,
                isTor: d.isTor === true,
                hostnames: Array.isArray(d.hostnames) ? d.hostnames.filter(Boolean).slice(0, 4) : [],
                // verbose=1 includes report comments — the analyst-readable "what did it do".
                recentReports: Array.isArray(d.reports)
                  ? d.reports.filter((r) => r && r.comment).slice().sort((a, b) => String(b.reportedAt || "").localeCompare(String(a.reportedAt || ""))).slice(0, 3)
                      .map((r) => ({ date: r.reportedAt ? String(r.reportedAt).split("T")[0] : null, comment: String(r.comment).replace(/\s+/g, " ").slice(0, 180),
                        categories: (r.categories || []).slice(0, 3), cc: r.reporterCountryCode || null }))
                  : [],
              };
            }
          }
        } catch (e) { console.warn("Enrich AbuseIPDB failed:", e.message); }
        setPartial();
      }

      // ---- urlscan.io — community scan results for domains, URLs, IPs ----
      if (["IPV4","IPV6","DOMAIN","URL"].includes(cat)) {
        try {
          const searchField = cat === "DOMAIN" ? "domain" : cat === "URL" ? "page.url" : "ip";
          const searchValue = cat === "URL" ? (value.includes("://") ? value : "https://" + value) : value;
          const uj = await callEnrich("urlscan", searchField, searchValue);
          if (uj && !uj.error && Array.isArray(uj.results) && uj.results.length > 0) {
            const totalScans = uj.total || uj.results.length;
            // The IOC host we're actually enriching.
            const iocHostExact = (() => {
              if (cat === "IPV4" || cat === "IPV6") return String(value).toLowerCase();
              try { return new URL(value.includes("://") ? value : "https://" + value).hostname.toLowerCase(); }
              catch { return String(value).toLowerCase().replace(/^https?:\/\//, "").split("/")[0]; }
            })();
            // urlscan's domain: search returns EVERY scan that merely *contacted*
            // the host — including scans of a DIFFERENT submitted URL where our host
            // was only a redirect hop or resource server (e.g. a bitbucket.org
            // download that redirects through an Atlassian S3 bucket). Those scans
            // are "about" the other target: their page.domain / page.title / age all
            // describe bitbucket.org, not our host. So a scan counts as being ABOUT
            // our host ONLY when its PRIMARY page (page.domain, i.e. where the scan
            // ended up) equals our host. task.domain (what was submitted) matching
            // is a strong signal too. Everything else is incidental contact.
            const finalHostOf = (r) => {
              const h = r.page?.domain || (() => { try { return new URL(r.page?.url || "").hostname; } catch { return null; } })();
              return h ? String(h).toLowerCase() : null;
            };
            const submittedHostOf = (r) => {
              const h = r.task?.domain || (() => { try { return new URL(r.task?.url || "").hostname; } catch { return null; } })();
              return h ? String(h).toLowerCase() : null;
            };
            // Scans genuinely about our host: primary page IS our host.
            const primaryScans = uj.results.filter((r) => finalHostOf(r) === iocHostExact);
            // Among those, prefer ones that were also SUBMITTED as our host (cleanest).
            const submittedPrimary = primaryScans.filter((r) => submittedHostOf(r) === iocHostExact);
            const chosenPool = submittedPrimary.length ? submittedPrimary : primaryScans;
            const isPrimaryTarget = chosenPool.length > 0;
            // Pick newest from the chosen pool; if none, we have only incidental
            // contact scans — we DON'T show their host-specific data as ours.
            const latest = isPrimaryTarget ? chosenPool[0] : uj.results[0];
            // malicious count only over scans actually about our host (avoids
            // counting a malicious bitbucket scan as our host being malicious).
            const scoringPool = isPrimaryTarget ? chosenPool : [];
            const malCount = scoringPool.filter((r) => r.verdicts?.overall?.malicious || r.verdicts?.urlscan?.malicious).length;
            const oldest = uj.results[uj.results.length - 1];
            // Host-specific fields ONLY when we have a primary-target scan.
            const pageTitle = isPrimaryTarget ? (latest.page?.title || null) : null;
            const pageServer = isPrimaryTarget ? (latest.page?.server || null) : null;
            const pageCountry = isPrimaryTarget ? (latest.page?.country || null) : null;
            const scanDate = latest.task?.time ? latest.task.time.split("T")[0] : null;
            const resultUrl = latest.result || null;

            // First Seen / Last Seen — only from scans about our host.
            const datePool = isPrimaryTarget ? chosenPool : [];
            const allScanDates = datePool.map((r) => r.task?.time).filter(Boolean).sort();
            const usFirstSeen = allScanDates.length ? allScanDates[0].split("T")[0] : null;
            const usLastSeen = allScanDates.length > 1 ? allScanDates[allScanDates.length - 1].split("T")[0] : null;

            // Observation-based ages — ONLY read from a primary-target scan, else
            // they'd describe the wrong host (e.g. bitbucket.org's 13yr age).
            const domainAgeDays = isPrimaryTarget ? (latest.page?.domainAgeDays ?? null) : null;
            const subdomainCreated = domainAgeDays != null ? dateFromAgeDays(domainAgeDays, latest.task?.time) : null;
            const apexAgeDays = isPrimaryTarget ? (latest.page?.apexDomainAgeDays ?? null) : null;
            const apexFirstSeen = apexAgeDays != null ? dateFromAgeDays(apexAgeDays, latest.task?.time) : null;

            results.urlscan = {
              scans: totalScans,
              primaryScans: chosenPool.length, // scans actually ABOUT this host
              isPrimaryTarget,                  // false = host only appears as contacted/redirect hop
              malicious: malCount,
              verdict: malCount > 0 ? "malicious" : (isPrimaryTarget && chosenPool.length > 3) ? "seen" : "low data",
              title: pageTitle,
              server: pageServer,
              country: pageCountry,
              flag: countryFlag(pageCountry),
              scanDate,
              // Link ONLY to a scan that's about our host. If our host only appears
              // as an incidental contact in scans of other URLs, we don't link to
              // one of those (it'd open bitbucket.org etc.) — we point to the host's
              // own urlscan search page instead.
              link: (isPrimaryTarget && resultUrl) ? `https://urlscan.io/result/${latest._id}/` : null,
              hostSearchLink: `https://urlscan.io/search/#page.domain%3A%22${encodeURIComponent(iocHostExact)}%22`,
              screenshot: isPrimaryTarget ? (latest.screenshot || null) : null,
              firstSeen: usFirstSeen,
              lastSeen: usLastSeen,
              subdomainAgeDays: domainAgeDays,
              apexAgeDays,
              apexFirstSeen,
              subdomainCreated,
              // Pivot points: serving IP (only from a primary-target scan)
              servingIP: isPrimaryTarget ? (latest.page?.ip || null) : null,
              servingASN: isPrimaryTarget ? (latest.page?.asn || null) : null,
              servingASNName: isPrimaryTarget ? (latest.page?.asnname || null) : null,
              // Scanned URLs from all results (for showing as additional info)
              scannedUrls: (() => {
                const seen = new Set();
                const out = [];
                uj.results.forEach((r) => {
                  const u = r.page?.url || r.task?.url;
                  if (!u) return;
                  const k = u.toLowerCase().replace(/\/+$/, "");
                  if (seen.has(k)) return;
                  seen.add(k);
                  out.push({ url: u, screenshot: r.screenshot || null });
                });
                return out.slice(0, 10);
              })(),
              // Files observed in scans (filename, hash, URL)
              files: (() => {
                const seen = new Set();
                const out = [];
                uj.results.forEach((r) => {
                  if (r.files && Array.isArray(r.files)) {
                    r.files.forEach((f) => {
                      const key = f.sha256 || f.filename || f.url;
                      if (key && !seen.has(key)) {
                        seen.add(key);
                        out.push({ filename: f.filename || null, sha256: f.sha256 || null, url: f.url || null, size: f.size || null });
                      }
                    });
                  }
                });
                return out.length ? out.slice(0, 8) : null;
              })(),
            };

            // Fields already present in the search hit (no extra call) that were
            // previously dropped: rDNS, Cisco Umbrella popularity rank, HTTP status,
            // MIME, language, cert lifetime and request/IP/country counts.
            if (isPrimaryTarget) {
              const pg = latest.page || {};
              const st = latest.stats || {};
              Object.assign(results.urlscan, {
                ptr: pg.ptr || null,
                umbrellaRank: typeof pg.umbrellaRank === "number" ? pg.umbrellaRank : null,
                httpStatus: pg.status || null,
                mimeType: pg.mimeType || null,
                language: pg.language || null,
                tlsValidDays: typeof pg.tlsValidDays === "number" ? pg.tlsValidDays : null,
                scanStats: (st.requests != null || st.uniqIPs != null) ? { requests: st.requests ?? null, uniqIPs: st.uniqIPs ?? null, uniqCountries: st.uniqCountries ?? null } : null,
              });
            }

            // ---- Deep result fetch: contacted infra, brand impersonation, loaded resources ----
            // The search API omits these; fetch the latest scan's full document.
            // Only when the latest scan is actually ABOUT our host — otherwise we'd
            // pull bitbucket.org's contacted infra / brands, not our host's.
            if (isPrimaryTarget) {
            try {
              const detail = await callEnrich("urlscan_result", null, latest._id);
              if (detail && !detail.error) {
                const self = String(value).toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
                const selfHost = (() => { try { return new URL(value.includes("://") ? value : "https://" + value).hostname.toLowerCase(); } catch { return self; } })();

                // Brand impersonation — urlscan flags which brands a page mimics.
                const brands = Array.isArray(detail.verdicts?.overall?.brands)
                  ? detail.verdicts.overall.brands.map((b) => (typeof b === "string" ? b : b?.name)).filter(Boolean)
                  : (Array.isArray(detail.brands) ? detail.brands.map((b) => b?.name || b).filter(Boolean) : []);
                const overallMalicious = !!detail.verdicts?.overall?.malicious;
                const overallScore = typeof detail.verdicts?.overall?.score === "number" ? detail.verdicts.overall.score : null;

                // TLS cert info (fresh cert on a brand domain = phishing signal)
                const tlsIssuer = detail.page?.tlsIssuer || detail.lists?.certificates?.[0]?.issuer || null;
                const tlsValidFrom = detail.page?.tlsValidFrom || detail.lists?.certificates?.[0]?.validFrom || null;
                const tlsAgeDays = detail.page?.tlsAgeDays ?? null;

                // Contacted IPs — only surface ones urlscan itself flags, or that
                // are clearly not benign CDN/analytics. IPs have no "benign" list,
                // so we keep all contacted IPs but drop the serving IP (already a node).
                // Static asset extensions that are never threat infrastructure —
                // CSS, fonts, icons, images, common JS frameworks loaded from CDNs.
                const STATIC_EXTS = /\.(css|woff2?|ttf|eot|otf|ico|png|jpg|jpeg|gif|svg|webp|map|txt|xml|json)(\?.*)?$/i;
                const isStaticAsset = (url) => STATIC_EXTS.test(String(url || "").split("?")[0]);

                const contactedIPs = Array.isArray(detail.lists?.ips)
                  ? Array.from(new Set(detail.lists.ips))
                      .filter((ip) => ip && ip !== results.urlscan.servingIP)
                      .slice(0, 15)
                  : [];

                // Contacted domains — filter out benign CDN/analytics infra, self,
                // and domains that only serve static assets.
                const contactedDomains = Array.isArray(detail.lists?.domains)
                  ? Array.from(new Set(detail.lists.domains.map((d) => String(d).toLowerCase())))
                      .filter((dom) => dom && dom !== selfHost && !isBenignInfra(dom))
                      .slice(0, 15)
                  : [];

                // Loaded-resource hashes — filter to only executable/document types.
                // Skip CSS, images, fonts, and other static assets by extension AND MIME type.
                const BENIGN_MIME = /^(text\/css|image\/|font\/|text\/plain|application\/font|application\/x-font)/i;
                const STATIC_EXTS_HASH = /\.(css|woff2?|ttf|eot|otf|ico|png|jpg|jpeg|gif|svg|webp|map)(\?.*)?$/i;
                const resourceHashes = Array.isArray(detail.lists?.hashes)
                  ? Array.from(new Set(detail.lists.hashes))
                      .filter((h) => {
                        const req = (detail.data?.requests || []).find((r) =>
                          r?.response?.hash === h
                        );
                        if (!req) return true;
                        const url = req?.request?.url || "";
                        const mime = req?.response?.mimeType || req?.response?.type || "";
                        if (STATIC_EXTS_HASH.test(url.split("?")[0])) return false;
                        if (BENIGN_MIME.test(mime)) return false;
                        return true;
                      })
                      .slice(0, 10)
                  : [];

                results.urlscan.brands = brands.length ? brands : null;
                results.urlscan.overallMalicious = overallMalicious;
                results.urlscan.overallScore = overallScore;
                results.urlscan.tlsIssuer = tlsIssuer;
                results.urlscan.tlsValidFrom = tlsValidFrom ? String(tlsValidFrom).split("T")[0] : null;
                results.urlscan.tlsAgeDays = tlsAgeDays;
                results.urlscan.contactedIPs = contactedIPs.length ? contactedIPs : null;
                results.urlscan.contactedDomains = contactedDomains.length ? contactedDomains : null;
                results.urlscan.resourceHashes = resourceHashes.length ? resourceHashes : null;
                // Technology fingerprint (Wappalyzer), engine/community verdicts, redirect chain.
                const techRaw = Array.isArray(detail.meta?.processors?.wappa?.data) ? detail.meta.processors.wappa.data : [];
                const tech = techRaw.map((w) => ({ app: w?.app || "", cats: (w?.categories || []).map((c) => c?.name).filter(Boolean).slice(0, 2) })).filter((w) => w.app).slice(0, 10);
                results.urlscan.tech = tech.length ? tech : null;
                const engV = detail.verdicts?.engines;
                results.urlscan.engineVerdict = engV && typeof engV.enginesTotal === "number" && engV.enginesTotal > 0
                  ? { malicious: engV.maliciousTotal ?? (Array.isArray(engV.malicious) ? engV.malicious.length : 0), total: engV.enginesTotal } : null;
                const comV = detail.verdicts?.community;
                results.urlscan.communityVotes = comV && (comV.votesTotal || 0) > 0
                  ? { malicious: comV.votesMalicious || 0, benign: comV.votesBenign || 0, total: comV.votesTotal } : null;
                const certList = Array.isArray(detail.lists?.certificates) ? detail.lists.certificates : [];
                results.urlscan.tlsSubject = certList[0]?.subjectName || null;
                results.urlscan.tlsValidTo = certList[0]?.validTo ? isoDay(certList[0].validTo) : null;
                const chain = [];
                (Array.isArray(detail.data?.requests) ? detail.data.requests : []).slice(0, 60).forEach((rq) => {
                  const from = rq?.request?.redirectResponse?.url;
                  const to = rq?.request?.request?.url;
                  if (from && to) { if (!chain.length) chain.push(from); chain.push(to); }
                });
                const chainU = chain.filter((u, i) => i === 0 || u !== chain[i - 1]).slice(0, 6);
                results.urlscan.redirectChain = chainU.length > 1 ? chainU : null;
              }
            } catch (e) { console.warn("urlscan result detail failed:", e.message); }
            } // end if (isPrimaryTarget)
          }
        } catch (e) { console.warn("Enrich urlscan.io failed:", e.message); }
      }

      // ---- RDAP — domain registration date (TLD age) ----
      // Called directly from browser (RDAP servers support CORS per RFC 7480).
      // Skip for IP-based URLs (e.g. 95.182.97.58/path) — not a proper domain.
      if (["DOMAIN","URL"].includes(cat)) {
        // Check if the value is an IP address rather than a domain name
        const rdapTarget = cat === "URL"
          ? (() => { try { return new URL(value.includes("://") ? value : "https://" + value).hostname; } catch { return value; } })()
          : value;
        const isIP = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(rdapTarget) || rdapTarget.includes(":");
        if (!isIP) {
        try {
          const baseDomain = registrableDomain(rdapTarget);
          // Build endpoint list: IANA-authoritative server first, then generic
          // fallbacks. Only a 404 from an authoritative server proves the domain
          // is gone — a 404 from a server that doesn't own the TLD proves nothing.
          // ONLY a server IANA explicitly maps to this TLD counts as authoritative.
          // rdap.org and ARIN's bootstrap both proxy the same IANA file, so their
          // 404s mean "unknown TLD", not "domain doesn't exist" — never trust them.
          const authoritative = await rdapServerFor(baseDomain);
          const rdapEndpoints = [];
          if (authoritative) rdapEndpoints.push({ url: authoritative.url, auth: true });
          // Registries missing from IANA's bootstrap (.me, .io, .co, ...). Probed
          // for data but marked non-authoritative so a 404 can never mark deleted.
          const extra = RDAP_OPERATOR[String(baseDomain).split(".").pop().toLowerCase()];
          if (extra && !authoritative) rdapEndpoints.push({ url: `${extra}/domain/${encodeURIComponent(baseDomain)}`, auth: false });
          rdapEndpoints.push({ url: `https://rdap.org/domain/${encodeURIComponent(baseDomain)}`, auth: false });
          rdapEndpoints.push({ url: `https://rdap-bootstrap.arin.net/bootstrap/domain/${encodeURIComponent(baseDomain)}`, auth: false });
          let rj = null;
          let rdapStatus = null;
          let got404FromAuthoritative = false;
          for (const ep of rdapEndpoints) {
            try {
              const r = await fetch(ep.url, { headers: { "Accept": "application/rdap+json, application/json" } });
              rdapStatus = r.status;
              if (r.ok) { rj = await r.json(); break; }
              if (r.status === 404 && ep.auth) got404FromAuthoritative = true;
            } catch { /* try next */ }
          }
          if (rj) {
            // Registration contacts / registrar / nameservers for the "Registration" section.
            try {
              let dc = parseRdapContacts(rj);
              // Thin registries (.com/.net) only return registrar + abuse; the
              // registrar's own RDAP (rel=related) carries the registrant block.
              if (!dc || !dc.contacts.some((c) => c.role === "registrant")) {
                const rel = (rj.links || []).find((l) => l.rel === "related" && /rdap/i.test(l.type || l.href || "") && l.href);
                if (rel) {
                  try {
                    const rr = await fetch(rel.href, { headers: { "Accept": "application/rdap+json, application/json" }, signal: AbortSignal.timeout(6000) });
                    if (rr.ok) {
                      const dc2 = parseRdapContacts(await rr.json());
                      if (dc2 && (dc2.contacts.length || dc2.proxy)) {
                        dc = { ...dc2, registrar: dc2.registrar || dc?.registrar || null, nameservers: dc2.nameservers.length ? dc2.nameservers : (dc?.nameservers || []),
                               dnssec: dc2.dnssec ?? dc?.dnssec ?? null, proxy: dc2.proxy || dc?.proxy || null,
                               contacts: [
                                 // Same role in both: registrar's record wins field-by-field, gaps filled from the registry's.
                                 ...dc2.contacts.map((c) => {
                                   const o = (dc?.contacts || []).find((x) => x.role === c.role);
                                   return o ? { ...o, ...Object.fromEntries(Object.entries(c).filter(([, v]) => v)) } : c;
                                 }),
                                 ...(dc?.contacts || []).filter((c) => !dc2.contacts.some((x) => x.role === c.role)),
                               ] };
                      }
                    }
                  } catch { /* registrar RDAP is best-effort (CORS / timeout) */ }
                }
              }
              if (dc) results.domainContacts = { ...dc, domain: baseDomain };
            } catch (e) { console.warn("RDAP contacts parse failed:", e.message); }
          }
          if (rj && Array.isArray(rj.events)) {
            const regEvent = rj.events.find((e) => e.eventAction === "registration");
            const regDate = regEvent?.eventDate || null;
            // Extract EPP status codes (serverHold, clientTransferProhibited, etc.)
            const eppStatus = Array.isArray(rj.status) ? rj.status.filter((s) => typeof s === "string").slice(0, 4) : [];
            if (regDate) {
              const regD = new Date(regDate);
              const ageDays = !isNaN(regD) ? (Date.now() - regD.getTime()) / 86400000 : null;
              results.domainReg = {
                date: regDate.split("T")[0],
                ageDays,
                status: eppStatus.length ? eppStatus.join(", ") : null,
                state: "active",
              };
            }
          } else if (got404FromAuthoritative) {
            // Only an authoritative registry 404 proves the domain isn't registered.
            // Distinguish deleted (other engines have history) vs never existed.
            const hasHistoricalData = results.threatfox || results.urlhaus || results.malwarebazaar
              || (results.otx && ((results.otx.pulses || 0) > 0 || results.otx.validation))
              || (results.urlscan && results.urlscan.scans > 0);
            results.domainReg = {
              date: null,
              ageDays: null,
              status: null,
              state: hasHistoricalData ? "deleted" : "unregistered",
            };
          }
        } catch (e) { console.warn("Enrich RDAP failed:", e.message); }
        } // end if (!isIP)

        // ---- Layer 2b: WHOIS over port 43 (free, no key) ----
        // Same trigger as WhoisJSON below and runs first, so the keyed WhoisJSON
        // quota is only spent when the registry's own WHOIS has no date either.
        // A "not found" here never marks a domain unregistered: only an
        // authoritative RDAP 404 does that.
        if (!isIP && (!results.domainReg || results.domainReg.state === "unregistered" || (results.domainReg.state === "active" && results.domainReg.ageDays == null))) {
          try {
            const baseDomain = registrableDomain(rdapTarget);
            const w4 = await callEnrich("whois43", null, null, baseDomain);
            if (!results.domainContacts) {
              const dc4 = parseWhoisJsonContacts(w4, "whois43");
              if (dc4) results.domainContacts = { ...dc4, domain: baseDomain };
            }
            const cd = w4?.created ? new Date(`${w4.created}T00:00:00Z`) : null;
            if (cd && !isNaN(cd)) {
              const statusArr = Array.isArray(w4.status) ? w4.status.filter((x) => typeof x === "string" && /^[a-zA-Z]/.test(x)).slice(0, 4) : [];
              results.domainReg = {
                date: w4.created,
                ageDays: (Date.now() - cd.getTime()) / 86400000,
                status: statusArr.length ? statusArr.join(", ") : (results.domainReg?.status || null),
                state: "active",
                source: "whois43",
              };
            }
          } catch (e) { console.warn("Enrich WHOIS (port 43) failed:", e.message); }
        }

        // ---- Layer 3: WhoisJSON fallback ----
        // Only fires when Layer 1 (RDAP) produced no registration date AND
        // authoritative RDAP hasn't confirmed the domain is gone. Skipped for
        // IP-as-domain values. Fails silently if the key isn't configured.
        if (!isIP && (!results.domainReg || results.domainReg.state === "unregistered" || (results.domainReg.state === "active" && results.domainReg.ageDays == null))) {
          try {
            const baseDomain = registrableDomain(rdapTarget);
            const wj = await callEnrich("whoisjson", null, null, baseDomain);
            // WhoisJSON returns flat fields at root: created, status, registered
            const created = wj?.created || null;
            const statusArr = Array.isArray(wj?.status) ? wj.status : null;
            if (!results.domainContacts) {
              const dcW = parseWhoisJsonContacts(wj);
              if (dcW) results.domainContacts = { ...dcW, domain: baseDomain };
            }
            if (created) {
              const cd = new Date(created);
              if (!isNaN(cd)) {
                const ageDays = (Date.now() - cd.getTime()) / 86400000;
                const eppStatus = statusArr && statusArr.length
                  ? statusArr.filter((s) => typeof s === "string" && /^[a-zA-Z]/.test(s)).slice(0, 4).join(", ")
                  : null;
                results.domainReg = {
                  date: created.split("T")[0],
                  ageDays,
                  status: eppStatus || null,
                  state: "active",
                  source: "whoisjson",
                };
              }
            }
          } catch (e) { console.warn("Enrich WhoisJSON failed:", e.message); }
        }
      }

      // ---- Validin (fallback — only when other engines returned nothing useful) ----
      // For DOMAIN and IP types, if ThreatFox + URLhaus + MalwareBazaar returned
      // nothing and OTX had 0 pulses + no validation, call Validin as last resort.
      if (["IPV4","IPV6","DOMAIN"].includes(cat)) {
        const hasUsefulOther = results.threatfox || results.urlhaus || results.malwarebazaar
          || (results.otx && ((results.otx.pulses || 0) > 0 || results.otx.validation));
        if (!hasUsefulOther) {
          try {
            const vApi = cat === "DOMAIN" ? "validin_domain" : "validin_ip";
            const vj = await callEnrich(vApi);
            if (vj && !vj.error && vj.annotations && Array.isArray(vj.annotations)) {
              // For IP: show all annotation titles
              // For DOMAIN: show annotation titles except when risk_cat contains "popularity"
              const isDomain = cat === "DOMAIN";
              const relevant = vj.annotations.filter((a) => {
                if (!a || !a.title) return false;
                if (isDomain && a.risk_cat && String(a.risk_cat).toLowerCase().includes("popularity")) return false;
                return true;
              });
              const malicious = relevant.filter((a) => a.risk_cat === "malicious" || (a.score && a.score >= 7));
              const titles = relevant.map((a) => a.title).slice(0, 6);
              if (relevant.length > 0) {
                results.validin = {
                  verdict: vj.verdict || null,
                  score: vj.score ?? null,
                  titles,
                  maliciousCount: malicious.length,
                };
              }
            }
          } catch (e) { console.warn("Enrich Validin failed:", e.message); }
        }
      }

      // ---- VirusTotal (Domain) — gated, not automatic like hashes ----
      // Domain lookups share the exact same VT_1/VT_2/VT_3 quota pool as hash
      // lookups (see admin dashboard's API Quota Status panel), so calling it
      // unconditionally for every domain would meaningfully cut into that
      // shared budget. Only fires when the cheaper engines above (Kaspersky,
      // ThreatFox, URLhaus, OTX, Validin) haven't already produced a confident
      // signal — VT is most valuable exactly when nothing else resolved this
      // domain. Same principle as hashes: pivot/context metadata only, never
      // feeds the verdict cascade.
      if (cat === "DOMAIN") {
        // Kaspersky green is NOT a signal for domains: it means "unclassified"
        // (the card shows it as Unknown), so it must not skip VT.
        const hasStrongDomainSignal = results.kaspersky?.zone === "red"
          || !!results.threatfox || results.urlhaus?.status === "online" || results.otx?.whitelisted === true
          || (results.validin && (results.validin.verdict === "malicious" || results.validin.maliciousCount > 0));
        if (!hasStrongDomainSignal) {
          try {
            const vj = await vtPaced(() => callEnrich("virustotal", null, null, undefined, { vt_type: "domain" }));
            const vAttr = vj?.data?.attributes;
            if (vAttr) {
              const stats = vAttr.last_analysis_stats || {};
              const cats = vAttr.categories && typeof vAttr.categories === "object"
                ? [...new Set(Object.values(vAttr.categories))].filter(Boolean).slice(0, 4) : [];
              const ranks = vAttr.popularity_ranks && typeof vAttr.popularity_ranks === "object" ? Object.entries(vAttr.popularity_ranks) : [];
              // Lowest rank number = most popular; surface only the best one found.
              const bestRank = ranks.reduce((best, [src, r]) =>
                (r?.rank != null && (!best || r.rank < best.rank) ? { source: src, rank: r.rank } : best), null);
              const vt = {
                detectionStats: {
                  malicious: stats.malicious || 0, suspicious: stats.suspicious || 0,
                  harmless: stats.harmless || 0, undetected: stats.undetected || 0,
                },
                categories: cats,
                reputation: typeof vAttr.reputation === "number" ? vAttr.reputation : null,
                popularityRank: bestRank,
              };
              const rel = vj?.data?.relationships;
              const commFiles = rel?.communicating_files?.data;
              const dlFiles = rel?.downloaded_files?.data;
              const subs = rel?.subdomains?.data;
              if (Array.isArray(commFiles) && commFiles.length) vt.communicatingFiles = commFiles.map((f) => f.id).filter(Boolean).slice(0, 20);
              if (Array.isArray(dlFiles) && dlFiles.length) vt.downloadedFiles = dlFiles.map((f) => f.id).filter(Boolean).slice(0, 20);
              if (Array.isArray(subs) && subs.length) vt.subdomains = subs.map((s) => s.id).filter(Boolean).slice(0, 20);
              Object.assign(vt, parseVtNetworkExtras(vAttr));
              // The inline relationship only yields SHA256 ids — fetch name / detections / type
              // for the files tied to this domain so they can be read and pivoted on directly.
              const linked = {};
              for (const [relKey, relName] of [["communicating", "communicating_files"], ["downloaded", "downloaded_files"]]) {
                const ids = relKey === "communicating" ? vt.communicatingFiles : vt.downloadedFiles;
                if (!ids?.length) continue;
                try {
                  const lf = parseVtLinkedFiles(await vtPaced(() => callEnrich("virustotal", null, null, undefined, { vt_type: "domain", vt_rel: relName })));
                  if (lf) linked[relKey] = lf;
                } catch (e) { console.warn(`VT linked files (domain ${relName}) failed:`, e.message); }
              }
              if (Object.keys(linked).length) vt.linkedFiles = linked;
              vt.noNotableData = !(vt.detectionStats.malicious || vt.detectionStats.suspicious || vt.detectionStats.harmless || vt.categories.length || vt.communicatingFiles || vt.downloadedFiles);
              results.virustotal = vt;
              // Registrar from VT only fills the gap when RDAP/WhoisJSON had none.
              if (vt.registrar && !results.domainContacts?.registrar?.name) {
                results.domainContacts = {
                  contacts: [], nameservers: [], dnssec: null, proxy: null, redacted: false,
                  ...(results.domainContacts || {}),
                  registrar: { name: vt.registrar, ianaId: "", url: "" },
                  source: results.domainContacts?.source || "virustotal",
                  domain: registrableDomain(value),
                };
              }
            }
          } catch (e) { console.warn("Enrich VirusTotal (domain) failed:", e.message); }
          setPartial();
        }
      }

      // ---- VirusTotal (IP) — gated the same way as Domain ----
      // Shares the same VT_1/VT_2/VT_3 quota pool. IPs are usually the
      // highest-volume IOC category in an investigation, so this is at least
      // as important to gate as Domain — only fires when AbuseIPDB, SANS ISC,
      // OTX, or Validin haven't already produced a confident signal. IP
      // objects have no categories/popularity_ranks field on VT's side (that's
      // domain-only), and downloaded_files is Enterprise-only for IPs, so
      // neither is requested/parsed here.
      if (["IPV4","IPV6"].includes(cat)) {
        const hasStrongIPSignal = (results.abuseipdb?.score || 0) >= 25 || (results.sansIsc?.attacks || 0) >= 5
          || results.otx?.whitelisted === true
          || (results.validin && (results.validin.verdict === "malicious" || results.validin.maliciousCount > 0));
        if (!hasStrongIPSignal) {
          try {
            const vj = await vtPaced(() => callEnrich("virustotal", null, null, undefined, { vt_type: "ip" }));
            const vAttr = vj?.data?.attributes;
            if (vAttr) {
              const stats = vAttr.last_analysis_stats || {};
              const vt = {
                detectionStats: {
                  malicious: stats.malicious || 0, suspicious: stats.suspicious || 0,
                  harmless: stats.harmless || 0, undetected: stats.undetected || 0,
                },
                reputation: typeof vAttr.reputation === "number" ? vAttr.reputation : null,
                tags: Array.isArray(vAttr.tags) ? vAttr.tags.slice(0, 5) : [],
              };
              const commFiles = vj?.data?.relationships?.communicating_files?.data;
              if (Array.isArray(commFiles) && commFiles.length) vt.communicatingFiles = commFiles.map((f) => f.id).filter(Boolean).slice(0, 20);
              Object.assign(vt, parseVtNetworkExtras(vAttr));
              if (vt.communicatingFiles?.length) {
                try {
                  const lf = parseVtLinkedFiles(await vtPaced(() => callEnrich("virustotal", null, null, undefined, { vt_type: "ip", vt_rel: "communicating_files" })));
                  if (lf) vt.linkedFiles = { communicating: lf };
                } catch (e) { console.warn("VT linked files (IP) failed:", e.message); }
              }
              vt.noNotableData = !(vt.detectionStats.malicious || vt.detectionStats.suspicious || vt.detectionStats.harmless || vt.tags.length || vt.communicatingFiles);
              results.virustotal = vt;
            }
          } catch (e) { console.warn("Enrich VirusTotal (IP) failed:", e.message); }
          setPartial();
        }
      }

      // ---- Consolidated First Seen / Last Seen across all engines ----
      const allFirsts = [
        results.threatfox?.first, results.urlhaus?.first,
        results.malwarebazaar?.first, results.urlscan?.firstSeen,
        // Tri.age submission and VT's first-submission date are both a
        // reasonable "first known" proxy when no earlier ITW sighting exists.
        results.triage?.submitted, results.virustotal?.firstSubmission,
        results.kaspersky?.firstSeen, results.sansIsc?.minDate,
      ].filter(Boolean).sort();
      const allLasts = [
        results.threatfox?.last, results.urlhaus?.last,
        results.malwarebazaar?.last, results.urlscan?.lastSeen,
        // AbuseIPDB lastReported = last time this IP was reported malicious —
        // include as Last Seen if it's more recent than other sources.
        results.abuseipdb?.lastReported,
        // Tri.age's analysis-completed date and VT's last-submission date —
        // both fold into the same consolidated Last Seen, not a separate chip.
        results.triage?.completed, results.virustotal?.lastSubmission,
        results.kaspersky?.lastSeen, results.sansIsc?.maxDate,
      ].filter(Boolean).sort();
      if (allFirsts.length || allLasts.length) {
        const firstDate = allFirsts.length ? allFirsts[0] : null;
        const lastDate = allLasts.length ? allLasts[allLasts.length - 1] : null;
        results._timeline = {
          firstSeen: firstDate,
          firstFmt: timeAgoFmt(firstDate),
          lastSeen: lastDate,
          lastFmt: timeAgoFmt(lastDate),
        };
      }

      // Spamhaus DROP / ASN-DROP — matched locally against the session's cached list.
      if (["IPV4","IPV6"].includes(cat)) {
        try {
          const asnRaw = results.whoisASN?.asn
            || (results.sansIsc?.asn ? `AS${results.sansIsc.asn}` : null)
            || (results.virustotal?.asn != null ? `AS${results.virustotal.asn}` : null);
          const sh = matchSpamhaus(await loadSpamhausDrop(), cat, value, asnRaw);
          if (sh) results.spamhaus = sh;
        } catch (e) { console.warn("Spamhaus DROP check failed:", e.message); }
      }

      // VirusTotal passive DNS (resolutions) — merged into the same Passive DNS
      // list as OTX (results.otxPDNS keeps its name; records carry `sources`).
      // One extra VT call, so only for IPs with a bad signal from any engine:
      // pivots matter on malicious infrastructure, while clean / CDN / shared
      // hosting IPs would just burn quota (and pacing time) on unrelated domains.
      // Runs after the Spamhaus check so DROP listings count as a signal.
      const pdnsBadSignal = ["IPV4","IPV6"].includes(cat)
        && results.otx?.whitelisted !== true && !results.circl?.legit
        && ((results.virustotal?.detectionStats?.malicious || 0) > 0
          || (results.virustotal?.detectionStats?.suspicious || 0) > 0
          || (results.abuseipdb?.score || 0) >= 25
          || !!results.threatfox || !!results.urlhaus || !!results.spamhaus
          || (results.sansIsc?.attacks || 0) >= 5
          || results.kaspersky?.zone === "red"
          || (results.validin && (results.validin.verdict === "malicious" || results.validin.maliciousCount > 0)));
      if (pdnsBadSignal) {
        try {
          const rj = await vtPaced(() => callEnrich("virustotal", null, null, undefined, { vt_type: "ip", vt_rel: "resolutions" }));
          const rows = Array.isArray(rj?.data) ? rj.data : [];
          if (rows.length) {
            const byHost = new Map((results.otxPDNS?.records || []).map((g) => [
              String(g.hostname || "").toLowerCase(), { ...g, sources: g.sources || ["OTX"] },
            ]));
            let added = 0;
            rows.forEach((row) => {
              const a = row?.attributes || {};
              const host = String(a.host_name || "").toLowerCase().replace(/\.$/, "");
              if (!host) return;
              const day = a.date ? new Date(a.date * 1000).toISOString().split("T")[0] : null;
              const g = byHost.get(host) || { hostname: host, address: null, recordType: null, first: day, last: day, obs: 0, asn: null, country: null, windows: [], sources: [] };
              if (day && (!g.first || day < g.first)) g.first = day;
              if (day && (!g.last || day > g.last)) g.last = day;
              g.obs += 1;
              if (day && !g.windows.some((w) => w.first === day && w.last === day)) g.windows.push({ first: day, last: day });
              if (!g.sources.includes("VT")) g.sources = [...g.sources, "VT"];
              g.vtMalicious = a.host_name_last_analysis_stats?.malicious || 0;
              byHost.set(host, g);
              added += 1;
            });
            const now = Date.now();
            const merged = [...byHost.values()]
              .map((g) => ({
                ...g,
                current: !!g.last && (now - new Date(g.last).getTime()) <= 30 * 86400000,
                windows: [...g.windows].sort((x, y) => String(y.last || "").localeCompare(String(x.last || ""))),
              }))
              .sort((x, y) => (y.current - x.current) || String(y.last || "").localeCompare(String(x.last || "")))
              .slice(0, 60);
            if (merged.length) {
              results.otxPDNS = {
                total: (results.otxPDNS?.total || 0) + added,
                unique: merged.length,
                currentCount: merged.filter((g) => g.current).length,
                records: merged,
              };
            }
          }
        } catch (e) { console.warn("VT passive DNS (IP) failed:", e.message); }
        setPartial();
      }

      // ---- Derive combined verdict ----
      // Tiered by confidence, checked top to bottom — first match wins:
      //   TIER 0  CrowdStrike Malicious only. A first-party EDR vendor's ML
      //           verdict, confirmed malicious — supersedes everything below.
      //   TIER 1  Confirmed/strong signals (curated feeds, first-party AV,
      //           sandbox verdicts) — these outrank Tier 2 whitelist checks,
      //           because a real detection from one engine should win over
      //           "no one else has flagged it yet" from another.
      //   TIER 2  Confirmed-clean / whitelist signals.
      //   TIER 3  Weaker/generic signals (community pulse counts, reputation
      //           scores, unattributed reports, domain-age heuristics) — these
      //           sit BELOW whitelist: a real "known good" from a named vendor
      //           beats a raw pulse count or an unconfirmed report.
      //   default Unknown.
      //
      // CrowdStrike note: "clean" used to sit in Tier 0 next to "malicious",
      // auto-whitelisting anything it hadn't flagged. That produced a false
      // Whitelisted on a hash VT considered heavily malicious — CrowdStrike
      // doesn't publish its detections to the open-source feeds this app
      // otherwise relies on, so its silence isn't evidence of innocence.
      // CrowdStrike is trusted to CONFIRM malware, not to CLEAR a file other
      // engines have flagged — "clean" now just falls into the normal cascade
      // like any other engine's clean-ish signal, instead of overriding it.
      let verdict = "Unknown";
      const _isHashCat = ["MD5", "SHA1", "SHA256", "SHA512"].includes(cat);

      // ── TIER 0 — CrowdStrike Malicious only ──────────────────────────
      if (results.crowdstrike?.status === "malicious") verdict = "Malicious";

      // ── TIER 1 — confirmed/strong signals (outrank whitelist below) ──
      // CISA KEV = confirmed active exploitation. High EPSS without KEV is a
      // prediction, not a confirmation — Suspicious, not Malicious.
      else if (cat === "CVE" && results.cisaKev?.listed) verdict = "Malicious";
      else if (cat === "CVE" && (results.epss?.score || 0) >= 50) verdict = "Suspicious";
      else if (results.kaspersky?.zone === "red") verdict = "Malicious";
      else if (results.threatfox) verdict = "Malicious";
      else if (results.urlhaus?.status === "online") verdict = "Malicious";
      // PhishTank verified+valid = a human moderator confirmed this exact URL
      // as phishing — as high-confidence as ThreatFox/URLhaus.
      else if (results.phishtank?.verified && results.phishtank?.valid) verdict = "Malicious";
      // Spamhaus DROP range = the netblock itself is criminal-controlled or hijacked.
      else if (results.spamhaus?.netblock) verdict = "Malicious";
      // VirusTotal multi-vendor consensus — 5+ engines flagging malicious is a
      // strong enough signal to sit in Tier 1, same confidence class as
      // ThreatFox/URLhaus. Weaker counts (1-4 malicious, or suspicious-only)
      // are handled further down in Tier 3, since a handful of hits are often
      // generic heuristic/YARA engines prone to false positives.
      else if ((results.virustotal?.detectionStats?.malicious || 0) >= 5) verdict = "Malicious";
      // MalwareBazaar with a real attributed family (not "unknown") is a
      // confirmed-malware signal. An unattributed "unknown" entry just means
      // someone uploaded/reported the sample — not confirmed, so it's
      // downgraded to Tier 3, below the whitelist checks.
      else if (results.malwarebazaar?.family && results.malwarebazaar.family !== "unknown") verdict = "Malicious";
      // Tri.age score 10 = confirmed malicious; 5-9 = suspicious.
      else if (results.triage?.score === 10) verdict = "Malicious";
      else if ((results.triage?.score || 0) >= 5) verdict = "Suspicious";
      // Hybrid Analysis verdict — sandbox behavioral analysis with AV consensus.
      else if (results.hybridAnalysis?.verdict === "malicious" || (results.hybridAnalysis?.threatScore || 0) >= 70) verdict = "Malicious";
      else if (results.hybridAnalysis?.verdict === "suspicious" || (results.hybridAnalysis?.threatScore || 0) >= 30) verdict = "Suspicious";
      else if (results.urlscan?.overallMalicious) verdict = "Malicious";
      else if (results.urlhaus?.status === "offline") verdict = "Suspicious";
      // ASN-DROP = the whole network is listed; the specific IP may not be seen yet.
      else if (results.spamhaus?.asn) verdict = "Suspicious";
      // Brand impersonation detected by urlscan (page mimics Microsoft/PayPal/etc).
      else if (results.urlscan?.brands && results.urlscan.brands.length) verdict = "Suspicious";

      // ── TIER 2 — confirmed-clean / whitelist ─────────────────────────
      // VirusTotal explicit clean consensus — several engines actively voting
      // harmless (not just "undetected"/unrated, which just means nobody has
      // an opinion) is real evidence of cleanliness. Checked first in this
      // tier — when VT was actually called, its verdict is weighted above
      // the other whitelist signals below it, per explicit design intent.
      else if ((results.virustotal?.detectionStats?.harmless || 0) >= 5
        && (results.virustotal?.detectionStats?.malicious || 0) === 0
        && (results.virustotal?.detectionStats?.suspicious || 0) === 0) verdict = "Whitelisted";
      else if (results.otx?.whitelisted === true) verdict = "Whitelisted";
      // Kaspersky green: for a HASH it means the file is in Kaspersky's known-clean
      // DB (reliable — file hashes are immutable). For a DOMAIN/URL/IP, green only
      // means "no current malicious classification" — NOT trusted. A fresh
      // impersonation domain (onedrive.cv, seha.hospital) defaults to green before
      // classification, which would wrongly whitelist it. So green whitelists hashes only.
      else if (results.kaspersky?.zone === "green" && _isHashCat) verdict = "Whitelisted";
      // CIRCL known-legitimate: NSRL/community-attested legit file, trust > 50.
      else if (results.circl?.legit) verdict = "Whitelisted";

      // ── TIER 3 — weaker/generic signals (whitelist above outranks these) ──
      // MalwareBazaar present but with no attributed family — reported/uploaded,
      // not confirmed. Worth a look, not an automatic Malicious.
      else if (results.malwarebazaar) verdict = "Suspicious";
      // Weak VT signal — 1-4 malicious engines, or 3+ suspicious-only. Below
      // the Tier 2 whitelist checks above, same treatment as an unattributed
      // MalwareBazaar report or a raw OTX pulse count.
      else if ((results.virustotal?.detectionStats?.malicious || 0) >= 1 || (results.virustotal?.detectionStats?.suspicious || 0) >= 3) verdict = "Suspicious";
      else if (results.otx?.validation) verdict = "Suspicious"; // OTX flagged (DGA, blocklist, etc.)
      else if ((results.otx?.pulses || 0) >= 9) verdict = "Malicious";
      else if ((results.abuseipdb?.score || 0) >= 80) verdict = "Malicious";
      else if ((results.abuseipdb?.score || 0) >= 25) verdict = "Suspicious";
      // SANS ISC "attacks" is a raw count of distinct reporters, not a
      // normalized score — kept to a Suspicious ceiling, same restraint as
      // AbuseIPDB's own mid-range tier.
      else if ((results.sansIsc?.attacks || 0) >= 5) verdict = "Suspicious";
      else if (results.kaspersky?.zone === "yellow") verdict = "Suspicious";
      // EPP hold / withheld status = registry/registrar intervention → suspicious.
      else if (results.domainReg?.status && /hold|withheld|pendingdelete|redemption/i.test(results.domainReg.status)) verdict = "Suspicious";
      else if ((results.otx?.pulses || 0) > 0) verdict = "Suspicious";
      // Recently registered domain with OTX data = suspicious.
      else if (results.whois && results.whois.ageDays !== null && results.whois.ageDays < 90 && results.otx) verdict = "Suspicious";
      // Parent domain had pulses (subdomain fallback hit).
      else if (results.otx?.parentDomain && results.otx.pulses > 0) verdict = "Suspicious";
      else if (results.validin) {
        if (results.validin.verdict === "malicious" || results.validin.maliciousCount > 0) verdict = "Malicious";
        else if (results.validin.verdict === "suspicious") verdict = "Suspicious";
      }

      // OTX-only with 0 pulses and no other signals → Unknown. results.virustotal
      // must count as "non-OTX" here — otherwise a VT-driven Malicious/Suspicious
      // verdict (set above) gets silently stomped back to Unknown whenever OTX
      // also ran and came back with 0 pulses, which was exactly the bug being
      // fixed by wiring VT into the cascade in the first place.
      const hasNonOtx = results.crowdstrike || results.threatfox || results.urlhaus || results.malwarebazaar || results.whois || results.validin || results.abuseipdb || results.urlscan || results.circl || results.kaspersky || results.triage || results.hybridAnalysis || results.virustotal || results.phishtank;
      if (!hasNonOtx && results.otx && results.otx.pulses === 0 && !results.otx.validation) verdict = "Unknown";

      // Final verdict normalization — catch any non-standard strings
      const vUp = verdict.toUpperCase();
      if (vUp.includes("MALICIOUS") && verdict !== "Malicious") verdict = "Malicious";
      else if (vUp.includes("SUSPICIOUS") && verdict !== "Suspicious") verdict = "Suspicious";

      const hasData = Object.keys(results).length > 0;
      if (hasData) results._verdict = verdict;
      setEnrichCache((c) => ({ ...c, [key]: { loading: false, data: hasData ? results : null, error: !hasData } }));

      // ---- Hash dedup: MD5/SHA1 → SHA256 consolidation ----
      // GATED: consolidation only fires when the canonical SHA256 is ALREADY
      // present in the IOC list. If not, the MD5/SHA1 stays as-is with its
      // enrichment — the user can manually convert via the header button.
      // Sibling weak hash removal ALSO fires only if canonical is in list.
      if (results._canonicalSHA256 && ["MD5","SHA1"].includes(cat)) {
        const canonical = results._canonicalSHA256;
        const otherCat = cat === "MD5" ? "SHA1" : "MD5";
        const otherHash = cat === "MD5" ? results._siblingSHA1 : results._siblingMD5;
        // Only proceed if SHA256 already exists in the IOC list
        const currentSHA256s = ((iocData || {}).SHA256 || []).map(v => v.toLowerCase());
        const canonicalInList = currentSHA256s.includes(canonical);
        if (canonicalInList) {
          setIocData((prev) => {
            if (!prev) return prev;
            const next = { ...prev };
            // Remove the enriched hash (SHA256 already in list — no need to add)
            if (next[cat]) {
              const removed = next[cat].filter(v => v.toLowerCase() === value.toLowerCase());
              next[cat] = next[cat].filter(v => v.toLowerCase() !== value.toLowerCase());
              if (!next[cat].length) delete next[cat];
              if (removed.length) {
                setMergedHashes(m => {
                  const entry = m[canonical] || { removed: [], sources: [] };
                  if (entry.removed.some(r => r.cat === cat && r.value.toLowerCase() === value.toLowerCase())) return m;
                  return { ...m, [canonical]: { removed: [...entry.removed, { cat, value, manual: false }], sources: [...new Set([...entry.sources, cat])] } };
                });
                setBlastNodes(s => new Set([...s, value]));
                setTimeout(() => setBlastNodes(s => { const n = new Set(s); n.delete(value); return n; }), 950);
                fireDedupToast(cat, value, canonical);
              }
            }
            // Also remove sibling weak hash if it's in the list
            if (otherHash && next[otherCat]) {
              const siblingFound = next[otherCat].some(v => v.toLowerCase() === otherHash);
              if (siblingFound) {
                next[otherCat] = next[otherCat].filter(v => v.toLowerCase() !== otherHash);
                if (!next[otherCat].length) delete next[otherCat];
                setMergedHashes(m => {
                  const entry = m[canonical] || { removed: [], sources: [] };
                  if (entry.removed.some(r => r.cat === otherCat && r.value.toLowerCase() === otherHash)) return m;
                  return { ...m, [canonical]: { removed: [...entry.removed, { cat: otherCat, value: otherHash, manual: false }], sources: [...new Set([...entry.sources, otherCat])] } };
                });
                setBlastNodes(s => new Set([...s, otherHash]));
                setTimeout(() => setBlastNodes(s => { const n = new Set(s); n.delete(otherHash); return n; }), 950);
                fireDedupToast(otherCat, otherHash, canonical);
              }
            }
            return next;
          });
          // Auto-trigger SHA256 enrichment after consolidation
          setTimeout(() => {
            setEnrichCache((c) => { const n = { ...c }; delete n[`SHA256::${canonical}`]; return n; });
            enrichIOC("SHA256", canonical);
          }, 2000);
        }
        // else: canonical SHA256 not in list — leave MD5/SHA1 as-is.
        // User can click "Consolidate as SHA256 IOC" on card header to manually convert.
      }

      // ---- SHA256 enrichment: remove any MD5/SHA1 siblings still in the IOC list ----
      // When SHA256 is enriched directly, enrichment engines return the file's
      // MD5 and SHA1 — check if those exist as IOCs and consolidate them.
      if (cat === "SHA256" && (results._siblingMD5 || results._siblingSHA1)) {
        setIocData((prev) => {
          if (!prev) return prev;
          const next = { ...prev };
          [["MD5", results._siblingMD5], ["SHA1", results._siblingSHA1]].forEach(([weakCat, weakHash]) => {
            if (!weakHash || !next[weakCat]) return;
            const found = next[weakCat].find(v => v.toLowerCase() === weakHash);
            if (!found) return;
            next[weakCat] = next[weakCat].filter(v => v.toLowerCase() !== weakHash);
            if (!next[weakCat].length) delete next[weakCat];
            setMergedHashes(m => {
              const sha = value.toLowerCase();
              const entry = m[sha] || { removed: [], sources: [] };
              if (entry.removed.some(r => r.cat === weakCat && r.value.toLowerCase() === weakHash)) return m;
              return { ...m, [sha]: { removed: [...entry.removed, { cat: weakCat, value: found }], sources: [...new Set([...entry.sources, weakCat])] } };
            });
            setBlastNodes(s => new Set([...s, found]));
            setTimeout(() => setBlastNodes(s => { const n = new Set(s); n.delete(found); return n; }), 950);
            fireDedupToast(weakCat, found, value);
          });
          return next;
        });
      }
      // Logging is now handled server-side in the Worker's /enrich route —
      // no client-side log call needed, nothing suspicious in DevTools.
    } catch (e) {
      console.warn("Enrich overall failed:", e.message);
      setEnrichCache((c) => ({ ...c, [key]: { loading: false, data: null, error: true } }));
    }
  };

  // VT link builder (opens VirusTotal page for the IOC — no API key needed)
  const vtLink = (cat, value) => {
    const v = encodeURIComponent(value);
    if (["MD5","SHA1","SHA256","SHA512"].includes(cat)) return `https://www.virustotal.com/gui/file/${v}`;
    if (cat === "IPV4" || cat === "IPV6") return `https://www.virustotal.com/gui/ip-address/${v}`;
    if (cat === "DOMAIN") return `https://www.virustotal.com/gui/domain/${v}`;
    if (cat === "URL") {
      // VT's URL id is base64 of the FULL url including scheme — this app
      // stores/displays URLs without one, so it has to be added back before
      // encoding or the lookup silently resolves to a different VT record.
      const full = /^https?:\/\//i.test(value) ? value : `https://${value}`;
      return `https://www.virustotal.com/gui/url/${btoa(full).replace(/=/g, "")}`;
    }
    return null;
  };
  const [sourceUrl, setSourceUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [rawArticle, setRawArticle] = useState("");
  const [articleClean, setArticleClean] = useState("");           // nav-stripped body for AI summary
  const [defangMap, setDefangMap] = useState({});
  const [defangAll, setDefangAll] = useState(false);
  const [prependHttps, setPrependHttps] = useState(false); // URL card only: prepend https:// for View/Copy
  const [copied, setCopied] = useState("");
  const [editingKey, setEditingKey] = useState(null);
  const [editValue, setEditValue] = useState("");
  const [movingKey, setMovingKey] = useState(null); // "cat::value" being moved
  const [addedPivots, setAddedPivots] = useState(new Set());       // "targetCat::targetValue" → added
  const [dismissedPivots, setDismissedPivots] = useState(new Set()); // dismissed pivot suggestions
  const [regOpen, setRegOpen] = useState({}); // "cat::value" → Registration section expanded
  const [enrichAllDone, setEnrichAllDone] = useState({});
  // Hash dedup: { sha256: { removed: [{cat, value}], sources: Set } }
  const [mergedHashes, setMergedHashes] = useState({});
  const [showMerged, setShowMerged] = useState(false);
  // Graph arc animation: { fromId, toId, startTime } triggers the collapse arc
  const [blastNodes, setBlastNodes] = useState(new Set()); // IOC values with active blast animation
  const [hashCollapseAnims, setHashCollapseAnims] = useState([]);
  // Simple, always-visible toast for hash consolidation events.
  // { id, fromCat, fromValue, toValue } — displayed as centered floating card for 3s
  const [dedupToasts, setDedupToasts] = useState([]);
  const fireDedupToast = (fromCat, fromValue, toValue) => {
    const id = `${fromValue}-${Date.now()}`;
    setDedupToasts(t => [...t, { id, fromCat, fromValue, toValue }]);
    setTimeout(() => setDedupToasts(t => t.filter(x => x.id !== id)), 3000);
  };
  // Manual consolidation: user clicked "Consolidate as SHA256 IOC" on MD5/SHA1 card.
  // For each resolvable weak hash, add the canonical SHA256 to the IOC list,
  // remove the weak hash, log to mergedHashes with manual:true flag so the
  // consolidation summary can distinguish auto-dedup vs manual conversion.
  const manualConsolidateToSHA256 = (cat, values) => {
    setIocData(prev => {
      if (!prev) return prev;
      const next = { ...prev };
      values.forEach((value, idx) => {
        const k = `${cat}::${String(value).toLowerCase()}`;
        const canonical = enrichCache[k]?.data?._canonicalSHA256;
        if (!canonical) return;
        // Add SHA256 if not already there
        const sha256List = (next.SHA256 || []).map(v => v.toLowerCase());
        if (!sha256List.includes(canonical)) {
          next.SHA256 = [...(next.SHA256 || []), canonical];
        }
        // Remove the weak hash
        if (next[cat]) {
          next[cat] = next[cat].filter(v => v.toLowerCase() !== value.toLowerCase());
          if (!next[cat].length) delete next[cat];
        }
        // Track with manual flag
        setMergedHashes(m => {
          const entry = m[canonical] || { removed: [], sources: [] };
          if (entry.removed.some(r => r.cat === cat && r.value.toLowerCase() === value.toLowerCase())) return m;
          return { ...m, [canonical]: { removed: [...entry.removed, { cat, value, manual: true }], sources: [...new Set([...entry.sources, cat])] } };
        });
        setBlastNodes(s => new Set([...s, value]));
        setTimeout(() => setBlastNodes(s => { const n = new Set(s); n.delete(value); return n; }), 950);
        fireDedupToast(cat, value, canonical);
        // Auto-trigger enrichment of the new SHA256 — staggered so a multi-hash
        // consolidation doesn't fire a burst of simultaneous enrichments. Clear
        // any stray cache entry first so it can't block the fresh enrichment.
        setTimeout(() => {
          setEnrichCache((c) => { const n = { ...c }; delete n[`SHA256::${canonical}`]; return n; });
          enrichIOC("SHA256", canonical);
        }, 1500 + idx * 1500);
      });
      return next;
    });
  };
  // "Convert to SHA256" — resolves MD5/SHA1 to their canonical SHA256 using
  // only the three cheap preflight lookups (Tri.age hash search, Kaspersky
  // hash, Hybrid Analysis search/hash), same engines and same first-match-wins
  // order as the auto-preflight inside enrichIOC. Deliberately does NOT run
  // the full multi-engine enrichment cascade and does NOT auto-trigger
  // enrichIOC afterward — this is a quick hash-conversion, not a threat report.
  // Processed sequentially (one hash at a time) to stay gentle on rate limits.
  const [converting, setConverting] = useState({}); // { "cat::value": true } while a conversion is in flight
  const convertToSHA256Preflight = async (cat, values) => {
    const triageAlgo = { MD5: "md5", SHA1: "sha1" }[cat];
    for (const value of values) {
      const convKey = `${cat}::${value}`;
      setConverting((p) => ({ ...p, [convKey]: true }));
      try {
        let canonical = enrichCache[convKey]?.data?._canonicalSHA256 || null;
        const post = (body) => workerFetch(`${WORKER_BASE}/enrich`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ value, cat, session_id: SESSION_ID, ...body }),
        }).then((r) => (r.ok ? r.json() : null)).catch(() => null);

        if (!canonical) {
          const tj = await post({ api: "triage", otx_type: triageAlgo });
          if (tj?.found) canonical = (tj.sha256 || tj.SHA256 || "").toLowerCase() || null;
        }
        if (!canonical) {
          const kj = await post({ api: "kaspersky", kaspersky_type: "hash" });
          if (kj?.Zone) {
            const gi = kj.FileGeneralInfo || {};
            canonical = (gi.SHA256 || gi.Sha256 || kj.SHA256 || "").toLowerCase() || null;
          }
        }
        if (!canonical) {
          const hj = await post({ api: "hybrid_analysis", ha_type: "hash" });
          if (Array.isArray(hj) && hj.length) {
            const best = hj.find((r) => r?.sha256) || hj[0];
            canonical = best?.sha256 ? String(best.sha256).toLowerCase() : null;
          }
        }
        if (!canonical) continue; // none of the 3 engines had this hash — leave as-is

        setIocData((prev) => {
          if (!prev) return prev;
          const next = { ...prev };
          const sha256List = (next.SHA256 || []).map((v) => v.toLowerCase());
          if (!sha256List.includes(canonical)) next.SHA256 = [...(next.SHA256 || []), canonical];
          if (next[cat]) {
            next[cat] = next[cat].filter((v) => v.toLowerCase() !== value.toLowerCase());
            if (!next[cat].length) delete next[cat];
          }
          return next;
        });
        setMergedHashes((m) => {
          const entry = m[canonical] || { removed: [], sources: [] };
          if (entry.removed.some((r) => r.cat === cat && r.value.toLowerCase() === value.toLowerCase())) return m;
          return { ...m, [canonical]: { removed: [...entry.removed, { cat, value, manual: true }], sources: [...new Set([...entry.sources, cat])] } };
        });
        setBlastNodes((s) => new Set([...s, value]));
        setTimeout(() => setBlastNodes((s) => { const n = new Set(s); n.delete(value); return n; }), 950);
        fireDedupToast(cat, value, canonical);
      } finally {
        setConverting((p) => { const n = { ...p }; delete n[convKey]; return n; });
      }
    }
  };
  const [customAddCat, setCustomAddCat] = useState(null);           // category currently showing add input
  const [customAddValue, setCustomAddValue] = useState("");
  const [condensed, setCondensed] = useState(false);
  const [graphView, setGraphView] = useState(true);
  const [hoveredActionRow, setHoveredActionRow] = useState(null);
  const [parseFlash, setParseFlash] = useState(null); // "paste"|"raw" — brief glow on click // eKey whose action button is hovered
  const [pdnsExpanded, setPdnsExpanded] = useState({});   // { "cat::ioc": bool } show all raw obs
  const [pivotsExpanded, setPivotsExpanded] = useState({}); // { "cat::ioc::group": bool } show every pivot, not just the latest 4
  const [pdnsRowOpen, setPdnsRowOpen] = useState({});     // { "cat::ioc::target": bool } per-IP expand
  const [expiringTokens, setExpiringTokens] = useState([]);
  const [tokenBannerDismissed, setTokenBannerDismissed] = useState(false);
  const [cardCondensed, setCardCondensed] = useState({});        // { cat: true } per-card collapse
  // ---- Card removal confirmation state ----
  const [confirmRemoveCat, setConfirmRemoveCat] = useState(null); // cat name showing inline confirm
  // ---- Report Builder state ----
  const [reportOpen, setReportOpen] = useState(false);
  const [reportTemplate, setReportTemplate] = useState("full"); // exec | technical | mitre | hunting | full
  const [reportAnalyst, setReportAnalyst] = useState(() => localStorage.getItem("ie_analyst") || "");
  const [reportOrg, setReportOrg] = useState(() => localStorage.getItem("ie_org") || "");
  const [reportTLP, setReportTLP] = useState("AMBER"); // WHITE|GREEN|AMBER|RED
  const [reportWatermark, setReportWatermark] = useState("");
  const [reportRefNum, setReportRefNum] = useState("");
  const [reportVariant, setReportVariant] = useState("dark"); // dark | light
  // Section ordering + toggles — reorderable via arrows
  const [reportSections, setReportSections] = useState([
    { id: "cover",       name: "Cover Page",           enabled: true },
    { id: "exec",        name: "Executive Summary",    enabled: true },
    { id: "decision",    name: "Decision Board",       enabled: true },
    { id: "technical",   name: "Technical IOC Report", enabled: true },
    { id: "intel",       name: "Indicator Intelligence", enabled: true },
    { id: "graph",       name: "Shared-Pivot Graph",   enabled: true },
    { id: "mitre",       name: "MITRE ATT&CK Mapping", enabled: true },
    { id: "hunting",     name: "Hunting Playbook",     enabled: true },
    { id: "consolidation", name: "Hash Consolidation", enabled: true },
    { id: "glossary",    name: "Glossary",             enabled: true },
  ]);
  // IOC types to include (global filter)
  const [reportIocTypes, setReportIocTypes] = useState({}); // { CAT: true }
  // Query languages to include in Hunting Playbook
  const [reportQueryLangs, setReportQueryLangs] = useState({ kql: true, spl: true, aql: true, cql: true, sigma: true });
  // Right-panel tab: metadata | sections | content
  const [reportTab, setReportTab] = useState("metadata");
  const reportPreviewRef = useRef(null);
  // Holds a section id the user asked to jump to while the preview iframe is
  // mid-reload (srcDoc reassignment reloads the iframe asynchronously) —
  // consumed by handleReportPreviewLoad once the new document is ready.
  const reportScrollPendingRef = useRef(null);
  // Scroll the live preview iframe to a given report section. Tries immediately
  // (covers the common case where the preview content hasn't changed) and also
  // arms the pending ref so a reload in flight (e.g. from a template switch)
  // re-applies the scroll once the fresh document finishes loading.
  const scrollToReportSection = (id) => {
    reportScrollPendingRef.current = id;
    try {
      const doc = reportPreviewRef.current?.contentWindow?.document;
      const el = doc?.getElementById(`section-${id}`);
      if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch { /* cross-doc access can throw during a mid-reload */ }
  };
  const handleReportPreviewLoad = () => {
    const id = reportScrollPendingRef.current;
    if (!id) return;
    reportScrollPendingRef.current = null;
    try {
      const doc = reportPreviewRef.current?.contentWindow?.document;
      const el = doc?.getElementById(`section-${id}`);
      if (el) el.scrollIntoView({ behavior: "auto", block: "start" });
    } catch { /* ignore */ }
  };
  // First section each preset should scroll the preview to, so picking a
  // template also jumps you to the section it's built around.
  const TEMPLATE_FOCUS_SECTION = { full: "cover", exec: "exec", technical: "technical", mitre: "mitre", hunting: "hunting" };
  // Auto-initialize IOC-type filter — moved below entries definition to avoid TDZ error
  // Apply template preset: reset section toggles per template selection
  const applyTemplate = (t) => {
    setReportTemplate(t);
    setReportSections(prev => prev.map(s => {
      if (t === "full") return { ...s, enabled: true };
      if (t === "exec") return { ...s, enabled: ["cover", "exec", "glossary"].includes(s.id) };
      if (t === "technical") return { ...s, enabled: ["cover", "technical", "intel", "consolidation", "glossary"].includes(s.id) };
      if (t === "mitre") return { ...s, enabled: ["cover", "mitre", "glossary"].includes(s.id) };
      if (t === "hunting") return { ...s, enabled: ["cover", "hunting", "glossary"].includes(s.id) };
      return s;
    }));
    scrollToReportSection(TEMPLATE_FOCUS_SECTION[t] || "cover");
  };
  const moveSection = (idx, dir) => {
    setReportSections(prev => {
      const next = [...prev];
      const swap = idx + dir;
      if (swap < 0 || swap >= next.length) return prev;
      [next[idx], next[swap]] = [next[swap], next[idx]];
      return next;
    });
  };
  const toggleSection = (id) => {
    setReportSections(prev => prev.map(s => s.id === id ? { ...s, enabled: !s.enabled } : s));
  };
  const toggleReportIocType = (cat) => {
    setReportIocTypes(prev => ({ ...prev, [cat]: !prev[cat] }));
  };
  const toggleReportQueryLang = (lang) => {
    setReportQueryLangs(prev => ({ ...prev, [lang]: !prev[lang] }));
  };
  const [rowOverride, setRowOverride] = useState({});            // { "cat::value": bool } per-IOC override
  const [dragging, setDragging] = useState(null);               // { cat, value }
  const [dragOverCat, setDragOverCat] = useState(null);
  const copyTimer = useRef(null);

  // Edit an IOC value inline — replaces the old value in iocData
  const editIoc = (cat, oldValue, newValue) => {
    const trimmed = newValue.trim();
    if (!trimmed || trimmed === oldValue) { setEditingKey(null); return; }
    setIocData((prev) => {
      if (!prev?.[cat]) return prev;
      const next = { ...prev, [cat]: prev[cat].map((v) => v === oldValue ? trimmed : v) };
      return next;
    });
    // Update originData key if it exists
    setOriginData((prev) => {
      if (!prev?.[cat]?.[oldValue]) return prev;
      const next = { ...prev, [cat]: { ...prev[cat] } };
      next[cat][trimmed] = next[cat][oldValue];
      delete next[cat][oldValue];
      return next;
    });
    setEditingKey(null);
  };


  const displayData = iocData;

  const entries = useMemo(
    () => (displayData ? Object.entries(displayData).sort((a, b) => catRank(a[0]) - catRank(b[0])) : []),
    [displayData]
  );
  const total = useMemo(() => entries.reduce((s, [, v]) => s + v.length, 0), [entries]);

  // ── Indicator filters (Verdict / ASN / Country / Family / Flagged by) ──
  const [iocFilter, setIocFilter] = useState({});
  // Side menu: null = All boxes; a category = show only that box, at full length.
  const [focusCatRaw, setFocusCat] = useState(null);
  const focusCat = focusCatRaw && entries.some(([c]) => c === focusCatRaw) ? focusCatRaw : null;
  const iocLayoutRef = useRef(null);
  const focusType = (cat) => {
    setFocusCat(cat);
    const el = iocLayoutRef.current;
    if (el && el.getBoundingClientRect().top < 0) el.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  const facetIndex = useMemo(() => {
    const m = new Map();
    entries.forEach(([cat, arr]) => arr.forEach((v) => m.set(`${cat}::${v}`, iocFacets(cat, enrichCache[`${cat}::${v}`]?.data))));
    return m;
  }, [entries, enrichCache]);
  const filterOptions = useMemo(() => {
    const o = {};
    FILTER_DIMS.forEach((dim) => { o[dim.key] = new Map(); });
    facetIndex.forEach((f) => FILTER_DIMS.forEach((dim) => {
      const vals = f[dim.key].length ? f[dim.key] : (dim.none ? [{ k: "__none", l: dim.none }] : []);
      vals.forEach((x) => { const e = o[dim.key].get(x.k) || { k: x.k, l: x.l, n: 0 }; e.n += 1; o[dim.key].set(x.k, e); });
    }));
    const out = {};
    FILTER_DIMS.forEach((dim) => {
      const list = [...o[dim.key].values()];
      out[dim.key] = dim.key === "verdict"
        ? list.sort((a, b) => FILTER_VERDICT_ORDER.indexOf(a.k) - FILTER_VERDICT_ORDER.indexOf(b.k))
        : list.sort((a, b) => (a.k === "__none") - (b.k === "__none") || b.n - a.n || a.l.localeCompare(b.l));
    });
    return out;
  }, [facetIndex]);
  const filterActive = useMemo(() => Object.values(iocFilter).some((sel) => sel && Object.keys(sel).length), [iocFilter]);
  const viewEntries = useMemo(() => (filterActive
    ? entries.map(([cat, arr]) => [cat, arr.filter((v) => facetPass(facetIndex.get(`${cat}::${v}`) || iocFacets(cat, null), iocFilter))])
    : entries), [entries, facetIndex, iocFilter, filterActive]);
  const viewMap = useMemo(() => new Map(viewEntries), [viewEntries]);
  const viewTotal = useMemo(() => viewEntries.reduce((s, [, v]) => s + v.length, 0), [viewEntries]);
  const anyEnrichedCase = useMemo(() => (filterOptions.verdict || []).some((o) => o.k !== "Not enriched"), [filterOptions]);

  // Auto-initialize report IOC-type filter when entries change (default: all enabled)
  useEffect(() => {
    setReportIocTypes(prev => {
      const next = { ...prev };
      entries.forEach(([cat]) => { if (next[cat] === undefined) next[cat] = true; });
      return next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entries.length]);

  // Registry details visible under the current scraped filter — hunt queries
  // regenerate from exactly these, so toggling off garbage rebuilds the query
  const visibleRegDetails = useMemo(() => {
    if (!registryDetails.length || !displayData?.REGISTRY) return [];
    const vis = new Set(displayData.REGISTRY);
    const seen = new Set();
    return registryDetails.filter((d) => {
      const c = canonicalReg(d);
      if (!vis.has(c) || seen.has(c)) return false;
      seen.add(c);
      return true;
    });
  }, [registryDetails, displayData]);

  const huntReadySet = useMemo(
    () => new Set(registryDetails.filter((d) => d.valueName || (d.data !== undefined && d.data !== null && d.data !== "")).map((d) => canonicalReg(d))),
    [registryDetails]
  );

  const proc = (arr, cat) => {
    let out = arr;
    // prependHttps applied first (before defang) so defang correctly converts hxxps://
    if (prependHttps && cat === "URL") out = out.map((v) => /^https?:\/\//i.test(v) ? v : `https://${v}`);
    if (defangAll || defangMap[cat]) out = out.map(defang);
    return out;
  };
  const toggleDefang = (cat) => setDefangMap((m) => ({ ...m, [cat]: !m[cat] }));

  // Drag-and-drop IOC between categories
  const handleDragStart = (cat, value) => {
    setDragging({ cat, value });
  };
  const handleDragEnd = () => {
    setDragging(null);
    setDragOverCat(null);
  };
  const handleDropOnCat = (targetCat) => {
    if (!dragging || dragging.cat === targetCat) { handleDragEnd(); return; }
    // Remove from source
    removeIoc(dragging.cat, dragging.value);
    // Add to target
    addPivotIOC(targetCat, dragging.value, `Moved from ${dragging.cat}`);
    handleDragEnd();
  };

  // Discard a bogus IOC. Copy formats, CSV/XLSX exports and hunt queries all
  // derive from iocData, so removal propagates everywhere automatically.
  const removeIoc = (cat, value) => {
    setIocData((prev) => {
      if (!prev?.[cat]) return prev;
      const arr = prev[cat].filter((v) => v !== value);
      const next = { ...prev };
      if (arr.length) next[cat] = arr;
      else delete next[cat];
      return next;
    });
    if (cat === "REGISTRY") {
      setRegistryDetails((prev) => prev.filter((d) => canonicalReg(d) !== value));
    }
  };

  // Move an IOC from one category to another (e.g. misclassified domain → FILE_NAME)
  const moveIoc = (fromCat, value, toCat) => {
    if (fromCat === toCat) return;
    setIocData((prev) => {
      const next = { ...prev };
      // Remove from source
      if (next[fromCat]) {
        const arr = next[fromCat].filter((v) => v !== value);
        if (arr.length) next[fromCat] = arr; else delete next[fromCat];
      }
      // Add to target (create category if needed)
      next[toCat] = [...new Set([...(next[toCat] || []), value])];
      return next;
    });
    setMovingKey(null);
  };

  // All valid IOC categories for the move-to dropdown
  const ALL_IOC_CATS = ["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512","EMAIL","CVE","MITRE_ATTACK","FILE_NAME","FILE_PATH","REGISTRY","SCHEDULED_TASK","SERVICE","COMMAND_LINE","MAC_ADDRESS","BTC","ETH","XMR","YARA"];

  // Add a pivot IOC from enrichment (urlscan serving IP, file hashes, etc.)
  // The IOC gets a [pivot] tag in originData for display differentiation.
  const addPivotIOC = (cat, value, source) => {
    let normValue = String(value).trim().replace(/\/+$/, "");
    if (cat === "URL" || cat === "DOMAIN") {
      normValue = normValue.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    }
    if (!normValue) return;
    const pivotKey = `${cat}::${normValue}`;
    setIocData((prev) => {
      const existing = prev?.[cat] || [];
      const existingNorm = existing.map((v) => {
        let n = String(v).trim().replace(/\/+$/, "");
        if (cat === "URL" || cat === "DOMAIN") n = n.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
        return n.toLowerCase();
      });
      if (existingNorm.includes(normValue.toLowerCase())) return prev;
      const next = { ...prev, [cat]: [...existing, normValue] };
      const ordered = {};
      ORDER.forEach((k) => { if (next[k]?.length) ordered[k] = next[k]; });
      Object.keys(next).forEach((k) => { if (!ordered[k] && next[k]?.length) ordered[k] = next[k]; });
      return ordered;
    });
    setOriginData((prev) => {
      const next = { ...prev };
      if (!next[cat]) next[cat] = {};
      next[cat][normValue] = `pivot:${source}`;
      return next;
    });
    setAddedPivots((prev) => new Set([...prev, pivotKey]));
    setEnrichAllDone((prev) => { const n = { ...prev }; delete n[cat]; return n; });
  };

  const removePivotIOC = (cat, value) => {
    let normValue = String(value).trim().replace(/\/+$/, "");
    if (cat === "URL" || cat === "DOMAIN") normValue = normValue.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    const pivotKey = `${cat}::${normValue}`;
    removeIoc(cat, normValue);
    setAddedPivots((prev) => { const n = new Set(prev); n.delete(pivotKey); return n; });
  };

  const dismissPivot = (key) => {
    setDismissedPivots((prev) => new Set([...prev, key]));
  };

  const isPivotAdded = (cat, value) => {
    let n = String(value).trim().replace(/\/+$/, "");
    if (cat === "URL" || cat === "DOMAIN") n = n.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    return addedPivots.has(`${cat}::${n}`);
  };


  const flash = (key) => {
    setCopied(key);
    clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => setCopied(""), 1300);
  };
  const copyText = async (text, key) => {
    try { await navigator.clipboard.writeText(text); flash(key); }
    catch {
      const ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); flash(key); } catch { /* ignore */ }
      document.body.removeChild(ta);
    }
  };

  const resetResults = () => {
    setError(""); setIocData(null); setOriginData(null); setRegistryDetails([]);
    setMeta(null); setAiSummary(null); setAiState("idle"); setAiOpen(false);
    setAiScanState("idle"); setAiScanCounts(null); setAiScanError("");
    setRetryCount(0); setCooldown(0); setRawArticle(""); setArticleClean(""); setDefangAll(false);
    setReferences([]); setMergedHashes({}); setShowMerged(false);
    setArticleSources([]); setShowAddArticle(false); setShowAddCustom(false); setAddArticleUrl(""); setAddCustomText("");
  };

  // Merges newly-parsed IOC data into the existing result set instead of
  // replacing it — used by "Add Another Article" and "Add Custom IOCs" so
  // scanning a second source doesn't wipe out the first. Only genuinely NEW
  // values get tagged with sourceLabel for provenance; a value already
  // present keeps whatever origin it already had.
  const mergeIntoResults = (newData, newOrigin, sourceLabel, newDetails = []) => {
    const { data: wd, refs: wr } = applyWhitelistAndRefs(newData || {});
    const normKey = (cat, v) => {
      let n = String(v).trim().replace(/\/+$/, "");
      if (cat === "URL" || cat === "DOMAIN") n = n.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
      return n.toLowerCase();
    };
    setIocData((prev) => {
      const merged = { ...(prev || {}) };
      Object.entries(wd).forEach(([cat, arr]) => {
        const existing = merged[cat] || [];
        const existingNorm = new Set(existing.map((v) => normKey(cat, v)));
        const additions = arr.filter((v) => !existingNorm.has(normKey(cat, v)));
        if (additions.length) merged[cat] = [...existing, ...additions];
      });
      const ordered = {};
      ORDER.forEach((k) => { if (merged[k]?.length) ordered[k] = merged[k]; });
      Object.keys(merged).forEach((k) => { if (!ordered[k] && merged[k]?.length) ordered[k] = merged[k]; });
      return ordered;
    });
    setOriginData((prev) => {
      const next = { ...(prev || {}) };
      Object.entries(newOrigin || {}).forEach(([cat, valMap]) => {
        if (!next[cat]) next[cat] = {};
        Object.keys(valMap).forEach((v) => { if (next[cat][v] === undefined) next[cat][v] = sourceLabel; });
      });
      return next;
    });
    if (wr?.length) setReferences((prev) => [...(prev || []), ...wr]);
    if (newDetails?.length) setRegistryDetails((prev) => [...(prev || []), ...newDetails]);
  };

  const goHome = () => {
    resetResults();
    setMode("url");
    setUrl("");
    setJsonText("");
    setRawText("");
    setReportOpen(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  // ---- URL mode: API call AND page fetch in parallel ----
  // API is authoritative for its supported categories; the local engine only
  // contributes the types the API can't return (registry+values, file paths,
  // sha512, ssdeep, asn, mac, btc/xmr/eth). If the API fails, the engine runs in
  // full as a fallback.
  // overrideUrl lets callers (e.g. the Threat Wire) trigger a fetch with an
  // explicit URL instead of relying on `url` state, which would otherwise be
  // stale if read in the same tick as a just-fired setUrl(). Guarded with a
  // strict string check so this can never accidentally receive a DOM event
  // object from a bare `onClick={runFetch}` handler.
  // opts.merge: true when called from "Add Another Article" — skips the
  // reset, merges the new source's IOCs into the existing set instead of
  // replacing them, and never touches the primary URL input or the
  // AI-summary article text (which always stays pinned to the first source).
  const runFetch = async (overrideUrl, opts = {}) => {
    const merge = !!opts.merge;
    if (merge) setAddArticleLoading(true);
    else resetResults();
    setLoading(true);
    // Auto-prepend https:// if scheme missing
    let fetchUrl = (typeof overrideUrl === "string" ? overrideUrl : url).trim();
    if (fetchUrl && !/^https?:\/\//i.test(fetchUrl)) {
      fetchUrl = "https://" + fetchUrl;
      if (!merge) setUrl(fetchUrl);
    }

    const apiP = workerFetch(`${WORKER_BASE}/parse`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: fetchUrl, session_id: SESSION_ID }),
    })
      .then((r) => { if (!r.ok) throw new Error(`API HTTP ${r.status}`); return r.json(); });

    const pageP = workerFetch(`${WORKER_BASE}/fetch?url=${encodeURIComponent(fetchUrl)}&session_id=${encodeURIComponent(SESSION_ID)}`)
      .then((r) => { if (!r.ok) throw new Error(`page HTTP ${r.status}`); return r.text(); });

    const [aRes, pRes] = await Promise.allSettled([apiP, pageP]);

    const apiJson = aRes.status === "fulfilled" ? aRes.value : null;
    const apiData = apiJson ? (() => { const d = parseIocs(apiJson); return Object.keys(d).length ? d : null; })() : null;
    const apiMeta = apiJson && apiJson.meta && typeof apiJson.meta === "object" ? apiJson.meta : null;

    // Local engine over the fetched page text
    let engFull = null, engDetails = [], articleText = "", articleBody = "";
    if (pRes.status === "fulfilled" && pRes.value && pRes.value.length >= 50) {
      // Detect PDF binary content
      const isPDF = pRes.value.trimStart().startsWith("%PDF") || /\.pdf(\?|#|$)/i.test(fetchUrl);
      if (isPDF) {
        // Refetch as binary (raw=1 = untouched bytes from the Worker) and extract
        // text via pdf.js — proper PDF parsing decompresses FlateDecode streams to
        // reveal the actual command lines, registry keys, and other artifacts
        // that ASCII scraping cannot see.
        let pdfText = null;
        try {
          const binRes = await workerFetch(`${WORKER_BASE}/fetch?url=${encodeURIComponent(fetchUrl)}&raw=1&session_id=${encodeURIComponent(SESSION_ID)}`);
          if (binRes.ok) {
            const buf = await binRes.arrayBuffer();
            pdfText = await extractPdfText(buf);
          }
        } catch (e) { console.warn("PDF binary fetch failed:", e.message || e); }

        if (pdfText && pdfText.length > 200) {
          // Clean up: rejoin base64-fragmented tokens, normalize whitespace
          let clean = pdfText.replace(/[ \t]+/g, " ");
          clean = clean.replace(/([A-Za-z0-9+/=_-])\s*\n\s*([A-Za-z0-9+/=_-])/g, "$1$2");
          clean = clean.replace(/\s+/g, " ").trim();
          articleText = clean;
          articleBody = clean;
          // With proper PDF text (not garbage), the local engine can run safely
          const ex = extractIocs(articleText);
          engFull = ex.data;
          engDetails = ex.registryDetails;
        } else {
          // pdf.js failed — fall back to ASCII extraction for at least the AI Summary
          const printable = pRes.value.replace(/[^\x20-\x7E\n\r\t]/g, " ");
          let clean = printable.replace(/[ \t]+/g, " ");
          clean = clean.replace(/([A-Za-z0-9+/=_-])\s*\n\s*([A-Za-z0-9+/=_-])/g, "$1$2");
          clean = clean.replace(/\s+/g, " ").trim();
          articleText = clean;
          articleBody = clean;
          // Skip local engine — ASCII fallback produces garbage FILE_PATHs
        }
      } else {
        articleText = htmlToText(pRes.value);
        articleBody = extractArticleBody(pRes.value);
        if (articleBody.length < 800) articleBody = articleText;
        const ex = extractIocs(articleText);
        engFull = ex.data;
        engDetails = ex.registryDetails;
      }
    }

    if (!apiData && (!engFull || !Object.keys(filterScraped(engFull, fetchUrl)).length)) {
      // ---- Retry cascade: re-fetch with anti-scraping bypass headers ----
      // Some sites (gov, enterprise WAFs) block the initial fetch. Retry with
      // realistic browser headers + Referer. Auto-detect PDF vs HTML and parse.
      try {
        const retryRes = await workerFetch(`${WORKER_BASE}/fetch?url=${encodeURIComponent(fetchUrl)}&retry=1&session_id=${encodeURIComponent(SESSION_ID)}`);
        if (retryRes.ok) {
          const ct = (retryRes.headers.get("Content-Type") || "").toLowerCase();
          const isPdfRetry = ct.includes("pdf") || /\.pdf(\?|#|$)/i.test(fetchUrl);

          if (isPdfRetry) {
            // Retry as binary for PDF
            const binRetry = await workerFetch(`${WORKER_BASE}/fetch?url=${encodeURIComponent(fetchUrl)}&raw=1&retry=1&session_id=${encodeURIComponent(SESSION_ID)}`);
            if (binRetry.ok) {
              const buf = await binRetry.arrayBuffer();
              const pdfText = await extractPdfText(buf);
              if (pdfText && pdfText.length > 200) {
                let clean = pdfText.replace(/[ \t]+/g, " ");
                clean = clean.replace(/([A-Za-z0-9+/=_-])\s*\n\s*([A-Za-z0-9+/=_-])/g, "$1$2");
                clean = clean.replace(/\s+/g, " ").trim();
                articleText = clean;
                articleBody = clean;
                const ex = extractIocs(articleText);
                engFull = ex.data;
                engDetails = ex.registryDetails;
              }
            }
          } else {
            const retryHtml = await retryRes.text();
            if (retryHtml && retryHtml.length >= 50) {
              articleText = htmlToText(retryHtml);
              articleBody = extractArticleBody(retryHtml);
              if (articleBody.length < 800) articleBody = articleText;
              const ex = extractIocs(articleText);
              engFull = ex.data;
              engDetails = ex.registryDetails;
            }
          }
        }
      } catch (e) { console.warn("Retry fetch failed:", e.message || e); }

      // If retry also failed, show error with Upload File tab guidance
      if (!apiData && (!engFull || !Object.keys(filterScraped(engFull, url)).length)) {
        const why = [
          aRes.status === "rejected" ? (aRes.reason?.message || "API call failed") : "no API IOCs",
          pRes.status === "rejected" ? (pRes.reason?.message || "page fetch failed") : "no page IOCs",
        ].join("; ");
        setError(`Could not fetch this URL (${why}). The site may use anti-scraping protection or require JavaScript. Download the page manually (Save As → PDF/HTML) and use the Upload File tab.`);
        if (!merge) setMode("upload");
        setLoading(false);
        if (merge) setAddArticleLoading(false);
        return;
      }
    }

    let data, origin, usedDetails = [];
    if (apiData) {
      // Keep only the engine categories the API can't produce
      const engExtra = {};
      if (engFull) {
        Object.entries(engFull).forEach(([cat, arr]) => {
          if (!API_SUPPORTED_CATS.has(cat) && arr.length) engExtra[cat] = arr;
        });
      }
      if (Object.keys(engExtra).length) {
        ({ data, origin } = mergeIocs(apiData, engExtra));
        usedDetails = engExtra.REGISTRY ? engDetails : [];
      } else {
        data = apiData;
        origin = {};
        Object.entries(data).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "api"; }); });
      }
    } else {
      // API failed → full local extraction fallback
      data = filterScraped(engFull, url);
      origin = {};
      Object.entries(data).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "eng"; }); });
      usedDetails = engDetails;
    }

    if (merge) {
      // Additional article — merge in, tag new IOCs by article number, and
      // never touch the primary source's meta/article text (AI summary/
      // report always refer to the first article regardless of how many
      // more get added on top). articleSources.length is captured from this
      // call's own closure, stable for the whole async function.
      const label = `Article ${articleSources.length + 1}`;
      const tagged = {};
      Object.entries(origin).forEach(([c, valMap]) => {
        tagged[c] = {};
        Object.keys(valMap).forEach((v) => { tagged[c][v] = `article:${label}`; });
      });
      mergeIntoResults(data, tagged, `article:${label}`, usedDetails);
      setArticleSources((prev) => [...prev, { label, url: fetchUrl }]);
      setAddArticleLoading(false);
      setShowAddArticle(false);
      setAddArticleUrl("");
      setLoading(false);
      return;
    }

    setRegistryDetails(usedDetails);
    { const { data: wd, refs: wr } = applyWhitelistAndRefs(data); setIocData(wd); setReferences(wr); }
    setOriginData(origin);
    setMeta(apiMeta);
    setSourceUrl(fetchUrl);
    if (articleText) setRawArticle(articleText);
    if (articleBody) setArticleClean(articleBody);
    setArticleSources([{ label: "Article 1", url: fetchUrl }]);
    setLoading(false);
    const _iocCount = Object.values(data || {}).reduce((s, arr) => s + (Array.isArray(arr) ? arr.length : 0), 0);
  };

  // Triggered by the Threat Wire — jumps to the Fetch URL tab, mirrors the
  // clicked article's link into the input box for visibility, and runs the
  // fetch with that link passed explicitly (see runFetch's overrideUrl).
  const huntArticle = (link) => {
    if (typeof link !== "string" || !link) return;
    setMode("url");
    setUrl(link);
    runFetch(link);
  };

  // ---- On-demand AI summary: fires only when the user opens the dropdown,
  // preserving free-tier API calls. Retry is rate-limited below.
  const summarizeNow = () => {
    const text = articleClean || rawArticle;
    if (!text || text.trim().length < 300) { setAiState("error"); return; }
    setAiState("loading");
    workerFetch(`${WORKER_BASE}/summarize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, title: meta?.title || "" }),
    })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((j) => {
        if (j && typeof j.headline === "string" && typeof j.summary === "string") {
          setAiSummary({
            headline: j.headline,
            executive_summary: typeof j.executive_summary === "string" ? j.executive_summary : "",
            summary: j.summary,
            recommendations: Array.isArray(j.recommendations) ? j.recommendations : [],
          });
          setAiState("done");
        } else {
          throw new Error("bad payload");
        }
      })
      .catch(() => setAiState("error"));
  };

  const toggleAiPanel = () => {
    const opening = !aiOpen;
    setAiOpen(opening);
    if (opening && aiState === "idle") summarizeNow();
  };

  // Report Builder shouldn't look incomplete just because the analyst never
  // expanded the AI Summary panel — generate one silently the first time the
  // report is opened, same on-demand cost model, just a different trigger.
  useEffect(() => {
    if (reportOpen && aiState === "idle" && (articleClean || rawArticle)) summarizeNow();
  }, [reportOpen]);

  // Retry limiter: first 3 retries are free; from the 3rd press onward each
  // press starts a cooldown of 20s + 5s per extra press (20, 25, 30, …).
  const retryAi = () => {
    if (cooldown > 0 || aiState === "loading") return;
    const n = retryCount + 1;
    setRetryCount(n);
    if (n >= 3) setCooldown(20 + 5 * (n - 3));
    summarizeNow();
  };

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = setTimeout(() => setCooldown((c) => (c > 0 ? c - 1 : 0)), 1000);
    return () => clearTimeout(t);
  }, [cooldown]);

  // Token expiry check — runs once on mount. Populates the top banner
  // when any tracked API key is within 30 days of expiring.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const r = await workerFetch(`${WORKER_BASE}/token-status`);
        if (!r.ok) return;
        const j = await r.json();
        if (cancelled || !Array.isArray(j?.tokens)) return;
        const expiring = j.tokens.filter((t) => typeof t.daysLeft === "number" && t.daysLeft <= 30);
        setExpiringTokens(expiring);
      } catch { /* endpoint not deployed yet — silent */ }
    })();
    return () => { cancelled = true; };
  }, []);

  const runPaste = () => {
    resetResults();
    try {
      const parsed = parseIocs(JSON.parse(jsonText));
      if (!Object.keys(parsed).length) throw new Error("No IOC arrays found in the pasted JSON.");
      let details = [];
      if (parsed.REGISTRY) {
        const seen = new Set();
        const canon = [];
        parsed.REGISTRY.forEach((s) => {
          const d = parseCanonicalReg(s);
          const c = canonicalReg(d);
          if (!seen.has(c)) { seen.add(c); details.push(d); canon.push(c); }
        });
        parsed.REGISTRY = canon;
      }
      const origin = {};
      Object.entries(parsed).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "api"; }); });
      { const { data: wd, refs: wr } = applyWhitelistAndRefs(parsed); setIocData(wd); setReferences(wr); } setOriginData(origin); setRegistryDetails(details);
      setSourceUrl("(pasted JSON)");
    } catch (e) { setError(`Could not parse JSON: ${e.message}`); }
  };

  const runRaw = () => {
    resetResults();
    const ex = extractIocs(rawText);
    if (!Object.keys(ex.data).length) {
      setError("No recognizable IOCs found. Handles markdown reports, defanged & messy text — IPs, domains, URLs, emails, hashes, ssdeep, CVEs, MITRE IDs, ASNs, BTC/XMR/ETH, MACs, registry keys (with values), file names & file paths.");
      return;
    }
    const origin = {};
    Object.entries(ex.data).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "eng"; }); });
    { const { data: wd, refs: wr } = applyWhitelistAndRefs(ex.data); setIocData(wd); setReferences(wr); } setOriginData(origin); setRegistryDetails(ex.registryDetails);
    setSourceUrl("(raw paste)");
  };

  // "Add Custom IOCs" — same local extraction engine as Paste IOCs, but
  // merges into the existing result set instead of replacing it. Runs even
  // when there are no results yet, so it doubles as a quick-start option.
  const addCustomIocs = () => {
    const ex = extractIocs(addCustomText);
    if (!Object.keys(ex.data).length) {
      setError("No recognizable IOCs found in the pasted text.");
      return;
    }
    const origin = {};
    Object.entries(ex.data).forEach(([c, arr]) => { origin[c] = {}; arr.forEach((v) => { origin[c][v] = "custom"; }); });
    mergeIntoResults(ex.data, origin, "custom", ex.registryDetails);
    if (!sourceUrl) setSourceUrl("(custom IOCs)");
    setAddCustomText("");
    setShowAddCustom(false);
    setError("");
  };


  // Enrichment row builder — extracts structured data from enrichCache for export
  const enrichRow = (cat, value) => {
    const e = enrichCache[`${cat}::${value}`]?.data;
    if (!e) return {};
    const cs = e.malwarebazaar?.codeSign;
    const isHash = ["MD5","SHA1","SHA256","SHA512"].includes(cat);
    return {
      verdict:           e._verdict || "",
      // ThreatFox
      tf_malware:        e.threatfox?.malware || "",
      tf_threat:         e.threatfox?.threat || "",
      tf_confidence:     e.threatfox?.confidence != null ? `${e.threatfox.confidence}%` : "",
      tf_tags:           e.threatfox?.tags || "",
      // URLhaus
      urlhaus:           e.urlhaus ? `${e.urlhaus.status || ""}${e.urlhaus.threat ? ` · ${e.urlhaus.threat}` : ""}` : "",
      // MalwareBazaar
      mb_family:         e.malwarebazaar?.family || "",
      mb_detections:     e.malwarebazaar?.detections || "",
      mb_fileName:       e.malwarebazaar?.fileName || "",
      mb_fileType:       e.malwarebazaar?.fileType || "",
      mb_signer:         cs ? [cs.subject && `Subject: ${cs.subject}`, cs.issuer && `Issuer: ${cs.issuer}`, cs.algorithm].filter(Boolean).join(" | ") : "",
      // OTX
      otx_pulses:        e.otx?.pulses ?? "",
      otx_tags:          e.otx?.tags || "",
      otx_validation:    e.otx?.validation || "",
      // AbuseIPDB
      abuse_score:       e.abuseipdb?.score != null ? `${e.abuseipdb.score}%` : "",
      abuse_reports:     e.abuseipdb?.reports ?? "",
      abuse_categories:  e.abuseipdb?.categories || "",
      abuse_last:        e.abuseipdb?.lastReported || "",
      // GEO / ASN
      country:           e.whoisASN?.country || e.otx?.country || "",
      city:              e.whoisASN?.city || "",
      asn:               e.whoisASN?.asn ? `${e.whoisASN.asn}${e.whoisASN.asnOrg ? ` ${e.whoisASN.asnOrg}` : ""}` : "",
      // URLScan
      urlscan_scans:     e.urlscan?.scans ?? "",
      urlscan_malicious: e.urlscan?.malicious ?? "",
      urlscan_title:     e.urlscan?.title || "",
      urlscan_server:    e.urlscan?.server || "",
      urlscan_tls:       e.urlscan?.tlsIssuer ? `${e.urlscan.tlsIssuer}${e.urlscan.tlsAgeDays != null ? ` (${smartAge(e.urlscan.tlsAgeDays)} old)` : ""}` : "",
      urlscan_brands:    e.urlscan?.brands?.join(", ") || "",
      // Shodan
      shodan_ports:      e.shodan?.ports?.join(", ") || "",
      shodan_cves:       e.shodan?.vulns?.join(", ") || "",
      shodan_tags:       e.shodan?.tags?.join(", ") || "",
      shodan_cpes:       e.shodan?.cpes?.join(", ") || "",
      // Kaspersky
      kaspersky:         e.kaspersky ? [
        `${e.kaspersky.zone?.charAt(0).toUpperCase() + e.kaspersky.zone?.slice(1)} Zone`,
        e.kaspersky.country || null,
        e.kaspersky.fileStatus || null,
        e.kaspersky.detections || null,
        e.kaspersky.categories || null,
        e.kaspersky.hits != null ? `${e.kaspersky.hits} hits` : null,
      ].filter(Boolean).join(" · ") : "",
      // CIRCL
      circl:             e.circl ? [
        e.circl.legit ? "Known Legitimate" : "CIRCL Known",
        e.circl.trust != null ? `Trust ${e.circl.trust}/100` : null,
        e.circl.parentTotal != null ? `Found in ${e.circl.parentTotal} packages` : null,
        e.circl.fileName || null,
        e.circl.productName || null,
        e.circl.packageVersion || null,
        e.circl.maintainer || null,
        e.circl.os || null,
        e.circl.mimetype || null,
        e.circl.source || null,
      ].filter(Boolean).join(" · ") : "",
      // Tri.age
      triage_score:      e.triage?.score ?? "",
      triage_family:     e.triage?.families?.join(", ") || "",
      triage_tags:       e.triage?.tags?.join(", ") || "",
      triage_c2:         e.triage?.c2Urls?.join(", ") || "",
      triage_url:        e.triage?.triageUrl || "",
      // Hybrid Analysis
      ha_verdict:        e.hybridAnalysis?.verdict || "",
      ha_score:          e.hybridAnalysis?.threatScore != null ? `${e.hybridAnalysis.threatScore}/100` : "",
      ha_family:         e.hybridAnalysis?.family || e.hybridAnalysis?.families || "",
      ha_av:             e.hybridAnalysis?.avDetect ? `${e.hybridAnalysis.avDetect}%` : "",
      ha_tags:           e.hybridAnalysis?.tags || "",
      ha_mitre:          e.hybridAnalysis?.mitreAttacks?.join(", ") || "",
      ha_url:            e.hybridAnalysis?.reportUrl || "",
      ha_downloaded:     e.hybridAnalysis?.submitContext?.join(" | ") || "",
      // Domain registration
      domain_age:        e.domainReg?.ageDays != null ? smartAge(e.domainReg.ageDays) : "",
      domain_registered: e.domainReg?.date || "",
      domain_status:     e.domainReg?.status || "",
      domain_registrar:  e.domainContacts?.registrar?.name || "",
      domain_registrant: (() => { const r = e.domainContacts?.contacts?.find((c) => c.role === "registrant"); return r ? [r.org || r.name, r.email, r.phone, r.address].filter(Boolean).join(" | ") : (e.domainContacts?.proxy ? `Privacy-protected (${e.domainContacts.proxy})` : ""); })(),
      domain_abuse:      (() => { const a = e.domainContacts?.contacts?.find((c) => c.role === "abuse"); return a ? [a.email, a.phone].filter(Boolean).join(" | ") : ""; })(),
      domain_nameservers: e.domainContacts?.nameservers?.join(", ") || "",
      // Network & Ownership (IPs) and attribution context
      asn_type:          e.whoisASN?.asnType || "",
      network_route:     e.whoisASN?.route || e.sansIsc?.network || "",
      ip_abuse_contact:  [e.whoisASN?.abuse?.email || e.sansIsc?.abuseContact, e.whoisASN?.abuse?.phone].filter(Boolean).join(" | "),
      threat_actors:     (e.otx?.related?.adversaries || []).join(", "),
      malware_family:    deriveFamilyConsensus(e).map((f) => f.name).join(", "),
      // SANS ISC / DShield
      sansisc_attacks:   e.sansIsc?.attacks ?? "",
      sansisc_feeds:     e.sansIsc?.threatFeeds?.join(", ") || "",
      // CVE — CISA KEV / EPSS / NVD
      cisa_kev:          e.cisaKev ? (e.cisaKev.listed ? `Actively Exploited${e.cisaKev.dateAdded ? ` (added ${e.cisaKev.dateAdded})` : ""}` : "Not listed") : "",
      epss_score:        e.epss?.score != null ? `${e.epss.score}%` : "",
      nvd_cvss:          e.nvd?.cvss != null ? `${e.nvd.cvss}${e.nvd.severity ? ` (${e.nvd.severity})` : ""}` : "",
      nvd_description:   e.nvd?.description || "",
      // Timeline
      first_seen:        e._timeline?.firstSeen || "",
      last_seen:         e._timeline?.lastSeen || "",
    };
  };

  const ENRICH_HEADERS = [
    "Verdict",
    // ThreatFox
    "ThreatFox Malware","ThreatFox Threat","ThreatFox Confidence","ThreatFox Tags",
    // URLhaus
    "URLhaus",
    // MalwareBazaar
    "MB Family","MB Detections","MB FileName","MB FileType","MB Signer",
    // OTX
    "OTX Pulses","OTX Tags","OTX Validation",
    // AbuseIPDB
    "AbuseIPDB Score","AbuseIPDB Reports","AbuseIPDB Categories","AbuseIPDB Last Reported",
    // GEO / ASN
    "Country","City","ASN",
    // URLScan
    "URLScan Scans","URLScan Malicious","URLScan Title","URLScan Server","URLScan TLS","URLScan Brands",
    // Shodan
    "Shodan Ports","Shodan CVEs","Shodan Tags","Shodan CPEs",
    // Kaspersky
    "Kaspersky",
    // CIRCL
    "CIRCL",
    // Tri.age
    "Triage Score","Triage Family","Triage Tags","Triage C2","Triage URL",
    // Hybrid Analysis
    "HA Verdict","HA Score","HA Family","HA AV","HA Tags","HA MITRE","HA URL","HA Downloaded From",
    // Domain
    "Domain Age","Domain Registered","Domain Status",
    "Domain Registrar","Domain Registrant","Domain Abuse Contact","Domain Nameservers",
    "ASN Type","Network Route","IP Abuse Contact","Threat Actors (OTX)","Malware Family (consensus)",
    // SANS ISC / DShield
    "SANS ISC Attacks","SANS ISC Threat Feeds",
    // CVE — CISA KEV / EPSS / NVD
    "CISA KEV","EPSS Score","NVD CVSS","NVD Description",
    // Timeline
    "First Seen","Last Seen",
  ];

  const enrichVals = (r) => ENRICH_HEADERS.map((h) => {
    const keyMap = {
      "Verdict": r.verdict,
      "ThreatFox Malware": r.tf_malware, "ThreatFox Threat": r.tf_threat,
      "ThreatFox Confidence": r.tf_confidence, "ThreatFox Tags": r.tf_tags,
      "URLhaus": r.urlhaus,
      "MB Family": r.mb_family, "MB Detections": r.mb_detections,
      "MB FileName": r.mb_fileName, "MB FileType": r.mb_fileType, "MB Signer": r.mb_signer,
      "OTX Pulses": r.otx_pulses, "OTX Tags": r.otx_tags, "OTX Validation": r.otx_validation,
      "AbuseIPDB Score": r.abuse_score, "AbuseIPDB Reports": r.abuse_reports,
      "AbuseIPDB Categories": r.abuse_categories, "AbuseIPDB Last Reported": r.abuse_last,
      "Country": r.country, "City": r.city, "ASN": r.asn,
      "URLScan Scans": r.urlscan_scans, "URLScan Malicious": r.urlscan_malicious,
      "URLScan Title": r.urlscan_title, "URLScan Server": r.urlscan_server,
      "URLScan TLS": r.urlscan_tls, "URLScan Brands": r.urlscan_brands,
      "Shodan Ports": r.shodan_ports, "Shodan CVEs": r.shodan_cves,
      "Shodan Tags": r.shodan_tags, "Shodan CPEs": r.shodan_cpes,
      "Kaspersky": r.kaspersky, "CIRCL": r.circl,
      "Triage Score": r.triage_score, "Triage Family": r.triage_family,
      "Triage Tags": r.triage_tags, "Triage C2": r.triage_c2, "Triage URL": r.triage_url,
      "HA Verdict": r.ha_verdict, "HA Score": r.ha_score, "HA Family": r.ha_family,
      "HA AV": r.ha_av, "HA Tags": r.ha_tags, "HA MITRE": r.ha_mitre, "HA URL": r.ha_url, "HA Downloaded From": r.ha_downloaded,
      "Domain Age": r.domain_age, "Domain Registered": r.domain_registered,
      "Domain Status": r.domain_status,
      "Domain Registrar": r.domain_registrar, "Domain Registrant": r.domain_registrant,
      "Domain Abuse Contact": r.domain_abuse, "Domain Nameservers": r.domain_nameservers,
      "ASN Type": r.asn_type, "Network Route": r.network_route, "IP Abuse Contact": r.ip_abuse_contact,
      "Threat Actors (OTX)": r.threat_actors, "Malware Family (consensus)": r.malware_family,
      "SANS ISC Attacks": r.sansisc_attacks, "SANS ISC Threat Feeds": r.sansisc_feeds,
      "CISA KEV": r.cisa_kev, "EPSS Score": r.epss_score,
      "NVD CVSS": r.nvd_cvss, "NVD Description": r.nvd_description,
      "First Seen": r.first_seen, "Last Seen": r.last_seen,
    };
    return keyMap[h] ?? "";
  });

  const exportAllCSV = () => {
    const rows = [["Type", "IOC", ...ENRICH_HEADERS]];
    viewEntries.forEach(([cat, arr]) => {
      const shown = proc(arr, cat);
      arr.forEach((orig, i) => rows.push([cat, shown[i], ...enrichVals(enrichRow(cat, orig))]));
    });
    downloadBlob(new Blob([toCSV(rows)], { type: "text/csv;charset=utf-8" }), "all_iocs.csv");
  };
  const exportAllXLSX = () => {
    const all = [["Type", "IOC", ...ENRICH_HEADERS]];
    viewEntries.forEach(([cat, arr]) => {
      const shown = proc(arr, cat);
      arr.forEach((orig, i) => all.push([cat, shown[i], ...enrichVals(enrichRow(cat, orig))]));
    });
    const sheets = [{ name: "All_IOCs", rows: all }];
    viewEntries.forEach(([cat, arr]) => {
      const shown = proc(arr, cat);
      sheets.push({ name: cat, rows: [["IOC", ...ENRICH_HEADERS], ...arr.map((orig, i) => [shown[i], ...enrichVals(enrichRow(cat, orig))])] });
    });
    downloadBlob(buildWorkbook(sheets), "all_iocs.xlsx");
  };
  // ============================================================
  // Report Builder — HTML / Markdown / Print-to-PDF
  // Presets: Full, Executive, Technical IOC, MITRE ATT&CK, Hunting Playbook
  // v98: section reordering, IOC/query filters, CQL, glossary, graph SVG,
  //      dark/light variant, expanded enrichment labels
  // v99: click-to-scroll section navigation, print respects dark/light variant
  // v100: Sigma hunt-query format; CVE enrichment (CISA KEV/EPSS/NVD); SANS ISC/DShield for IPV4/IPV6
  // v101: analytics moved fully server-side (session_id piggybacked on existing /fetch,/parse,/enrich
  //       requests; removed the one client-initiated /log call) — see worker.js for the dashboard side
  // ============================================================
  const genReportId = () => {
    const d = new Date();
    const yy = String(d.getFullYear()).slice(-2);
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    const rand = Math.floor(Math.random() * 9000 + 1000);
    return `IE-${yy}${mm}${dd}-${rand}`;
  };
  const [reportId] = useState(() => genReportId());
  const [reportGeneratedAt] = useState(() => new Date());

  // Aggregate report data from current on-screen state (respects IOC-type filter)
  const buildReportData = () => {
    const rid = reportRefNum || reportId;
    const generatedAt = reportGeneratedAt;
    const verdictCounts = { Malicious: 0, Suspicious: 0, Whitelisted: 0, Unknown: 0 };
    const typeCounts = {};
    // technique id -> Set of sources ("Source report" = parsed from the article/IOC list)
    const techSrc = new Map();
    const techHint = new Map(); // id -> name carried by the parsed value ("T1204:User Execution")
    const addTech = (raw, src) => {
      const text = String(raw || "").trim();
      const m = text.toUpperCase().match(/\bT\d{4}(?:\.\d{3})?\b/);
      if (!m) return;
      const k = m[0];
      if (!techSrc.has(k)) techSrc.set(k, new Set());
      techSrc.get(k).add(src);
      const colon = text.indexOf(":");
      if (colon > -1 && !techHint.has(k)) {
        const h = text.slice(colon + 1).trim();
        if (h && !/^n\/?a$/i.test(h) && !isAttackId(h)) techHint.set(k, h.slice(0, 80));
      }
    };
    const allFamilies = new Set();
    const c2Nodes = new Set();
    const contactedHosts = new Set();
    // The report follows the indicator filters (verdict / ASN / country / …) set in
    // the app, then the report's own IOC-type toggles.
    const filteredEntries = viewEntries.filter(([cat]) => reportIocTypes[cat] !== false);
    // Decision Board — the same lanes the app shows, over the report's indicators.
    const board = Object.fromEntries(BOARD_ORDER.map((k) => [k, []]));
    filteredEntries.forEach(([cat, arr]) => {
      if (!BOARD_CATS.has(cat)) return;
      arr.forEach((v) => {
        const d = enrichCache[`${cat}::${v}`]?.data;
        if (!d || d._transferredTo) return;
        const x = assessIoc(cat, v, d);
        board[x.lane].push(x);
      });
    });
    BOARD_ORDER.forEach((k) => board[k].sort((a, b) => b.score - a.score));

    filteredEntries.forEach(([cat, arr]) => {
      typeCounts[cat] = arr.length;
      // ATT&CK IDs parsed from the source material are techniques the report is about —
      // they must light up the matrix, not only the ones a sandbox happened to report.
      if (cat === "MITRE_ATTACK") arr.forEach((v) => addTech(v, "Source report"));
      arr.forEach((v) => {
        const d = enrichCache[`${cat}::${v}`]?.data;
        if (!d) { verdictCounts.Unknown++; return; }
        const vd = d._verdict || "Unknown";
        if (verdictCounts[vd] != null) verdictCounts[vd]++;
        else verdictCounts.Unknown++;
        (d.triage?.tags || []).forEach(t => { if (String(t).startsWith("attack.")) addTech(String(t).replace("attack.", ""), "Tri.age"); });
        // Same merged consensus the card shows (one entry per family, however many engines name it).
        deriveFamilyConsensus(d).forEach(f => allFamilies.add(f.name));
        // ATT&CK IDs reported by Hybrid Analysis and Tri.age (deduped across both).
        mergeAttack(d).forEach(t => t.sources.forEach(src => addTech(t.id, src)));
        if (d.threatfox?.port && ["IPV4", "IPV6"].includes(cat)) c2Nodes.add(`${v}:${d.threatfox.port}`);
        (d.hybridAnalysis?.compromised || []).forEach(h => c2Nodes.add(h));
        (d.triage?.c2Urls || []).forEach(c => c2Nodes.add(c));
        (d.hybridAnalysis?.hosts || []).forEach(h => contactedHosts.add(h));
        (d.hybridAnalysis?.domains || []).forEach(h => contactedHosts.add(h));
      });
    });
    return {
      reportId: rid,
      generatedAt,
      analyst: reportAnalyst || "—",
      org: reportOrg || "—",
      tlp: reportTLP,
      watermark: reportWatermark,
      sourceUrl: sourceUrl || null,
      articleHeadline: aiSummary?.headline || null,
      execSummary: aiSummary?.executive_summary || null,
      techSummary: aiSummary?.summary || null,
      recommendations: aiSummary?.recommendations || [],
      aiSummaryPending: aiState === "loading" && !aiSummary,
      totalIOCs: filteredEntries.reduce((s, [, arr]) => s + arr.length, 0),
      typeCounts,
      verdictCounts,
      techniques: [...techSrc.keys()].sort((a, b) => a.localeCompare(b, "en", { numeric: true })),
      techniqueSources: Object.fromEntries([...techSrc].map(([k, v]) => [k, [...v]])),
      techniqueHints: Object.fromEntries(techHint),
      families: [...allFamilies].sort(),
      c2Nodes: [...c2Nodes],
      contactedHosts: [...contactedHosts],
      entries: filteredEntries,
      enrichCache,
      mergedHashes,
      board,
      boardTotal: BOARD_ORDER.reduce((n, k) => n + board[k].length, 0),
      filterNote: filterActive ? `Filtered view: ${viewTotal} of ${total} indicators match the filters applied in Intel Extractor.` : null,
    };
  };

  // MITRE ATT&CK tactic → technique mapping (subset — most common)
  const MITRE_TACTICS = [
    { id: "TA0001", name: "Initial Access", techniques: ["T1078","T1133","T1189","T1190","T1195","T1199","T1200","T1566"] },
    { id: "TA0002", name: "Execution", techniques: ["T1053","T1059","T1072","T1106","T1129","T1203","T1204","T1559","T1569","T1610"] },
    { id: "TA0003", name: "Persistence", techniques: ["T1053","T1078","T1098","T1136","T1176","T1197","T1505","T1543","T1546","T1547"] },
    { id: "TA0004", name: "Privilege Escalation", techniques: ["T1053","T1055","T1068","T1078","T1134","T1484","T1543","T1546","T1547","T1548"] },
    { id: "TA0005", name: "Defense Evasion", techniques: ["T1027","T1036","T1055","T1070","T1078","T1112","T1140","T1197","T1218","T1553","T1562"] },
    { id: "TA0006", name: "Credential Access", techniques: ["T1003","T1040","T1056","T1110","T1187","T1212","T1552","T1555","T1556","T1558"] },
    { id: "TA0007", name: "Discovery", techniques: ["T1007","T1010","T1012","T1016","T1018","T1033","T1046","T1049","T1057","T1082","T1083","T1087"] },
    { id: "TA0008", name: "Lateral Movement", techniques: ["T1021","T1091","T1210","T1534","T1550","T1563","T1570"] },
    { id: "TA0009", name: "Collection", techniques: ["T1005","T1039","T1056","T1074","T1113","T1114","T1115","T1119","T1213","T1560"] },
    { id: "TA0011", name: "Command and Control", techniques: ["T1071","T1090","T1092","T1095","T1102","T1104","T1105","T1132","T1568","T1571","T1572","T1573"] },
    { id: "TA0010", name: "Exfiltration", techniques: ["T1011","T1020","T1029","T1030","T1041","T1048","T1052","T1567"] },
    { id: "TA0040", name: "Impact", techniques: ["T1485","T1486","T1489","T1490","T1491","T1495","T1496","T1498","T1499","T1529","T1561"] },
  ];

  const inlineLogoSVG = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2 L3 5 L3 11 C3 16.5 6.5 20.7 12 22 C17.5 20.7 21 16.5 21 11 L21 5 Z" stroke="#00e5ff" stroke-width="1.5" fill="rgba(0,229,255,0.08)"/><path d="M9 12 L11 14 L15 10" stroke="#00ff9c" stroke-width="1.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

  const escapeHtml = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Expanded enrichment labels — human-readable instead of compressed
  const kaspZoneLabel = (z) => {
    const zl = String(z || "").toLowerCase();
    if (zl === "red") return "Kaspersky: Red (Malicious)";
    if (zl === "yellow") return "Kaspersky: Yellow (Suspicious)";
    if (zl === "green") return "Kaspersky: Green (Clean)";
    if (zl === "grey" || zl === "gray") return "Kaspersky: Grey (Unknown)";
    return `Kaspersky: ${zl}`;
  };
  const buildSourcesLabel = (d) => {
    const parts = [];
    if (d?.cisaKev?.listed) parts.push(`CISA KEV: Actively Exploited${d.cisaKev.dateAdded ? ` (added ${d.cisaKev.dateAdded})` : ""}`);
    if (d?.epss?.score != null) parts.push(`EPSS: ${d.epss.score}% (30-day exploitation probability)`);
    if (d?.nvd?.cvss != null) parts.push(`NVD: CVSS ${d.nvd.cvss}${d.nvd.severity ? ` ${d.nvd.severity}` : ""}`);
    if (d?.spamhaus?.netblock) parts.push(`Spamhaus DROP: inside ${d.spamhaus.netblock.cidr}`);
    else if (d?.spamhaus?.asn) parts.push(`Spamhaus ASN-DROP: ${d.spamhaus.asn.asn}`);
    if (d?.threatfox?.malware) parts.push(`ThreatFox: ${d.threatfox.malware}${d.threatfox.port ? ` (C2 port ${d.threatfox.port})` : ""}`);
    if (d?.urlhaus?.status) parts.push(`URLhaus: ${d.urlhaus.status}${d.urlhaus.threat ? ` (${String(d.urlhaus.threat).replace(/_/g, " ")})` : ""}`);
    if (d?.malwarebazaar?.family) parts.push(`MalwareBazaar: ${d.malwarebazaar.family}`);
    const vst = d?.virustotal?.detectionStats;
    if (vst) {
      const flagged = vst.malicious + vst.suspicious;
      const total = flagged + vst.harmless + vst.undetected;
      if (total > 0) parts.push(`VirusTotal: ${flagged}/${total} engines flagged`);
    }
    if (d?.kaspersky?.zone) parts.push(kaspZoneLabel(d.kaspersky.zone));
    if (d?.abuseipdb?.score != null) parts.push(`AbuseIPDB: ${d.abuseipdb.score}% confidence${d.abuseipdb.reports ? `, ${d.abuseipdb.reports} reports` : ""}`);
    if (d?.sansIsc?.attacks) parts.push(`SANS ISC: ${d.sansIsc.attacks} attack${d.sansIsc.attacks !== 1 ? "s" : ""} reported`);
    if (d?.otx?.pulses) parts.push(`OTX: ${d.otx.pulses} pulse${d.otx.pulses !== 1 ? "s" : ""}`);
    if (d?.phishtank?.verified && d?.phishtank?.valid) parts.push("PhishTank: verified phishing");
    if (d?.hybridAnalysis?.verdict) {
      const parts2 = [`Hybrid Analysis: ${d.hybridAnalysis.verdict}`];
      if (d.hybridAnalysis.threatScore != null) parts2.push(`score ${d.hybridAnalysis.threatScore}/100`);
      if (d.hybridAnalysis.family) parts2.push(`family: ${d.hybridAnalysis.family}`);
      parts.push(parts2.join(", "));
    }
    if (d?.triage?.families?.[0]) parts.push(`Tri.age: ${d.triage.families[0]}${d.triage.score != null ? ` (score ${d.triage.score}/10)` : ""}`);
    if (d?.urlscan?.overallMalicious) parts.push(`urlscan: malicious verdict`);
    return parts.slice(0, 5).join(" · ") || "—";
  };

  // Radial SVG rendering of shared-pivot (bridge) nodes.
  // Only shows nodes where 2+ primary IOCs connect through them.
  const buildSharedPivotSVG = (data) => {
    // Same model as the on-screen ThreatGraph (every pivot source — passive DNS,
    // urlscan, VirusTotal, Hybrid Analysis, Tri.age, … — not a hand-copied subset).
    const iocObj = {};
    data.entries.forEach(([cat, arr]) => { iocObj[cat] = arr; });
    const gm = buildGraphModel(iocObj, data.enrichCache);
    const gById = new Map(gm.nodes.map(n => [n.id, n]));
    const nbrs = new Map(); // nodeId -> Set(primary node ids it connects to)
    const link = (x, y) => { if (!nbrs.has(x)) nbrs.set(x, new Set()); nbrs.get(x).add(y); };
    gm.edges.forEach(e => {
      if (e.kind === "asn" || e.kind === "resolved_hist") return; // shared-ASN grouping / historical pDNS isn't a pivot
      const A = gById.get(e.a), B = gById.get(e.b);
      if (!A || !B) return;
      if (!A.derived) link(e.b, e.a);
      if (!B.derived) link(e.a, e.b);
    });
    const bridges = gm.nodes
      .filter(n => n.bridge)
      .map(n => ({
        key: n.id,
        pivotVal: (n.derived && /^[a-f0-9]{32,}$/i.test(n.id)) ? n.id : String(n.label || n.id),
        cat: n.cat,
        sources: [...(nbrs.get(n.id) || [])].map(id => gById.get(id)).filter(Boolean).map(p => ({ cat: p.cat, val: p.label, id: p.id })),
      }))
      .filter(b => b.sources.length >= 2);
    // Primary IOCs by lowercased value — the layout code below looks nodes up this way.
    const primaries = new Map();
    gm.nodes.filter(n => !n.derived).forEach(n => primaries.set(String(n.label || n.id).toLowerCase(), { cat: n.cat, val: n.label || n.id, id: n.label || n.id }));

    if (bridges.length === 0) return null;

    // Radial layout
    const W = 800, H = 600, cx = W / 2, cy = H / 2;
    const nBridges = bridges.length;
    const bridgeRingR = Math.min(120, 40 + nBridges * 12);
    // Collect all unique primaries touching any bridge
    const primarySet = new Set();
    bridges.forEach(b => b.sources.forEach(s => primarySet.add(String(s.val).toLowerCase())));
    const primariesArr = [...primarySet].map(id => primaries.get(id)).filter(Boolean);
    const nPrimaries = primariesArr.length;
    const primaryRingR = Math.max(230, bridgeRingR + 180);

    // Position bridges in inner ring, primaries in outer ring
    const bridgePos = new Map();
    bridges.forEach((b, i) => {
      const angle = (i / nBridges) * 2 * Math.PI - Math.PI / 2;
      bridgePos.set(b.key, { x: cx + Math.cos(angle) * bridgeRingR, y: cy + Math.sin(angle) * bridgeRingR, angle });
    });
    const primaryPos = new Map();
    primariesArr.forEach((p, i) => {
      const angle = (i / nPrimaries) * 2 * Math.PI - Math.PI / 2;
      primaryPos.set(String(p.val).toLowerCase(), { x: cx + Math.cos(angle) * primaryRingR, y: cy + Math.sin(angle) * primaryRingR, angle, cat: p.cat, val: p.val });
    });

    // Edges
    let edges = "";
    bridges.forEach(b => {
      const bp = bridgePos.get(b.key);
      b.sources.forEach(s => {
        const pp = primaryPos.get(String(s.val).toLowerCase());
        if (!pp) return;
        edges += `<line x1="${bp.x}" y1="${bp.y}" x2="${pp.x}" y2="${pp.y}" stroke="#ffb84d" stroke-width="1.5" stroke-opacity="0.5" />`;
      });
    });

    // Label placement — outside the node, oriented away from center
    const labelOffset = 12;
    const nodeR = 8;
    const bridgeNodeR = 10;
    // Truncate long values with ellipsis for readability
    const truncLabel = (v, max = 46) => v.length > max ? v.slice(0, max - 1) + "…" : v;

    // Bridge nodes (gold, larger)
    let bridgeNodes = "";
    bridges.forEach(b => {
      const bp = bridgePos.get(b.key);
      const labelX = bp.x + Math.cos(bp.angle) * (bridgeNodeR + labelOffset);
      const labelY = bp.y + Math.sin(bp.angle) * (bridgeNodeR + labelOffset);
      const anchor = Math.cos(bp.angle) > 0.1 ? "start" : Math.cos(bp.angle) < -0.1 ? "end" : "middle";
      bridgeNodes += `
        <circle cx="${bp.x}" cy="${bp.y}" r="${bridgeNodeR + 3}" fill="none" stroke="#ffb84d" stroke-opacity="0.35" stroke-width="1.5"/>
        <circle cx="${bp.x}" cy="${bp.y}" r="${bridgeNodeR}" fill="#ffb84d" stroke="#04111a" stroke-width="1.5"/>
        <text x="${labelX}" y="${labelY}" fill="#ffcf70" font-size="10" font-family="monospace" font-weight="600" text-anchor="${anchor}" dominant-baseline="middle">${escapeHtml(truncLabel(b.pivotVal))}</text>
        <text x="${labelX}" y="${labelY + 12}" fill="#7f95a3" font-size="8" font-family="monospace" text-anchor="${anchor}" dominant-baseline="middle">${b.cat} · ${b.sources.length} shared</text>
      `;
    });

    // Primary nodes (colored by cat)
    let primaryNodes = "";
    primariesArr.forEach(p => {
      const pp = primaryPos.get(String(p.val).toLowerCase());
      const cc = colorFor(p.cat);
      const labelX = pp.x + Math.cos(pp.angle) * (nodeR + labelOffset);
      const labelY = pp.y + Math.sin(pp.angle) * (nodeR + labelOffset);
      const anchor = Math.cos(pp.angle) > 0.1 ? "start" : Math.cos(pp.angle) < -0.1 ? "end" : "middle";
      primaryNodes += `
        <circle cx="${pp.x}" cy="${pp.y}" r="${nodeR}" fill="${cc}" stroke="#04111a" stroke-width="1.5"/>
        <text x="${labelX}" y="${labelY}" fill="${cc}" font-size="10" font-family="monospace" font-weight="600" text-anchor="${anchor}" dominant-baseline="middle">${escapeHtml(truncLabel(String(p.val)))}</text>
        <text x="${labelX}" y="${labelY + 12}" fill="#7f95a3" font-size="8" font-family="monospace" text-anchor="${anchor}" dominant-baseline="middle">${p.cat}</text>
      `;
    });

    return `
      <svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" style="width:100%;max-width:820px;height:auto;background:rgba(10,14,20,0.5);border:1px solid rgba(120,160,180,0.15);border-radius:10px;">
        ${edges}
        ${primaryNodes}
        ${bridgeNodes}
      </svg>
    `;
  };

  // Generate the full HTML report (styled, printable). variant: "dark" | "light"
  const generateReportHTML = (variant = "dark") => {
    const data = buildReportData();
    const enabledSections = reportSections.filter(s => s.enabled).map(s => s.id);
    const tlpColors = { WHITE: "#ffffff", GREEN: "#00ff9c", AMBER: "#ffb84d", RED: "#ff4d6d" };
    const tlpBgs = { WHITE: "rgba(255,255,255,0.1)", GREEN: "rgba(0,255,156,0.1)", AMBER: "rgba(255,184,77,0.1)", RED: "rgba(255,77,109,0.12)" };
    const tlpColor = tlpColors[data.tlp] || "#ffb84d";
    const tlpBg = tlpBgs[data.tlp] || "rgba(255,184,77,0.1)";
    const dateStr = data.generatedAt.toLocaleString("en-US", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });

    // Section generators
    const sec = {};

    sec.cover = `
      <section class="page cover">
        <div class="tlp-ribbon" style="background:${tlpBg};border-color:${tlpColor};color:${tlpColor};">TLP:${data.tlp}</div>
        <div class="cover-content">
          <div class="cover-badge">
            <span class="cover-badge-icon">${inlineLogoSVG}</span>
            <span class="cover-badge-label">INTEL EXTRACTOR</span>
          </div>
          <h1 class="cover-title">Threat Intelligence<br/>Report</h1>
          <div class="cover-subtitle">${escapeHtml(data.articleHeadline || "Enrichment Analysis")}</div>
          <div class="cover-stats">
            <div class="cover-stat"><div class="stat-num" style="color:#00ff9c;">${data.totalIOCs}</div><div class="stat-label">INDICATORS</div></div>
            <div class="cover-stat"><div class="stat-num" style="color:#00e5ff;">${data.entries.length}</div><div class="stat-label">TYPES</div></div>
            <div class="cover-stat"><div class="stat-num" style="color:#ff4d6d;">${data.verdictCounts.Malicious}</div><div class="stat-label">MALICIOUS</div></div>
            <div class="cover-stat"><div class="stat-num" style="color:#fbbf24;">${data.verdictCounts.Suspicious}</div><div class="stat-label">SUSPICIOUS</div></div>
          </div>
          <div class="cover-meta">
            <div class="meta-row"><span class="meta-label">Report ID</span><span class="meta-val">${escapeHtml(data.reportId)}</span></div>
            <div class="meta-row"><span class="meta-label">Prepared By</span><span class="meta-val">${escapeHtml(data.analyst)}</span></div>
            <div class="meta-row"><span class="meta-label">Organization</span><span class="meta-val">${escapeHtml(data.org)}</span></div>
            <div class="meta-row"><span class="meta-label">Generated</span><span class="meta-val">${dateStr}</span></div>
            ${data.sourceUrl ? `<div class="meta-row"><span class="meta-label">Source</span><span class="meta-val meta-source">${escapeHtml(data.sourceUrl)}</span></div>` : ""}
          </div>
        </div>
        <div class="cover-footer">
          <span>Generated with Intel Extractor · ${APP_VERSION}</span>
          <span>ioc.threatterminal.com</span>
        </div>
      </section>
    `;

    sec.exec = `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Executive Summary</div>
          <div class="section-badge">FOR LEADERSHIP</div>
        </div>
        ${data.articleHeadline ? `<div class="callout callout-primary"><div class="callout-label">THREAT HEADLINE</div><div class="callout-body">${escapeHtml(data.articleHeadline)}</div></div>` : ""}
        ${data.filterNote ? `<div class="prose"><p><em>${escapeHtml(data.filterNote)}</em></p></div>` : ""}
        ${data.execSummary ? `<div class="prose"><h3>Business Impact</h3><p>${escapeHtml(data.execSummary)}</p></div>` : ""}
        ${data.aiSummaryPending ? `<div class="prose"><p><em>Generating AI summary…</em></p></div>` : ""}
        <div class="verdict-grid">
          <div class="verdict-card verdict-mal">
            <div class="verdict-num">${data.verdictCounts.Malicious}</div>
            <div class="verdict-label">MALICIOUS</div>
            <div class="verdict-desc">Confirmed threats requiring immediate blocking</div>
          </div>
          <div class="verdict-card verdict-susp">
            <div class="verdict-num">${data.verdictCounts.Suspicious}</div>
            <div class="verdict-label">SUSPICIOUS</div>
            <div class="verdict-desc">Requires investigation and monitoring</div>
          </div>
          <div class="verdict-card verdict-clean">
            <div class="verdict-num">${data.verdictCounts.Whitelisted}</div>
            <div class="verdict-label">CLEAN</div>
            <div class="verdict-desc">Verified benign, false positive candidates</div>
          </div>
          <div class="verdict-card verdict-unk">
            <div class="verdict-num">${data.verdictCounts.Unknown}</div>
            <div class="verdict-label">UNKNOWN</div>
            <div class="verdict-desc">Insufficient telemetry, additional research advised</div>
          </div>
        </div>
        ${data.boardTotal ? `<div class="prose"><h3>Recommended Actions</h3><p>${BOARD_ORDER.map((k) => `<strong style="color:${BOARD_LANES[k].color}">${data.board[k].length}</strong> ${k === "block" ? "to block" : k === "hunt" ? "to hunt" : k === "mon" ? "to monitor" : "safe to drop"}`).join(" · ")} — see the Decision Board for each indicator and the reason.</p></div>` : ""}
        ${data.families.length ? `<div class="prose"><h3>Malware Families Identified</h3><div class="chip-row">${data.families.slice(0, 12).map(f => `<span class="chip chip-mal">${escapeHtml(f)}</span>`).join("")}</div></div>` : ""}
        ${data.recommendations.length ? `<div class="prose"><h3>Priority Actions</h3><ol class="action-list">${data.recommendations.slice(0, 3).map(r => `<li>${escapeHtml(r)}</li>`).join("")}</ol></div>` : ""}
        <div class="prose"><h3>Bottom Line</h3><p>${data.verdictCounts.Malicious > 0 ? `<strong>Action required.</strong> This analysis identified ${data.verdictCounts.Malicious} confirmed malicious indicator${data.verdictCounts.Malicious !== 1 ? "s" : ""}. Recommend immediate deployment to blocklists, review of endpoint telemetry for the past 30 days, and threat hunting using the queries in the Hunting Playbook.` : data.verdictCounts.Suspicious > 0 ? `<strong>Investigation recommended.</strong> ${data.verdictCounts.Suspicious} suspicious indicator${data.verdictCounts.Suspicious !== 1 ? "s were" : " was"} identified. Deploy to watchlists and correlate with endpoint activity.` : `No confirmed threats identified in this dataset. Standard hygiene applies.`}</p></div>
      </section>
    `;

    // Decision Board — one action per enriched network / file indicator.
    const laneTable = (k) => data.board[k].map((x) => `<tr>
          <td class="ioc-val">${escapeHtml(x.value)}${x.stale ? ` <span class="chip">+HUNT</span>` : ""}</td>
          <td><span class="type-chip" style="color:${colorFor(x.cat)};background:${colorFor(x.cat)}18;border-color:${colorFor(x.cat)}55;">${x.cat}</span></td>
          <td class="sources">${escapeHtml(x.why)}${x.roles.length ? `<br/>Role: ${escapeHtml(x.roles.join(", "))}` : ""}<br/>${escapeHtml(x.t ? `${x.f}/${x.t} sources flagged` : "No source has an opinion")} · last activity ${escapeHtml(boardAge(x.seen))}${x.host ? ` · ${escapeHtml(x.host)}` : ""}</td>
        </tr>`).join("");
    sec.decision = data.boardTotal ? `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Decision Board</div>
          <div class="section-badge">FOR SOC</div>
        </div>
        <div class="prose"><p>Every enriched network and file indicator, sorted into one action. Each lane is decided from source agreement, last activity, collateral risk (shared hosting, popular domains, known-good files), novelty and registry state.</p></div>
        ${BOARD_ORDER.filter((k) => data.board[k].length).map((k) => `
          <div class="ioc-block">
            <div class="ioc-block-header">
              <span class="type-chip" style="color:${BOARD_LANES[k].color};background:${BOARD_LANES[k].color}18;border-color:${BOARD_LANES[k].color}55;">${escapeHtml(BOARD_LANES[k].name.toUpperCase())}</span>
              <span class="type-count">${data.board[k].length}</span>
            </div>
            <div class="prose"><p>${escapeHtml(BOARD_LANES[k].sub)}.</p></div>
            <table class="ioc-table">
              <thead><tr><th>Indicator</th><th>Type</th><th>Why</th></tr></thead>
              <tbody>${laneTable(k)}</tbody>
            </table>
          </div>`).join("")}
        <div class="prose"><h3>How lanes are decided</h3><ol class="action-list">
          <li><strong>Don't block</strong> if it's whitelisted, sits on a CDN edge, is a top-ranked or OTX-whitelisted domain, or is a known-legitimate file.</li>
          <li><strong>Hunt</strong> if the domain is deleted, suspended, withheld or pending deletion: it no longer resolves, so look for past contact instead.</li>
          <li><strong>Block now</strong> if the IP is inside a Spamhaus DROP range or its network is on Spamhaus ASN-DROP.</li>
          <li><strong>Hunt</strong> if no source has ever seen it (new to OSINT).</li>
          <li><strong>Block now</strong> if the verdict is Malicious (any age), or 2+ sources flag it, they are at least half of the sources with an opinion, and it was active within 30 days. Network indicators last active more than 90 days ago are marked +HUNT: block with an expiry and search older logs. Hashes don't go stale.</li>
          <li><strong>Hunt</strong> if it's flagged (not Malicious) but last active more than 90 days ago.</li>
          <li><strong>Monitor</strong> everything else: one source, weak agreement, a 30 to 90 day gap, or no date to judge by.</li>
        </ol></div>
      </section>
    ` : "";

    // Technical IOC Report
    const iocTables = data.entries.map(([cat, arr]) => {
      const rows = arr.map(v => {
        const d = data.enrichCache[`${cat}::${v}`]?.data;
        const verdict = d?._verdict || "Unknown";
        const vClass = verdict === "Malicious" ? "vmal" : verdict === "Suspicious" ? "vsusp" : verdict === "Whitelisted" ? "vclean" : "vunk";
        const source = buildSourcesLabel(d);
        return `<tr>
          <td class="ioc-val">${escapeHtml(v)}</td>
          <td><span class="verdict-pill ${vClass}">${verdict}</span></td>
          <td class="sources">${escapeHtml(source)}</td>
        </tr>`;
      }).join("");
      return `
        <div class="ioc-block">
          <div class="ioc-block-header">
            <span class="type-chip" style="color:${colorFor(cat)};background:${colorFor(cat)}18;border-color:${colorFor(cat)}55;">${cat}</span>
            <span class="type-count">${arr.length}</span>
          </div>
          <table class="ioc-table">
            <thead><tr><th>Indicator</th><th>Verdict</th><th>Enrichment Sources</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      `;
    }).join("");

    sec.technical = `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Technical IOC Report</div>
          <div class="section-badge">FOR SOC</div>
        </div>
        ${data.techSummary ? `<div class="prose"><h3>Technical Summary</h3><p>${escapeHtml(data.techSummary)}</p></div>` : ""}
        <div class="prose"><h3>Indicators of Compromise (${data.totalIOCs})</h3>${data.filterNote ? `<p><em>${escapeHtml(data.filterNote)}</em></p>` : ""}</div>
        ${iocTables || `<div class="empty-state">No IOCs match current filter.</div>`}
      </section>
    `;

    // Indicator Intelligence — per-indicator evidence (same merged data as the card panels).
    // Malicious / Suspicious indicators and every CVE; capped so a large IOC set stays readable.
    const INTEL_CAP = 60;
    let intelTotal = 0;
    const intelCards = [];
    data.entries.forEach(([cat, arr]) => arr.forEach(v => {
      const d = data.enrichCache[`${cat}::${v}`]?.data;
      if (!d) return;
      const verdict = d._verdict || "Unknown";
      if (!(verdict === "Malicious" || verdict === "Suspicious" || cat === "CVE")) return;
      const rows = buildIntelBrief(cat, v, d);
      if (!rows.length) return;
      intelTotal++;
      if (intelCards.length >= INTEL_CAP) return;
      const vClass = verdict === "Malicious" ? "vmal" : verdict === "Suspicious" ? "vsusp" : verdict === "Whitelisted" ? "vclean" : "vunk";
      intelCards.push(`
        <div class="intel-card">
          <div class="intel-head">
            <span class="type-chip" style="color:${colorFor(cat)};background:${colorFor(cat)}18;border-color:${colorFor(cat)}55;">${cat}</span>
            <span class="ioc-val">${escapeHtml(v)}</span>
            <span class="verdict-pill ${vClass}">${verdict}</span>
          </div>
          <table class="intel-table"><tbody>
            ${rows.map(r => `<tr><th>${escapeHtml(r.label)}</th><td>${escapeHtml(r.text)}</td></tr>`).join("")}
          </tbody></table>
        </div>`);
    }));
    sec.intel = intelCards.length ? `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Indicator Intelligence</div>
          <div class="section-badge">FOR ANALYSTS</div>
        </div>
        <div class="prose"><p>Evidence behind each malicious or suspicious indicator and every CVE: which engines decided the verdict, who operates the infrastructure, registration and abuse contacts, file identity and detections, and linked threat reports. Fields reported by several sources are merged and shown once, from the most authoritative source.</p></div>
        ${intelCards.join("")}
        ${intelTotal > INTEL_CAP ? `<div class="prose"><p><em>${intelTotal - INTEL_CAP} further indicator${intelTotal - INTEL_CAP !== 1 ? "s" : ""} omitted for length — see the CSV/XLSX export for the complete set.</em></p></div>` : ""}
      </section>
    ` : "";

    // MITRE
    // Columns come from the official ATT&CK tactic list; a cell exists for every technique in
    // the curated "commonly seen" set AND for every technique actually observed (so an observed
    // ID can never be missing from the grid), bucketed by the technique's real tactic(s).
    const obsIds = data.techniques;
    const obsParents = new Set(obsIds.map(t => t.split(".")[0]));
    const subsByParent = {};
    obsIds.forEach(t => { if (t.includes(".")) (subsByParent[t.split(".")[0]] = subsByParent[t.split(".")[0]] || []).push(t); });
    const commonSeed = new Set(MITRE_TACTICS.flatMap(tc => tc.techniques));
    const colCells = new Map(ATTACK_TACTICS.map(t => [t[2], new Set()]));
    [...commonSeed, ...obsParents].forEach(pid => {
      attackLookup(pid).tactics.forEach(t => colCells.get(t[2])?.add(pid));
    });
    const unmapped = [...obsParents].filter(pid => !attackLookup(pid).known);
    const cellHtml = (pid) => {
      const obs = obsParents.has(pid);
      const lk = attackLookup(pid);
      const subs = subsByParent[pid] || [];
      const srcs = [...new Set([pid, ...subs].flatMap(x => data.techniqueSources[x] || []))];
      const tip = `${pid}${(lk.parentName || data.techniqueHints[pid]) ? " " + (lk.parentName || data.techniqueHints[pid]) : ""}${obs ? " — OBSERVED" + (srcs.length ? " [" + srcs.join(", ") + "]" : "") + (subs.length ? ": " + subs.map(sid => sid + (attackLookup(sid).name ? " " + attackLookup(sid).name : "")).join(", ") : "") : ""}`;
      const pname = lk.parentName || data.techniqueHints[pid] || "";
      return `<div class="mitre-cell ${obs ? "mitre-obs" : ""}" title="${escapeHtml(tip)}">${pid}${obs && pname ? `<span class="mitre-name">${escapeHtml(pname)}</span>` : ""}${obs && subs.length ? `<span class="mitre-sub">${subs.map(sid => "." + sid.split(".")[1]).join(" ")}</span>` : ""}</div>`;
    };
    const idSort = (a, b) => a.localeCompare(b, "en", { numeric: true });
    const tacticCols = ATTACK_TACTICS
      .map(t => ({ t, ids: [...colCells.get(t[2])].sort(idSort) }))
      .filter(c => c.ids.length > 0);
    const mitreGrid = tacticCols.map(({ t, ids }) => `
        <div class="mitre-col">
          <div class="mitre-col-header">${escapeHtml(t[1])}<br/><span class="mitre-tid">${t[0]}</span></div>
          ${ids.map(cellHtml).join("")}
        </div>
      `).join("") + (unmapped.length ? `
        <div class="mitre-col">
          <div class="mitre-col-header">Other / unmapped<br/><span class="mitre-tid">not in Enterprise v${ATTACK_VERSION}</span></div>
          ${unmapped.sort(idSort).map(cellHtml).join("")}
        </div>
      ` : "");

    const observedList = obsIds.length ? obsIds.map(t => {
      const lk = attackLookup(t);
      const tacticNames = lk.tactics.map(x => x[1]).join(" · ");
      return `
      <div class="tech-row">
        <span class="tech-id">${escapeHtml(t)}</span>
        <span class="tech-name">${escapeHtml(lk.name ? (t.includes(".") && lk.parentName ? `${lk.parentName}: ${lk.name}` : lk.name) : (lk.parentName || data.techniqueHints[t] || "—"))}</span>
        <span class="tech-tactic">${escapeHtml(tacticNames || (lk.known ? "—" : "Not in ATT&CK Enterprise v" + ATTACK_VERSION))}</span>
        <span class="tech-src">${escapeHtml((data.techniqueSources[t] || []).join(" · "))}</span>
      </div>`;
    }).join("") : `<div class="empty-state">No MITRE ATT&CK techniques identified from enrichment data.</div>`;

    sec.mitre = `
      <section class="page">
        <div class="section-header">
          <div class="section-title">MITRE ATT&amp;CK Mapping</div>
          <div class="section-badge">FOR THREAT ANALYSTS</div>
        </div>
        <div class="prose"><p>Techniques observed across all enriched indicators, mapped to the MITRE ATT&amp;CK Enterprise matrix (v${ATTACK_VERSION}). Highlighted cells are techniques named in the source material and/or attributed to this campaign by sandbox analysis (Hybrid Analysis, Tri.age); sub-techniques appear on their parent technique's cell.</p></div>
        <div class="mitre-heatmap">${mitreGrid}</div>
        <div class="mitre-legend">
          <span class="legend-item"><span class="legend-swatch legend-obs"></span> Observed technique</span>
          <span class="legend-item"><span class="legend-swatch legend-none"></span> Commonly seen, not observed in this dataset</span>
        </div>
        <div class="prose"><h3>Observed Techniques (${data.techniques.length})</h3></div>
        <div class="tech-list">${observedList}</div>
      </section>
    `;

    // Hunting Playbook — respects query language filter
    const huntBlocks = data.entries.filter(([cat]) => ["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","FILE_NAME","FILE_PATH","EMAIL","CVE"].includes(cat)).map(([cat, arr]) => {
      const kql = reportQueryLangs.kql ? huntKQL(cat, arr) : null;
      const spl = reportQueryLangs.spl ? huntSPL(cat, arr) : null;
      const aql = reportQueryLangs.aql ? huntAQL(cat, arr) : null;
      const cql = reportQueryLangs.cql ? huntCQL(cat, arr) : null;
      const sigma = reportQueryLangs.sigma ? huntSigma(cat, arr, data.sourceUrl) : null;
      if (!kql && !spl && !aql && !cql && !sigma) return "";
      return `
        <div class="hunt-block">
          <div class="hunt-block-header">
            <span class="type-chip" style="color:${colorFor(cat)};background:${colorFor(cat)}18;border-color:${colorFor(cat)}55;">${cat}</span>
            <span class="hunt-count">${arr.length} IOC${arr.length !== 1 ? "s" : ""}</span>
          </div>
          ${kql ? `<div class="hunt-query"><div class="hunt-lang">Microsoft Sentinel · Defender XDR (KQL)</div><pre>${escapeHtml(kql)}</pre></div>` : ""}
          ${spl ? `<div class="hunt-query"><div class="hunt-lang">Splunk (SPL)</div><pre>${escapeHtml(spl)}</pre></div>` : ""}
          ${aql ? `<div class="hunt-query"><div class="hunt-lang">IBM QRadar (AQL)</div><pre>${escapeHtml(aql)}</pre></div>` : ""}
          ${cql ? `<div class="hunt-query"><div class="hunt-lang">CrowdStrike Falcon (CQL)</div><pre>${escapeHtml(cql)}</pre></div>` : ""}
          ${sigma ? `<div class="hunt-query"><div class="hunt-lang">Sigma (Generic / SIEM-agnostic)</div><pre>${escapeHtml(sigma)}</pre></div>` : ""}
        </div>
      `;
    }).filter(Boolean).join("");

    const anyLang = reportQueryLangs.kql || reportQueryLangs.spl || reportQueryLangs.aql || reportQueryLangs.cql || reportQueryLangs.sigma;
    sec.hunting = `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Hunting Playbook</div>
          <div class="section-badge">FOR THREAT HUNTERS</div>
        </div>
        <div class="prose"><p>Copy-paste hunt queries for the leading SIEM and EDR platforms. Recommended lookback: 30 days for infrastructure IOCs, 7 days for host-based artifacts.</p></div>
        ${!anyLang ? `<div class="empty-state">No query languages selected. Enable KQL / SPL / AQL / CQL / Sigma in the Content tab.</div>` : (huntBlocks || `<div class="empty-state">No huntable IOCs in this dataset.</div>`)}
        ${data.c2Nodes.length ? `
          <div class="prose"><h3>Command &amp; Control Infrastructure</h3><p>Confirmed C2 endpoints identified by behavioral analysis. Prioritize network blocking and hunt for outbound connections to these hosts.</p></div>
          <div class="chip-row">${data.c2Nodes.slice(0, 20).map(c => `<span class="chip chip-mal">${escapeHtml(c)}</span>`).join("")}</div>
        ` : ""}
      </section>
    `;

    // Shared-Pivot Graph
    const graphSVG = buildSharedPivotSVG(data);
    sec.graph = graphSVG ? `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Shared-Pivot Infrastructure Graph</div>
          <div class="section-badge">INFRASTRUCTURE</div>
        </div>
        <div class="prose"><p>Nodes shown are <strong>shared pivots</strong> — infrastructure elements that connect two or more primary IOCs. Gold nodes at the center are bridge points; colored nodes at the outer ring are the primary IOCs from this analysis. This view isolates the relationships that likely indicate a coordinated campaign.</p></div>
        <div style="text-align:center;margin:20px 0;">${graphSVG}</div>
        <div class="mitre-legend">
          <span class="legend-item"><span class="legend-swatch" style="background:#ffb84d;border-color:#ffb84d;"></span> Shared-pivot bridge (2+ IOCs)</span>
          <span class="legend-item"><span class="legend-swatch" style="background:#00e5ff;border-color:#00e5ff;"></span> Primary IOC</span>
        </div>
      </section>
    ` : `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Shared-Pivot Infrastructure Graph</div>
          <div class="section-badge">INFRASTRUCTURE</div>
        </div>
        <div class="empty-state">No shared-pivot infrastructure detected. Bridge nodes require 2+ primary IOCs to connect through the same derived infrastructure element.</div>
      </section>
    `;

    // Consolidation
    sec.consolidation = Object.keys(data.mergedHashes).length ? `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Hash Consolidation</div>
          <div class="section-badge">APPENDIX</div>
        </div>
        <div class="prose"><p>${Object.values(data.mergedHashes).reduce((s, m) => s + m.removed.length, 0)} weak hashes (MD5/SHA1) were consolidated into their canonical SHA256 identifiers during analysis.</p></div>
        ${Object.entries(data.mergedHashes).map(([sha256, m]) => `
          <div class="consol-block">
            <div class="consol-target"><span class="consol-label">SHA256</span><span class="consol-val">${escapeHtml(sha256)}</span></div>
            ${m.removed.map(r => `<div class="consol-source"><span class="consol-label">${r.cat}</span><span class="consol-val">${escapeHtml(r.value)}</span><span class="consol-tag ${r.manual ? "consol-manual" : "consol-auto"}">${r.manual ? "Manually converted" : "Auto-deduplicated"}</span></div>`).join("")}
          </div>
        `).join("")}
      </section>
    ` : "";

    // Glossary — explains every enrichment source and shorthand
    sec.glossary = `
      <section class="page">
        <div class="section-header">
          <div class="section-title">Glossary &amp; Source Reference</div>
          <div class="section-badge">REFERENCE</div>
        </div>
        <div class="prose"><p>This report aggregates verdicts and metadata from multiple threat-intelligence sources. Below is an explanation of each source and its verdict scheme.</p></div>
        <div class="glossary-grid">
          <div class="glossary-item">
            <div class="glossary-name">Kaspersky Security Network (KSN)</div>
            <div class="glossary-body">Kaspersky's cloud reputation database. Verdict zones: <strong style="color:#ff4d6d">Red</strong> = confirmed malicious, <strong style="color:#fbbf24">Yellow</strong> = suspicious / adware / PUA, <strong style="color:#00ff9c">Green</strong> = clean / whitelisted, <strong style="color:#8aa0ad">Grey</strong> = unknown.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">VirusTotal</div>
            <div class="glossary-body">Aggregated AV scanning. Displayed as X/Y where X is engines flagging the file/URL as malicious and Y is total engines. 10+ detections typically indicates confirmed malware.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">AbuseIPDB</div>
            <div class="glossary-body">Community-reported IP abuse. Confidence score 0–100%. ≥75% = confirmed abuse; 25–74% = suspicious; &lt;25% = low signal.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Hybrid Analysis (Falcon Sandbox)</div>
            <div class="glossary-body">CrowdStrike-owned behavioral sandbox. Verdicts: <strong>Malicious</strong>, <strong>Suspicious</strong>, <strong>Whitelisted</strong>, <strong>No specific threat</strong>. Threat score 0–100 (higher = more malicious). Includes MITRE ATT&amp;CK mappings.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Tri.age (Recorded Future Sandbox)</div>
            <div class="glossary-body">Behavioral sandbox with family attribution. Score 0–10 (10 = confirmed malicious, 5–9 = suspicious). Extracts C2 URLs from runtime analysis.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">abuse.ch ThreatFox / URLhaus / MalwareBazaar</div>
            <div class="glossary-body">Community-driven threat feeds. ThreatFox = IOC database, URLhaus = malicious URLs (payload delivery), MalwareBazaar = malware sample repository with family signatures.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">AlienVault OTX</div>
            <div class="glossary-body">Open Threat Exchange. Pulse count indicates how many threat-intel reports reference this IOC — higher = more widely observed.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">urlscan.io</div>
            <div class="glossary-body">Website scanner. Provides serving IP, contacted infrastructure, screenshots, and brand-impersonation detection for URLs and domains.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">CISA KEV (Known Exploited Vulnerabilities)</div>
            <div class="glossary-body">U.S. government catalog of CVEs with <strong>confirmed</strong> active exploitation in the wild. A KEV listing is treated as a Malicious verdict — this is the strongest exploitation signal available for a CVE.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">EPSS (Exploit Prediction Scoring System)</div>
            <div class="glossary-body">FIRST.org's probability (0–100%) that a CVE will be exploited in the next 30 days. A prediction, not a confirmation — scores ≥50% are treated as Suspicious.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">NVD (National Vulnerability Database)</div>
            <div class="glossary-body">NIST's CVSS severity score and vulnerability description. Shown as context only — severity alone (without a KEV listing or high EPSS score) does not drive the verdict, since a severe CVE with no exploitation signal isn't yet a confirmed or predicted threat.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">SANS ISC / DShield</div>
            <div class="glossary-body">Crowd-sourced firewall/IDS log submissions aggregated by the SANS Internet Storm Center. "Attacks" is a raw count of distinct reporters, not a normalized score — kept to a Suspicious ceiling in verdicts, same restraint as AbuseIPDB's mid-range tier.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Spamhaus DROP / ASN-DROP</div>
            <div class="glossary-body">Spamhaus "Don't Route Or Peer" lists: IP ranges and whole networks (ASNs) that are hijacked or run by cyber-criminals. An IP inside a DROP range is treated as Malicious; an IP on an ASN-DROP network as Suspicious. Both go to Block now on the Decision Board, even before any other feed reports the IP.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Infrastructure role</div>
            <div class="glossary-body">What the infrastructure is used for: C2, malware delivery, phishing, scanning / brute-force, spam or anonymiser (Tor, VPN, proxy). Built only from what the sources reported (ThreatFox, URLhaus, PhishTank, urlscan.io, VirusTotal engine labels, AbuseIPDB categories, SANS ISC, IPLocate), with each source named.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Decision Board</div>
            <div class="glossary-body">Sorts each enriched indicator into Block now, Hunt, Monitor or Don't block. "Sources flagged f/t" counts the sources that flagged the indicator out of those that had an opinion on it; a source that has never seen it is left out rather than counted as clean.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">TLP (Traffic Light Protocol)</div>
            <div class="glossary-body"><strong style="color:#ffffff">WHITE</strong> = unrestricted, <strong style="color:#00ff9c">GREEN</strong> = community, <strong style="color:#ffb84d">AMBER</strong> = need-to-know within organization, <strong style="color:#ff4d6d">RED</strong> = named recipients only.</div>
          </div>
          <div class="glossary-item">
            <div class="glossary-name">Verdict Classifications</div>
            <div class="glossary-body"><strong style="color:#ff4d6d">Malicious</strong> = confirmed threat, block/hunt immediately. <strong style="color:#fbbf24">Suspicious</strong> = warrants investigation. <strong style="color:#00ff9c">Whitelisted</strong> = confirmed benign. <strong style="color:#8aa0ad">Unknown</strong> = insufficient telemetry.</div>
          </div>
        </div>
      </section>
    `;

    // Build in section order per reportSections — wrapped with an id anchor
    // so the builder UI can scroll the live preview to a specific section.
    const orderedSections = reportSections
      .filter(s => s.enabled && sec[s.id])
      .map(s => `<div id="section-${s.id}">${sec[s.id]}</div>`)
      .join("");

    // Styles — variant-aware. Light variant flips core color vars.
    const isLight = variant === "light";
    const rootVars = isLight ? `
      --bg: #ffffff;
      --bg-page: #ffffff;
      --panel: #ffffff;
      --line: #d0d7de;
      --txt: #1a1f26;
      --txt-strong: #05070a;
      --txt-muted: #57636f;
      --txt-dim: #7a8794;
      --cyan: #0088a8;
      --green: #008040;
      --purple: #7c3aed;
      --mal: #d63348;
      --susp: #b78015;
      --clean: #008040;
      --unk: #6b7580;
    ` : `
      --bg: #05070a;
      --bg-page: #080b12;
      --panel: rgba(10,14,20,0.72);
      --line: rgba(120,160,180,0.16);
      --txt: #e6f0f3;
      --txt-strong: #eafcff;
      --txt-muted: #7f95a3;
      --txt-dim: #5d7382;
      --cyan: #00e5ff;
      --green: #00ff9c;
      --purple: #c084fc;
      --mal: #ff4d6d;
      --susp: #fbbf24;
      --clean: #00ff9c;
      --unk: #8aa0ad;
    `;

    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Intel Extractor Report · ${escapeHtml(data.reportId)}</title>
<style>
  :root { ${rootVars} }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: var(--bg); color: var(--txt); font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 12px; line-height: 1.55; }
  body { max-width: 900px; margin: 0 auto; padding: 24px; }
  .page {
    background: var(--bg-page);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 40px 44px;
    margin-bottom: 22px;
    position: relative;
    overflow: hidden;
  }
  ${!isLight ? `.page::before {
    content: "";
    position: absolute; inset: 0;
    background:
      radial-gradient(600px 300px at 90% -5%, rgba(0,229,255,0.08), transparent 60%),
      linear-gradient(rgba(255,255,255,0.015) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,0.015) 1px, transparent 1px);
    background-size: auto, 36px 36px, 36px 36px;
    pointer-events: none;
  }` : ""}
  .page > * { position: relative; z-index: 1; }
  ${data.watermark ? `.page::after { content: "${escapeHtml(data.watermark)}"; position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 90px; font-weight: 900; color: rgba(255,77,109,0.06); letter-spacing: 8px; pointer-events: none; z-index: 0; transform: rotate(-30deg); white-space: nowrap; }` : ""}

  .tlp-ribbon {
    position: absolute; top: 0; right: 0;
    padding: 6px 16px;
    font-size: 10px; font-weight: 900; letter-spacing: 3px;
    border-left: 1px solid; border-bottom: 1px solid;
    border-bottom-left-radius: 10px;
    z-index: 2;
  }

  .cover { min-height: 800px; display: flex; flex-direction: column; }
  .cover-content { flex: 1; display: flex; flex-direction: column; justify-content: center; }
  .cover-badge {
    display: inline-flex; align-items: center; gap: 10px;
    padding: 8px 14px;
    background: ${isLight ? "#f6faff" : "rgba(0,229,255,0.08)"}; border: 1px solid ${isLight ? "#c0dcea" : "rgba(0,229,255,0.35)"};
    border-radius: 10px;
    font-size: 11px; font-weight: 700; letter-spacing: 3px;
    color: var(--cyan);
    width: fit-content;
    margin-bottom: 32px;
    ${!isLight ? "box-shadow: 0 0 22px rgba(0,229,255,0.15);" : ""}
  }
  .cover-badge-icon { display: inline-flex; }
  .cover-title {
    font-size: 56px; font-weight: 800; letter-spacing: -1.5px; line-height: 1.05;
    color: var(--txt-strong);
    ${!isLight ? "text-shadow: 0 0 40px rgba(0,229,255,0.25);" : ""}
    margin: 0 0 20px;
  }
  .cover-subtitle {
    font-size: 15px; font-weight: 500; color: var(--txt-muted);
    border-left: 3px solid var(--cyan);
    padding-left: 14px;
    margin-bottom: 40px;
    line-height: 1.5;
  }
  .cover-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 40px; }
  .cover-stat {
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.5)"};
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 20px 16px;
    text-align: center;
  }
  .stat-num { font-size: 40px; font-weight: 800; letter-spacing: -1px; line-height: 1; }
  .stat-label { font-size: 9px; font-weight: 700; letter-spacing: 2px; color: var(--txt-dim); margin-top: 8px; }
  .cover-meta {
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.4)"};
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 18px 20px;
  }
  .meta-row { display: flex; padding: 6px 0; border-bottom: 1px dashed ${isLight ? "#d0d7de" : "rgba(120,160,180,0.1)"}; font-size: 11px; }
  .meta-row:last-child { border-bottom: none; }
  .meta-label { width: 130px; color: var(--txt-dim); font-size: 10px; text-transform: uppercase; letter-spacing: 1.5px; font-weight: 700; }
  .meta-val { color: var(--txt); flex: 1; word-break: break-all; }
  .meta-source { color: var(--cyan); }
  .cover-footer {
    display: flex; justify-content: space-between; align-items: center;
    padding-top: 24px; margin-top: 30px;
    border-top: 1px solid var(--line);
    font-size: 10px; color: var(--txt-dim); letter-spacing: 1px;
  }

  .section-header {
    display: flex; align-items: center; justify-content: space-between;
    padding-bottom: 14px; margin-bottom: 24px;
    border-bottom: 2px solid ${isLight ? "#0088a833" : "rgba(0,229,255,0.2)"};
    position: relative;
  }
  .section-header::before {
    content: ""; position: absolute; bottom: -2px; left: 0; width: 60px; height: 2px;
    background: linear-gradient(90deg, var(--cyan), transparent);
    ${!isLight ? "box-shadow: 0 0 12px var(--cyan);" : ""}
  }
  .section-title { font-size: 22px; font-weight: 800; color: var(--txt-strong); letter-spacing: -0.5px; }
  .section-badge {
    padding: 5px 12px;
    background: ${isLight ? "#f4efff" : "rgba(192,132,252,0.1)"}; border: 1px solid ${isLight ? "#d8c5f7" : "rgba(192,132,252,0.35)"};
    border-radius: 20px;
    font-size: 9px; font-weight: 800; letter-spacing: 2px;
    color: var(--purple);
  }

  .prose { margin-bottom: 20px; }
  .prose h3 {
    font-size: 13px; text-transform: uppercase; letter-spacing: 2px;
    color: var(--cyan); font-weight: 800;
    margin: 22px 0 12px;
    padding-left: 10px; border-left: 3px solid var(--cyan);
  }
  .prose p { font-size: 12px; line-height: 1.65; color: var(--txt); margin: 0 0 12px; }
  .prose strong { color: var(--txt-strong); font-weight: 700; }

  .callout {
    padding: 16px 20px; margin-bottom: 20px;
    border-radius: 10px;
    background: ${isLight ? "#f0faff" : "rgba(0,229,255,0.05)"};
    border: 1px solid ${isLight ? "#b5dfec" : "rgba(0,229,255,0.25)"};
    border-left: 4px solid var(--cyan);
  }
  .callout-label { font-size: 9px; font-weight: 800; letter-spacing: 2px; color: var(--cyan); margin-bottom: 6px; }
  .callout-body { font-size: 15px; font-weight: 700; color: var(--txt-strong); line-height: 1.4; }

  .verdict-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
  .verdict-card {
    padding: 18px 14px;
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.5)"};
    border: 1px solid var(--line);
    border-radius: 10px;
  }
  .verdict-num { font-size: 32px; font-weight: 800; letter-spacing: -1px; line-height: 1; }
  .verdict-label { font-size: 9px; font-weight: 800; letter-spacing: 2px; margin-top: 6px; }
  .verdict-desc { font-size: 10px; color: var(--txt-dim); margin-top: 8px; line-height: 1.4; }
  .verdict-mal { border-color: ${isLight ? "#f0b5be" : "rgba(255,77,109,0.4)"}; }
  .verdict-mal .verdict-num, .verdict-mal .verdict-label { color: var(--mal); }
  .verdict-susp { border-color: ${isLight ? "#e5cf82" : "rgba(251,191,36,0.4)"}; }
  .verdict-susp .verdict-num, .verdict-susp .verdict-label { color: var(--susp); }
  .verdict-clean { border-color: ${isLight ? "#a3d9b5" : "rgba(0,255,156,0.4)"}; }
  .verdict-clean .verdict-num, .verdict-clean .verdict-label { color: var(--clean); }
  .verdict-unk { border-color: var(--line); }
  .verdict-unk .verdict-num, .verdict-unk .verdict-label { color: var(--unk); }

  .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { padding: 4px 10px; border-radius: 20px; font-size: 10px; font-weight: 600; border: 1px solid; }
  .chip-mal { color: var(--mal); background: ${isLight ? "#fff0f2" : "rgba(255,77,109,0.08)"}; border-color: ${isLight ? "#f0b5be" : "rgba(255,77,109,0.3)"}; }

  .action-list { padding-left: 18px; margin: 0; }
  .action-list li { font-size: 12px; line-height: 1.65; color: var(--txt); margin-bottom: 8px; }
  .action-list li::marker { color: var(--cyan); font-weight: 800; }

  .ioc-block { margin-bottom: 24px; }
  .ioc-block-header { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
  .type-chip { padding: 4px 10px; border-radius: 6px; font-size: 10px; font-weight: 800; letter-spacing: 1.5px; border: 1px solid; }
  .type-count {
    font-size: 11px; font-weight: 700; color: var(--txt-muted);
    padding: 3px 10px;
    background: ${isLight ? "#f6f8fa" : "rgba(255,255,255,0.04)"};
    border-radius: 20px;
  }
  .ioc-table { width: 100%; border-collapse: collapse; margin-top: 4px; }
  .ioc-table th {
    text-align: left; padding: 8px 10px;
    font-size: 9px; font-weight: 800; letter-spacing: 1.5px; color: var(--txt-dim);
    border-bottom: 1px solid var(--line); text-transform: uppercase;
  }
  .ioc-table td {
    padding: 7px 10px; font-size: 11px;
    border-bottom: 1px solid ${isLight ? "#e6ebf0" : "rgba(120,160,180,0.06)"};
    vertical-align: middle;
  }
  .ioc-val { color: var(--cyan); word-break: break-all; font-weight: 500; }
  .intel-card { border: 1px solid var(--line); border-radius: 8px; margin: 0 0 14px; padding: 10px 12px; page-break-inside: avoid; background: ${isLight ? "#fbfcfd" : "rgba(10,14,20,0.35)"}; }
  .intel-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 6px; }
  .intel-table { width: 100%; border-collapse: collapse; }
  .intel-table th { text-align: left; vertical-align: top; width: 150px; padding: 4px 8px 4px 0; font-size: 9px; font-weight: 800; letter-spacing: 1px; text-transform: uppercase; color: var(--txt-dim); }
  .intel-table td { padding: 4px 0; font-size: 11px; line-height: 1.5; word-break: break-word; color: var(--txt); }
  .sources { color: var(--txt-muted); font-size: 10px; }
  .verdict-pill { padding: 2px 8px; border-radius: 12px; font-size: 9px; font-weight: 800; letter-spacing: 1px; border: 1px solid; white-space: nowrap; }
  .vmal { color: var(--mal); background: ${isLight ? "#fff0f2" : "rgba(255,77,109,0.1)"}; border-color: ${isLight ? "#f0b5be" : "rgba(255,77,109,0.35)"}; }
  .vsusp { color: var(--susp); background: ${isLight ? "#fff8e5" : "rgba(251,191,36,0.1)"}; border-color: ${isLight ? "#e5cf82" : "rgba(251,191,36,0.35)"}; }
  .vclean { color: var(--clean); background: ${isLight ? "#eaf7ee" : "rgba(0,255,156,0.1)"}; border-color: ${isLight ? "#a3d9b5" : "rgba(0,255,156,0.35)"}; }
  .vunk { color: var(--unk); background: ${isLight ? "#f6f8fa" : "rgba(120,160,180,0.08)"}; border-color: var(--line); }

  .mitre-heatmap { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin: 20px 0; }
  .mitre-col {
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.4)"};
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 6px;
    display: flex; flex-direction: column; gap: 4px;
  }
  .mitre-col-header {
    font-size: 9px; font-weight: 800; letter-spacing: 1px;
    color: var(--txt-strong);
    padding-bottom: 8px; margin-bottom: 4px;
    border-bottom: 1px solid var(--line);
    text-align: center; line-height: 1.3;
  }
  .mitre-tid { font-size: 8px; color: var(--txt-dim); font-weight: 500; letter-spacing: 0.5px; }
  .mitre-cell {
    padding: 5px 4px; border-radius: 4px;
    font-size: 8.5px; text-align: center;
    background: ${isLight ? "#ffffff" : "rgba(10,14,20,0.4)"};
    color: var(--txt-dim);
    border: 1px solid ${isLight ? "#d0d7de" : "rgba(120,160,180,0.1)"};
    font-weight: 600;
  }
  .mitre-name { display: block; font-size: 7px; font-weight: 600; letter-spacing: 0; line-height: 1.25; margin-top: 2px; opacity: 0.9; }
  .mitre-sub { display: block; font-size: 7.5px; font-weight: 700; margin-top: 1px; opacity: 0.85; }
  .tech-name { flex: 1; font-size: 11px; color: var(--txt); }
  .tech-src { font-size: 9px; color: var(--txt-dim); letter-spacing: 0.5px; white-space: nowrap; }
  .mitre-obs {
    background: ${isLight ? "#cff5fb" : "rgba(0,229,255,0.15)"};
    color: ${isLight ? "#005566" : "var(--cyan)"};
    border-color: var(--cyan);
    ${!isLight ? "box-shadow: 0 0 8px rgba(0,229,255,0.3);" : ""}
    font-weight: 800;
  }
  .mitre-legend { display: flex; gap: 20px; margin: 12px 0 24px; font-size: 10px; color: var(--txt-muted); }
  .legend-item { display: flex; align-items: center; gap: 8px; }
  .legend-swatch { width: 16px; height: 16px; border-radius: 3px; border: 1px solid; }
  .legend-obs { background: ${isLight ? "#cff5fb" : "rgba(0,229,255,0.15)"}; border-color: var(--cyan); ${!isLight ? "box-shadow: 0 0 6px rgba(0,229,255,0.3);" : ""} }
  .legend-none { background: ${isLight ? "#ffffff" : "rgba(10,14,20,0.4)"}; border-color: ${isLight ? "#d0d7de" : "rgba(120,160,180,0.1)"}; }

  .tech-list { display: flex; flex-direction: column; gap: 6px; margin-top: 12px; }
  .tech-row {
    display: flex; align-items: center; gap: 14px;
    padding: 8px 12px;
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.4)"};
    border: 1px solid var(--line);
    border-radius: 6px;
  }
  .tech-id { font-family: ui-monospace, Menlo, monospace; font-size: 11px; color: var(--cyan); font-weight: 700; min-width: 100px; }
  .tech-tactic { font-size: 10px; color: var(--txt-muted); text-transform: uppercase; letter-spacing: 1px; }

  .hunt-block {
    margin-bottom: 22px; padding: 14px;
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.4)"};
    border: 1px solid var(--line);
    border-radius: 10px;
  }
  .hunt-block-header { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
  .hunt-count { font-size: 10px; color: var(--txt-muted); }
  .hunt-query { margin-top: 10px; }
  .hunt-lang {
    font-size: 9px; font-weight: 800; letter-spacing: 2px; color: var(--purple);
    margin-bottom: 4px; text-transform: uppercase;
  }
  .hunt-query pre {
    background: ${isLight ? "#eef4f8" : "rgba(0,0,0,0.55)"};
    border: 1px solid ${isLight ? "#c8d5df" : "rgba(0,229,255,0.15)"};
    border-left: 3px solid var(--cyan);
    border-radius: 6px;
    padding: 10px 12px; margin: 0;
    font-size: 10.5px; line-height: 1.55;
    color: ${isLight ? "#0e2f3f" : "#b8e5ee"};
    white-space: pre-wrap; word-break: break-word;
    overflow-x: auto;
  }

  .consol-block {
    padding: 12px 14px; margin-bottom: 10px;
    background: ${isLight ? "#f2f4ff" : "rgba(124,156,255,0.05)"};
    border: 1px solid ${isLight ? "#c5d0ff" : "rgba(124,156,255,0.2)"};
    border-radius: 8px;
  }
  .consol-target { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
  .consol-source { display: flex; align-items: center; gap: 10px; margin-left: 20px; padding: 3px 0; }
  .consol-label { font-size: 9px; font-weight: 800; letter-spacing: 1.5px; color: var(--txt-dim); min-width: 60px; }
  .consol-val { font-family: ui-monospace, Menlo, monospace; font-size: 10px; color: ${isLight ? "#7c3aed" : "#c084fc"}; flex: 1; word-break: break-all; }
  .consol-target .consol-val { color: ${isLight ? "#3b5cb8" : "#7c9cff"}; font-weight: 600; }
  .consol-tag { font-size: 8.5px; font-weight: 700; padding: 2px 8px; border-radius: 10px; border: 1px solid; }
  .consol-auto { color: ${isLight ? "#3b5cb8" : "#7c9cff"}; background: ${isLight ? "#f0f3ff" : "rgba(124,156,255,0.1)"}; border-color: ${isLight ? "#c5d0ff" : "rgba(124,156,255,0.25)"}; }
  .consol-manual { color: var(--mal); background: ${isLight ? "#fff0f2" : "rgba(255,77,109,0.1)"}; border-color: ${isLight ? "#f0b5be" : "rgba(255,77,109,0.3)"}; }

  .glossary-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; margin-top: 16px; }
  .glossary-item {
    padding: 14px 16px;
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.4)"};
    border: 1px solid var(--line);
    border-radius: 8px;
    border-left: 3px solid var(--purple);
  }
  .glossary-name { font-size: 12px; font-weight: 800; color: var(--txt-strong); margin-bottom: 6px; letter-spacing: -0.2px; }
  .glossary-body { font-size: 11px; color: var(--txt-muted); line-height: 1.55; }

  .empty-state {
    padding: 24px;
    background: ${isLight ? "#f6f8fa" : "rgba(10,14,20,0.3)"};
    border: 1px dashed var(--line);
    border-radius: 8px;
    text-align: center;
    color: var(--txt-dim);
    font-size: 11px;
  }

  @media print {
    /* Force the browser to actually print background colors — otherwise
       both variants (and especially dark) print with backgrounds stripped. */
    * { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; color-adjust: exact !important; }
    ${isLight ? `
    :root {
      --bg: #ffffff; --bg-page: #ffffff; --panel: #ffffff;
      --line: #d0d7de;
      --txt: #1a1f26; --txt-strong: #05070a;
      --txt-muted: #57636f; --txt-dim: #7a8794;
      --cyan: #0088a8; --green: #008040; --purple: #7c3aed;
    }` : ""}
    html, body { background: var(--bg); color: var(--txt); }
    body { padding: 0; max-width: none; }
    .page {
      background: var(--bg-page);
      border: ${isLight ? "none" : "1px solid var(--line)"};
      border-radius: 0;
      padding: 24px 32px; margin-bottom: 0;
      page-break-after: always;
    }
    .page:last-child { page-break-after: auto; }
    ${isLight ? `.page::before { display: none; }` : ""}
    .cover { min-height: auto; }
    .cover-title { ${isLight ? "color: #05070a; text-shadow: none;" : ""} font-size: 42px; }
    ${isLight ? `
    .cover-stat, .cover-meta { background: #f6f8fa; }
    .hunt-query pre { background: #f6f8fa; color: #1a1f26; border-color: #d0d7de; border-left-color: #0088a8; }
    .mitre-col, .verdict-card, .tech-row, .consol-block, .callout, .glossary-item { background: #f6f8fa; }
    .mitre-cell { background: #ffffff; color: #57636f; border-color: #d0d7de; }
    .mitre-obs { background: #cff5fb; color: #005566; border-color: #0088a8; box-shadow: none; }
    ` : ""}
    .section-header::before { box-shadow: none; }
    @page {
      margin: 20mm 15mm 25mm 15mm;
      @bottom-center {
        content: "Intel Extractor Report · ${escapeHtml(data.reportId)} · Page " counter(page) " of " counter(pages);
        font-family: monospace; font-size: 9px; color: #7a8794;
      }
    }
  }
</style>
</head>
<body>
  ${orderedSections}
</body>
</html>`;
  };

  // Markdown export — respects section toggles and query filters
  const generateReportMarkdown = () => {
    const data = buildReportData();
    const enabledSections = new Set(reportSections.filter(s => s.enabled).map(s => s.id));
    const dateStr = data.generatedAt.toISOString().split("T")[0];
    let md = "";

    if (enabledSections.has("cover")) {
      md += `# Threat Intelligence Report\n\n`;
      md += `**TLP:${data.tlp}** · **Report ID:** ${data.reportId} · **Generated:** ${dateStr}\n\n`;
      md += `**Analyst:** ${data.analyst} · **Organization:** ${data.org}\n\n`;
      if (data.sourceUrl) md += `**Source:** ${data.sourceUrl}\n\n`;
      md += `---\n\n`;
    }

    if (enabledSections.has("exec")) {
      md += `## Executive Summary\n\n`;
      if (data.articleHeadline) md += `> **${data.articleHeadline}**\n\n`;
      if (data.execSummary) md += `${data.execSummary}\n\n`;
      if (data.aiSummaryPending) md += `*Generating AI summary…*\n\n`;
      md += `### Verdict Breakdown\n\n`;
      md += `| Verdict | Count |\n|---|---|\n`;
      md += `| Malicious | ${data.verdictCounts.Malicious} |\n`;
      md += `| Suspicious | ${data.verdictCounts.Suspicious} |\n`;
      md += `| Whitelisted | ${data.verdictCounts.Whitelisted} |\n`;
      md += `| Unknown | ${data.verdictCounts.Unknown} |\n\n`;
      if (data.filterNote) md += `_${data.filterNote}_\n\n`;
      if (data.boardTotal) md += `**Recommended actions:** ${BOARD_ORDER.map((k) => `${data.board[k].length} ${k === "block" ? "to block" : k === "hunt" ? "to hunt" : k === "mon" ? "to monitor" : "safe to drop"}`).join(" · ")}\n\n`;
      if (data.families.length) md += `### Malware Families\n\n${data.families.map(f => `- ${f}`).join("\n")}\n\n`;
      if (data.recommendations.length) {
        md += `### Priority Actions\n\n`;
        data.recommendations.forEach((r, i) => { md += `${i + 1}. ${r}\n`; });
        md += `\n`;
      }
    }

    if (enabledSections.has("decision") && data.boardTotal) {
      md += `## Decision Board\n\n`;
      BOARD_ORDER.forEach((k) => {
        const rows = data.board[k];
        if (!rows.length) return;
        md += `### ${BOARD_LANES[k].name} (${rows.length})\n\n_${BOARD_LANES[k].sub}._\n\n`;
        md += `| Indicator | Type | Why |\n|---|---|---|\n`;
        rows.forEach((x) => {
          const why = `${x.why}${x.roles.length ? ` Role: ${x.roles.join(", ")}.` : ""}`.replace(/\|/g, "\\|");
          md += `| \`${x.value}\`${x.stale ? " (+HUNT)" : ""} | ${x.cat} | ${why} |\n`;
        });
        md += `\n`;
      });
    }

    if (enabledSections.has("technical")) {
      md += `## Technical IOC Report\n\n`;
      if (data.techSummary) md += `${data.techSummary}\n\n`;
      data.entries.forEach(([cat, arr]) => {
        md += `### ${cat} (${arr.length})\n\n`;
        md += `| Indicator | Verdict | Enrichment |\n|---|---|---|\n`;
        arr.forEach(v => {
          const d = enrichCache[`${cat}::${v}`]?.data;
          md += `| \`${v}\` | ${d?._verdict || "Unknown"} | ${buildSourcesLabel(d)} |\n`;
        });
        md += `\n`;
      });
    }

    if (enabledSections.has("intel")) {
      const INTEL_CAP = 60;
      let n = 0, total = 0, block = "";
      data.entries.forEach(([cat, arr]) => arr.forEach(v => {
        const d = enrichCache[`${cat}::${v}`]?.data;
        if (!d) return;
        const verdict = d._verdict || "Unknown";
        if (!(verdict === "Malicious" || verdict === "Suspicious" || cat === "CVE")) return;
        const rows = buildIntelBrief(cat, v, d);
        if (!rows.length) return;
        total++;
        if (n >= INTEL_CAP) return;
        n++;
        block += `### \`${v}\` — ${verdict} (${cat})\n\n`;
        rows.forEach(r => { block += `- **${r.label}:** ${r.text}\n`; });
        block += `\n`;
      }));
      if (block) {
        md += `## Indicator Intelligence\n\n`;
        md += `Evidence behind each malicious or suspicious indicator and every CVE. Fields reported by several sources are merged and shown once, from the most authoritative source.\n\n`;
        md += block;
        if (total > INTEL_CAP) md += `*${total - INTEL_CAP} further indicators omitted for length — see the CSV/XLSX export.*\n\n`;
      }
    }

    if (enabledSections.has("mitre") && data.techniques.length) {
      md += `## MITRE ATT&CK Techniques\n\n`;
      data.techniques.forEach(t => {
        const lk = attackLookup(t);
        const nm = lk.name ? (t.includes(".") && lk.parentName ? `${lk.parentName}: ${lk.name}` : lk.name) : (lk.parentName || data.techniqueHints[t] || "");
        const srcs = (data.techniqueSources[t] || []).join(", ");
        md += `- **${t}**${nm ? ` — ${nm}` : ""} · ${lk.tactics.map(x => x[1]).join(" / ") || (lk.known ? "—" : `not in ATT&CK Enterprise v${ATTACK_VERSION}`)}${srcs ? ` · _${srcs}_` : ""}\n`;
      });
      md += `\n`;
    }

    if (enabledSections.has("hunting")) {
      md += `## Hunting Playbook\n\n`;
      data.entries.filter(([cat]) => ["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","FILE_NAME","FILE_PATH","EMAIL","CVE"].includes(cat)).forEach(([cat, arr]) => {
        const kql = reportQueryLangs.kql ? huntKQL(cat, arr) : null;
        const spl = reportQueryLangs.spl ? huntSPL(cat, arr) : null;
        const aql = reportQueryLangs.aql ? huntAQL(cat, arr) : null;
        const cql = reportQueryLangs.cql ? huntCQL(cat, arr) : null;
        const sigma = reportQueryLangs.sigma ? huntSigma(cat, arr, data.sourceUrl) : null;
        if (!kql && !spl && !aql && !cql && !sigma) return;
        md += `### ${cat}\n\n`;
        if (kql) md += `**Sentinel / Defender XDR (KQL)**\n\n\`\`\`kql\n${kql}\n\`\`\`\n\n`;
        if (spl) md += `**Splunk (SPL)**\n\n\`\`\`spl\n${spl}\n\`\`\`\n\n`;
        if (aql) md += `**QRadar (AQL)**\n\n\`\`\`sql\n${aql}\n\`\`\`\n\n`;
        if (cql) md += `**CrowdStrike Falcon (CQL)**\n\n\`\`\`\n${cql}\n\`\`\`\n\n`;
        if (sigma) md += `**Sigma (Generic / SIEM-agnostic)**\n\n\`\`\`yaml\n${sigma}\n\`\`\`\n\n`;
      });
    }

    if (enabledSections.has("consolidation") && Object.keys(data.mergedHashes).length) {
      md += `## Hash Consolidation\n\n`;
      Object.entries(data.mergedHashes).forEach(([sha256, m]) => {
        md += `**SHA256:** \`${sha256}\`\n\n`;
        m.removed.forEach(r => {
          md += `- **${r.cat}:** \`${r.value}\` — ${r.manual ? "Manually converted" : "Auto-deduplicated"}\n`;
        });
        md += `\n`;
      });
    }

    if (enabledSections.has("glossary")) {
      md += `## Glossary & Source Reference\n\n`;
      md += `- **Kaspersky KSN:** Red = malicious, Yellow = suspicious, Green = clean, Grey = unknown\n`;
      md += `- **VirusTotal:** X/Y detections (engines flagging / total engines)\n`;
      md += `- **AbuseIPDB:** 0–100% confidence score\n`;
      md += `- **Hybrid Analysis:** Falcon Sandbox verdict + threat score 0–100\n`;
      md += `- **Tri.age:** Behavioral score 0–10\n`;
      md += `- **abuse.ch:** ThreatFox / URLhaus / MalwareBazaar community feeds\n`;
      md += `- **OTX:** Pulse count from AlienVault Open Threat Exchange\n`;
      md += `- **CISA KEV:** Confirmed active exploitation in the wild — treated as Malicious\n`;
      md += `- **EPSS:** 0–100% predicted probability of exploitation in the next 30 days\n`;
      md += `- **NVD:** CVSS severity score + description — context only, doesn't drive verdict\n`;
      md += `- **SANS ISC / DShield:** Crowd-sourced attack report count — capped at Suspicious\n`;
      md += `- **TLP:** WHITE = unrestricted, GREEN = community, AMBER = internal, RED = named recipients\n\n`;
    }

    md += `---\n\n_Generated with Intel Extractor ${APP_VERSION} · https://ioc.threatterminal.com_\n`;
    return md;
  };

  const downloadReport = (fmt) => {
    localStorage.setItem("ie_analyst", reportAnalyst);
    localStorage.setItem("ie_org", reportOrg);
    if (fmt === "html") {
      const html = generateReportHTML(reportVariant);
      const suffix = reportVariant === "light" ? "_light" : "";
      downloadBlob(new Blob([html], { type: "text/html;charset=utf-8" }), `intel-extractor-report_${reportId}${suffix}.html`);
    } else if (fmt === "md") {
      const md = generateReportMarkdown();
      downloadBlob(new Blob([md], { type: "text/markdown;charset=utf-8" }), `intel-extractor-report_${reportId}.md`);
    } else if (fmt === "copy-md") {
      const md = generateReportMarkdown();
      copyText(md, "report-md");
    } else if (fmt === "print") {
      // Print respects the selected variant (dark/light) like the other exports
      const html = generateReportHTML(reportVariant);
      const w = window.open("", "_blank");
      w.document.write(html);
      w.document.close();
      setTimeout(() => w.print(), 500);
    }
  };


  const exportTypeCSV = (cat, arr) => {
    const shown = proc(arr, cat);
    const rows = [["Type", "IOC", ...ENRICH_HEADERS], ...arr.map((orig, i) => [cat, shown[i], ...enrichVals(enrichRow(cat, orig))])];
    downloadBlob(new Blob([toCSV(rows)], { type: "text/csv;charset=utf-8" }), `${cat.toLowerCase()}_iocs.csv`);
  };
  const exportTypeXLSX = (cat, arr) => {
    const shown = proc(arr, cat);
    const rows = [["IOC", ...ENRICH_HEADERS], ...arr.map((orig, i) => [shown[i], ...enrichVals(enrichRow(cat, orig))])];
    downloadBlob(buildWorkbook([{ name: cat, rows }]), `${cat.toLowerCase()}_iocs.xlsx`);
  };

  const rootStyle = {
    minHeight: "100vh", color: "#efecf8", backgroundColor: "#08070e",
    backgroundImage:
      "radial-gradient(1100px 520px at 88% -12%, rgba(224,85,58,0.10), transparent 62%)," +
      "radial-gradient(1000px 560px at -5% -8%, rgba(70,16,107,0.32), transparent 60%)",
  };
  const panel = { backgroundColor: "rgba(15,13,25,0.82)", border: "1px solid rgba(132,116,190,0.18)", borderRadius: 14 };

  return (
    <div style={rootStyle} className="ie-root">
      {/* Report Builder Modal */}
      {reportOpen && (
        <div style={{
          position: "fixed", inset: 0, zIndex: 10000,
          background: "rgba(0,0,0,0.75)", backdropFilter: "blur(8px)",
          display: "flex", alignItems: "center", justifyContent: "center",
          padding: "clamp(8px, 2vw, 20px)",
        }} onClick={(e) => { if (e.target === e.currentTarget) setReportOpen(false); }}>
          <div style={{
            background: "#0b0914", border: "1px solid rgba(252,165,10,0.3)", borderRadius: 16,
            width: "100%", maxWidth: 1280, maxHeight: "92vh",
            display: "flex", flexDirection: "column",
            boxShadow: "0 0 60px rgba(252,165,10,0.15)",
            overflow: "hidden",
          }}>
            {/* Modal Header */}
            <div style={{
              display: "flex", alignItems: "center", justifyContent: "space-between",
              padding: "18px 24px", borderBottom: "1px solid rgba(132,116,190,0.15)",
              background: "linear-gradient(90deg, rgba(205,184,255,0.06), transparent)",
            }}>
              <div className="flex items-center gap-3">
                <div style={{
                  width: 36, height: 36, borderRadius: 10,
                  display: "flex", alignItems: "center", justifyContent: "center",
                  background: "rgba(205,184,255,0.1)", border: "1px solid rgba(205,184,255,0.35)",
                }}>
                  <FileBarChart size={18} style={{ color: "#cdb8ff" }} />
                </div>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16, fontWeight: 700, color: "#f4f1fb", letterSpacing: "-0.3px" }}>Threat Intelligence Report Builder</h2>
                  <p style={{ margin: 0, fontSize: 10, color: "#6a6385", letterSpacing: 1.5, marginTop: 2 }}>
                    {filterActive ? `${viewTotal} OF ${total}` : total} INDICATORS{filterActive ? " (FILTERED)" : ""} · {viewEntries.length} TYPES · REPORT ID {reportRefNum || reportId}
                  </p>
                </div>
              </div>
              <button onClick={() => setReportOpen(false)}
                style={{
                  padding: 8, background: "rgba(132,116,190,0.06)", border: "1px solid rgba(132,116,190,0.2)",
                  borderRadius: 8, color: "#8b84a6", cursor: "pointer",
                }}>
                <X size={16} />
              </button>
            </div>

            {/* Variant Toggle — prominent, at top so analysts see it */}
            <div style={{
              padding: "14px 24px", borderBottom: "1px solid rgba(132,116,190,0.15)",
              display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap",
              background: "rgba(15,13,25,0.5)",
            }}>
              <span style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#8b84a6" }}>REPORT VARIANT</span>
              <div style={{ display: "flex", gap: 6, background: "rgba(0,0,0,0.4)", padding: 4, borderRadius: 10, border: "1px solid rgba(132,116,190,0.15)" }}>
                <button onClick={() => setReportVariant("dark")}
                  style={{
                    display: "flex", alignItems: "center", gap: 8, padding: "8px 16px",
                    background: reportVariant === "dark" ? "linear-gradient(135deg, #fca50a, #0088a8)" : "transparent",
                    color: reportVariant === "dark" ? "#160b02" : "#8b84a6",
                    border: "none", borderRadius: 6,
                    fontSize: 12, fontWeight: 700, cursor: "pointer",
                    boxShadow: reportVariant === "dark" ? "0 0 14px rgba(252,165,10,0.3)" : "none",
                  }}>
                  <Moon size={12} style={{ display: "inline-block", verticalAlign: "-2px" }} /> DARK <span style={{ opacity: 0.7, fontSize: 10, marginLeft: 4 }}>for sharing</span>
                </button>
                <button onClick={() => setReportVariant("light")}
                  style={{
                    display: "flex", alignItems: "center", gap: 8, padding: "8px 16px",
                    background: reportVariant === "light" ? "linear-gradient(135deg, #fcb045, #f0a030)" : "transparent",
                    color: reportVariant === "light" ? "#160b02" : "#8b84a6",
                    border: "none", borderRadius: 6,
                    fontSize: 12, fontWeight: 700, cursor: "pointer",
                    boxShadow: reportVariant === "light" ? "0 0 14px rgba(252,176,69,0.3)" : "none",
                  }}>
                  <Sun size={12} style={{ display: "inline-block", verticalAlign: "-2px" }} /> LIGHT <span style={{ opacity: 0.7, fontSize: 10, marginLeft: 4 }}>for printing</span>
                </button>
              </div>
              <span style={{ fontSize: 10, color: "#6a6385", flex: 1, textAlign: "right" }}>
                {reportVariant === "dark" ? "Dark theme — cyber aesthetic, best for viewing on screen or Slack" : "Light theme — clean white background, best for printing or attachment to formal reports"}
              </span>
            </div>

            {/* Modal Body */}
            <div className="grid grid-cols-1 auto-rows-max lg:auto-rows-auto lg:grid-cols-[240px_1fr_320px] flex-1 min-h-0 overflow-y-auto lg:overflow-hidden">

              {/* Left: Template Presets */}
              <div style={{ padding: 18, borderRight: "1px solid rgba(132,116,190,0.15)", overflowY: "auto" }}>
                <div style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#6a6385", marginBottom: 12 }}>PRESETS</div>
                {[
                  { id: "full", name: "Full Investigation", desc: "Everything included", audience: "COMPREHENSIVE", icon: BarChart3 },
                  { id: "exec", name: "Executive Summary", desc: "Cover + Executive + Glossary", audience: "LEADERSHIP", icon: ClipboardList },
                  { id: "technical", name: "Technical IOC", desc: "IOC tables + Consolidation", audience: "SOC", icon: Search },
                  { id: "mitre", name: "MITRE ATT&CK", desc: "Techniques heatmap", audience: "ANALYSTS", icon: Target },
                  { id: "hunting", name: "Hunting Playbook", desc: "SIEM/EDR queries", audience: "HUNTERS", icon: Fish },
                ].map(t => (
                  <button key={t.id} onClick={() => applyTemplate(t.id)}
                    style={{
                      display: "block", width: "100%", textAlign: "left",
                      padding: "10px 12px", marginBottom: 6,
                      background: reportTemplate === t.id ? "rgba(205,184,255,0.1)" : "rgba(15,13,25,0.4)",
                      border: `1px solid ${reportTemplate === t.id ? "rgba(205,184,255,0.5)" : "rgba(132,116,190,0.15)"}`,
                      borderRadius: 8,
                      cursor: "pointer",
                      boxShadow: reportTemplate === t.id ? "0 0 12px rgba(205,184,255,0.2)" : "none",
                    }}>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 3 }}>
                      <t.icon size={14} />
                      <span style={{ fontSize: 8, fontWeight: 800, letterSpacing: 1.2, color: reportTemplate === t.id ? "#cdb8ff" : "#6a6385" }}>{t.audience}</span>
                    </div>
                    <div style={{ fontSize: 11, fontWeight: 700, color: reportTemplate === t.id ? "#f4f1fb" : "#d9d3ef", marginBottom: 2 }}>{t.name}</div>
                    <div style={{ fontSize: 9, color: "#8b84a6", lineHeight: 1.4 }}>{t.desc}</div>
                  </button>
                ))}
                <div style={{
                  marginTop: 14, padding: "10px 12px",
                  background: "rgba(15,13,25,0.5)", border: "1px dashed rgba(132,116,190,0.2)",
                  borderRadius: 6, fontSize: 9, color: "#8b84a6", lineHeight: 1.5,
                }}>
                  Presets pre-configure sections. Fine-tune in <strong style={{ color: "#d9d3ef" }}>Sections</strong> &amp; <strong style={{ color: "#d9d3ef" }}>Content</strong> tabs.
                </div>
              </div>

              {/* Center: Preview */}
              <div className="min-h-[70vh] lg:min-h-0" style={{ padding: 0, overflow: "hidden", display: "flex", flexDirection: "column", background: reportVariant === "light" ? "#ffffff" : "#08070e" }}>
                <div style={{
                  padding: "10px 16px", borderBottom: "1px solid rgba(132,116,190,0.15)",
                  fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#8b84a6",
                  display: "flex", justifyContent: "space-between", alignItems: "center",
                  background: "rgba(15,13,25,0.4)",
                }}>
                  <span>LIVE PREVIEW</span>
                  <span style={{ color: reportVariant === "dark" ? "#fca50a" : "#f0a030" }}>
                    {reportVariant === "dark" ? "DARK VARIANT" : "LIGHT VARIANT"}
                  </span>
                </div>
                <iframe
                  ref={reportPreviewRef}
                  srcDoc={generateReportHTML(reportVariant)}
                  onLoad={handleReportPreviewLoad}
                  style={{ flex: 1, border: "none", background: reportVariant === "light" ? "#ffffff" : "#08070e" }}
                  title="Report Preview"
                />
              </div>

              {/* Right: Tabbed configuration */}
              <div className="lg:min-h-0" style={{ borderLeft: "1px solid rgba(132,116,190,0.15)", display: "flex", flexDirection: "column", overflow: "hidden" }}>
                {/* Tab bar */}
                <div style={{ display: "flex", borderBottom: "1px solid rgba(132,116,190,0.15)" }}>
                  {[
                    { id: "metadata", label: "Metadata" },
                    { id: "sections", label: "Sections" },
                    { id: "content", label: "Content" },
                  ].map(t => (
                    <button key={t.id} onClick={() => setReportTab(t.id)}
                      style={{
                        flex: 1, padding: "10px 8px",
                        background: reportTab === t.id ? "rgba(252,165,10,0.08)" : "transparent",
                        color: reportTab === t.id ? "#fca50a" : "#8b84a6",
                        border: "none",
                        borderBottom: `2px solid ${reportTab === t.id ? "#fca50a" : "transparent"}`,
                        fontSize: 10, fontWeight: 800, letterSpacing: 1.5,
                        cursor: "pointer",
                      }}>
                      {t.label.toUpperCase()}
                    </button>
                  ))}
                </div>

                <div style={{ flex: 1, overflowY: "auto", padding: 16 }}>

                  {reportTab === "metadata" && (
                    <>
                      <div style={{ marginBottom: 14 }}>
                        <label style={{ fontSize: 10, color: "#8b84a6", display: "block", marginBottom: 4, letterSpacing: 1 }}>ANALYST NAME</label>
                        <input value={reportAnalyst} onChange={(e) => setReportAnalyst(e.target.value)} placeholder="Your name"
                          style={{
                            width: "100%", padding: "8px 10px", fontSize: 12,
                            background: "rgba(0,0,0,0.4)", border: "1px solid rgba(132,116,190,0.25)",
                            borderRadius: 6, color: "#efecf8", fontFamily: "inherit",
                          }} />
                      </div>

                      <div style={{ marginBottom: 14 }}>
                        <label style={{ fontSize: 10, color: "#8b84a6", display: "block", marginBottom: 4, letterSpacing: 1 }}>ORGANIZATION</label>
                        <input value={reportOrg} onChange={(e) => setReportOrg(e.target.value)} placeholder="Company or team"
                          style={{
                            width: "100%", padding: "8px 10px", fontSize: 12,
                            background: "rgba(0,0,0,0.4)", border: "1px solid rgba(132,116,190,0.25)",
                            borderRadius: 6, color: "#efecf8", fontFamily: "inherit",
                          }} />
                      </div>

                      <div style={{ marginBottom: 14 }}>
                        <label style={{ fontSize: 10, color: "#8b84a6", display: "block", marginBottom: 4, letterSpacing: 1 }}>REFERENCE NUMBER (OPTIONAL)</label>
                        <input value={reportRefNum} onChange={(e) => setReportRefNum(e.target.value)} placeholder={`Auto: ${reportId}`}
                          style={{
                            width: "100%", padding: "8px 10px", fontSize: 12,
                            background: "rgba(0,0,0,0.4)", border: "1px solid rgba(132,116,190,0.25)",
                            borderRadius: 6, color: "#efecf8", fontFamily: "inherit",
                          }} />
                      </div>

                      <div style={{ marginBottom: 14 }}>
                        <label style={{ fontSize: 10, color: "#8b84a6", display: "block", marginBottom: 6, letterSpacing: 1 }}>TLP MARKING</label>
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 4 }}>
                          {[
                            { v: "WHITE", c: "#ffffff", bg: "rgba(255,255,255,0.08)" },
                            { v: "GREEN", c: "#3ee0a1", bg: "rgba(62,224,161,0.1)" },
                            { v: "AMBER", c: "#fcb045", bg: "rgba(252,176,69,0.1)" },
                            { v: "RED", c: "#f2545b", bg: "rgba(242,84,91,0.12)" },
                          ].map(t => (
                            <button key={t.v} onClick={() => setReportTLP(t.v)}
                              style={{
                                padding: "6px 4px", fontSize: 9, fontWeight: 800, letterSpacing: 1,
                                background: reportTLP === t.v ? t.bg : "rgba(15,13,25,0.4)",
                                border: `1px solid ${reportTLP === t.v ? t.c : "rgba(132,116,190,0.2)"}`,
                                borderRadius: 5,
                                color: reportTLP === t.v ? t.c : "#8b84a6",
                                cursor: "pointer",
                              }}>{t.v}</button>
                          ))}
                        </div>
                      </div>

                      <div style={{ marginBottom: 14 }}>
                        <label style={{ fontSize: 10, color: "#8b84a6", display: "block", marginBottom: 4, letterSpacing: 1 }}>WATERMARK (OPTIONAL)</label>
                        <input value={reportWatermark} onChange={(e) => setReportWatermark(e.target.value)} placeholder="e.g. DRAFT, INTERNAL"
                          style={{
                            width: "100%", padding: "8px 10px", fontSize: 12,
                            background: "rgba(0,0,0,0.4)", border: "1px solid rgba(132,116,190,0.25)",
                            borderRadius: 6, color: "#efecf8", fontFamily: "inherit",
                          }} />
                      </div>
                    </>
                  )}

                  {reportTab === "sections" && (
                    <>
                      <div style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#6a6385", marginBottom: 8 }}>REPORT SECTIONS</div>
                      <div style={{ fontSize: 9, color: "#8b84a6", marginBottom: 14, lineHeight: 1.5 }}>
                        Toggle sections on/off. Use arrows to reorder. Click a section name to jump the preview to it.
                      </div>
                      {reportSections.map((s, idx) => (
                        <div key={s.id}
                          onClick={() => scrollToReportSection(s.id)}
                          title="Jump to this section in the preview"
                          style={{
                          display: "flex", alignItems: "center", gap: 6,
                          padding: "8px 10px", marginBottom: 6,
                          background: s.enabled ? "rgba(252,165,10,0.05)" : "rgba(15,13,25,0.3)",
                          border: `1px solid ${s.enabled ? "rgba(252,165,10,0.2)" : "rgba(132,116,190,0.1)"}`,
                          borderRadius: 6, cursor: "pointer",
                        }}>
                          <label style={{ display: "flex", alignItems: "center", gap: 8, flex: 1, cursor: "pointer" }}
                            onClick={(e) => e.stopPropagation()}>
                            <span role="checkbox" aria-checked={s.enabled} onClick={() => toggleSection(s.id)}
                              style={{
                                width: 14, height: 14, borderRadius: 3, flexShrink: 0, cursor: "pointer",
                                display: "flex", alignItems: "center", justifyContent: "center",
                                background: s.enabled ? "#fca50a" : "transparent",
                                border: `1px solid ${s.enabled ? "#fca50a" : "rgba(132,116,190,0.5)"}`,
                              }}>
                              {s.enabled && <Check size={10} strokeWidth={3} style={{ color: "#160b02" }} />}
                            </span>
                            <span style={{ fontSize: 11, color: s.enabled ? "#efecf8" : "#8b84a6", fontWeight: 600 }}>{s.name}</span>
                          </label>
                          <button onClick={(e) => { e.stopPropagation(); moveSection(idx, -1); }} disabled={idx === 0}
                            title="Move up"
                            style={{
                              padding: 3, background: "rgba(132,116,190,0.08)", border: "1px solid rgba(132,116,190,0.2)",
                              borderRadius: 4, color: idx === 0 ? "#3c3654" : "#8b84a6",
                              cursor: idx === 0 ? "not-allowed" : "pointer", fontSize: 10,
                            }}>▲</button>
                          <button onClick={(e) => { e.stopPropagation(); moveSection(idx, 1); }} disabled={idx === reportSections.length - 1}
                            title="Move down"
                            style={{
                              padding: 3, background: "rgba(132,116,190,0.08)", border: "1px solid rgba(132,116,190,0.2)",
                              borderRadius: 4, color: idx === reportSections.length - 1 ? "#3c3654" : "#8b84a6",
                              cursor: idx === reportSections.length - 1 ? "not-allowed" : "pointer", fontSize: 10,
                            }}>▼</button>
                        </div>
                      ))}
                    </>
                  )}

                  {reportTab === "content" && (
                    <>
                      <div style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#6a6385", marginBottom: 8 }}>IOC TYPES TO INCLUDE</div>
                      <div style={{ fontSize: 9, color: "#8b84a6", marginBottom: 12, lineHeight: 1.5 }}>
                        Applies globally — filters IOCs in Technical Report and Hunting Playbook.
                      </div>
                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4, marginBottom: 20 }}>
                        {entries.map(([cat, arr]) => {
                          const on = reportIocTypes[cat] !== false;
                          const cc = colorFor(cat);
                          return (
                            <label key={cat} style={{
                              display: "flex", alignItems: "center", gap: 6,
                              padding: "5px 8px",
                              background: on ? `${cc}18` : "rgba(15,13,25,0.4)",
                              border: `1px solid ${on ? `${cc}55` : "rgba(132,116,190,0.15)"}`,
                              borderRadius: 5, cursor: "pointer",
                            }}>
                              <input type="checkbox" checked={on} onChange={() => toggleReportIocType(cat)}
                                style={{ accentColor: cc, cursor: "pointer" }} />
                              <span style={{ fontSize: 10, color: on ? cc : "#8b84a6", fontWeight: 700, letterSpacing: 0.5 }}>{cat}</span>
                              <span style={{ fontSize: 9, color: "#6a6385", marginLeft: "auto" }}>{arr.length}</span>
                            </label>
                          );
                        })}
                      </div>

                      <div style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#6a6385", marginBottom: 8 }}>HUNTING QUERY LANGUAGES</div>
                      <div style={{ fontSize: 9, color: "#8b84a6", marginBottom: 12, lineHeight: 1.5 }}>
                        Which SIEM/EDR queries appear in the Hunting Playbook.
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: 5, marginBottom: 20 }}>
                        {[
                          { k: "kql", name: "Sentinel / Defender XDR (KQL)" },
                          { k: "spl", name: "Splunk (SPL)" },
                          { k: "aql", name: "IBM QRadar (AQL)" },
                          { k: "cql", name: "CrowdStrike Falcon (CQL)" },
                          { k: "sigma", name: "Sigma (Generic / SIEM-agnostic)" },
                        ].map(q => (
                          <label key={q.k} style={{
                            display: "flex", alignItems: "center", gap: 8,
                            padding: "7px 10px",
                            background: reportQueryLangs[q.k] ? "rgba(205,184,255,0.08)" : "rgba(15,13,25,0.4)",
                            border: `1px solid ${reportQueryLangs[q.k] ? "rgba(205,184,255,0.35)" : "rgba(132,116,190,0.15)"}`,
                            borderRadius: 6, cursor: "pointer",
                          }}>
                            <input type="checkbox" checked={reportQueryLangs[q.k]} onChange={() => toggleReportQueryLang(q.k)}
                              style={{ accentColor: "#cdb8ff", cursor: "pointer" }} />
                            <span style={{ fontSize: 11, color: reportQueryLangs[q.k] ? "#efecf8" : "#8b84a6", fontWeight: 600 }}>{q.name}</span>
                          </label>
                        ))}
                      </div>
                    </>
                  )}
                </div>

                {/* Export buttons — always visible at bottom */}
                <div style={{ padding: 14, borderTop: "1px solid rgba(132,116,190,0.15)", background: "rgba(15,13,25,0.5)" }}>
                  <div style={{ fontSize: 10, fontWeight: 800, letterSpacing: 2, color: "#6a6385", marginBottom: 8 }}>EXPORT</div>

                  <button onClick={() => downloadReport("print")}
                    style={{
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                      width: "100%", padding: "10px 14px", marginBottom: 6,
                      background: "#fca50a", border: "none", borderRadius: 8,
                      color: "#160b02", fontWeight: 700, fontSize: 12,
                      cursor: "pointer", boxShadow: "0 0 18px rgba(252,165,10,0.35)",
                    }}>
                    <FileText size={14} /> Print / Save as PDF
                  </button>

                  <button onClick={() => downloadReport("html")}
                    style={{
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                      width: "100%", padding: "9px 14px", marginBottom: 6,
                      background: "rgba(205,184,255,0.1)", border: "1px solid rgba(205,184,255,0.4)",
                      borderRadius: 8, color: "#cdb8ff", fontWeight: 700, fontSize: 11,
                      cursor: "pointer",
                    }}>
                    <Download size={13} /> Download HTML ({reportVariant})
                  </button>

                  <button onClick={() => downloadReport("md")}
                    style={{
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                      width: "100%", padding: "9px 14px", marginBottom: 6,
                      background: "rgba(62,224,161,0.08)", border: "1px solid rgba(62,224,161,0.4)",
                      borderRadius: 8, color: "#3ee0a1", fontWeight: 700, fontSize: 11,
                      cursor: "pointer",
                    }}>
                    <Download size={13} /> Download Markdown
                  </button>

                  <button onClick={() => downloadReport("copy-md")}
                    style={{
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                      width: "100%", padding: "8px 14px",
                      background: "rgba(132,116,190,0.06)", border: "1px solid rgba(132,116,190,0.25)",
                      borderRadius: 8, color: "#8b84a6", fontWeight: 600, fontSize: 10,
                      cursor: "pointer",
                    }}>
                    <Copy size={11} /> {copied === "report-md" ? "Copied!" : "Copy Markdown"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Hash dedup toasts — fixed position, cannot be missed */}
      {dedupToasts.length > 0 && (
        <div style={{
          position: "fixed", top: 24, left: "50%", transform: "translateX(-50%)",
          zIndex: 9999, display: "flex", flexDirection: "column", gap: 8,
          pointerEvents: "none",
        }}>
          {dedupToasts.map(t => (
            <div key={t.id} style={{
              background: "rgba(15,13,25,0.95)",
              border: "1px solid rgba(252,165,10,0.6)",
              borderRadius: 12,
              padding: "12px 18px",
              boxShadow: "0 0 32px rgba(252,165,10,0.35), 0 8px 24px rgba(0,0,0,0.6)",
              backdropFilter: "blur(8px)",
              animation: "toastSlide 3s ease-out forwards",
              minWidth: 340,
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{
                  fontSize: 20, lineHeight: 1,
                  filter: "drop-shadow(0 0 8px rgba(252,165,10,0.8))",
                }}><LinkIcon size={20} /></span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ color: "#fca50a", fontSize: 11, fontWeight: 700, letterSpacing: "0.06em", textTransform: "uppercase", marginBottom: 2 }}>
                    Hash consolidated → SHA256
                  </div>
                  <div style={{ color: "#8b84a6", fontSize: 10, fontFamily: "monospace" }}>
                    <span style={{ color: "#cdb8ff", fontWeight: 700 }}>{t.fromCat}</span> {t.fromValue.slice(0, 20)}…
                  </div>
                  <div style={{ color: "#8b84a6", fontSize: 10, fontFamily: "monospace" }}>
                    → <span style={{ color: "#3ee0a1" }}>SHA256</span> {t.toValue.slice(0, 20)}…
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
      <style>{`
        .ie-root { font-family: "Sora", system-ui, -apple-system, "Segoe UI", sans-serif; -webkit-font-smoothing: antialiased; }
        .ie-root .ie-mono, .ie-root textarea, .ie-root input, .ie-root code, .ie-root pre { font-family: "JetBrains Mono", ui-monospace, "Cascadia Code", Consolas, monospace; }
        .ie-root .ie-label { font-family: "Martian Mono", "JetBrains Mono", ui-monospace, monospace; }
        .ie-root ::selection { background: rgba(252,165,10,0.32); color: #fff; }
        .ie-root button:focus-visible, .ie-root a:focus-visible, .ie-root input:focus-visible, .ie-root textarea:focus-visible { outline: 2px solid #fca50a; outline-offset: 2px; }
        * { scrollbar-width: thin; scrollbar-color: #5b2a8a #08070e; }
        *::-webkit-scrollbar { width: 10px; height: 10px; }
        *::-webkit-scrollbar-track { background: #08070e; border-radius: 8px; }
        *::-webkit-scrollbar-thumb { background: linear-gradient(180deg, #982c68, #46106b); border-radius: 8px; border: 2px solid #08070e; }
        *::-webkit-scrollbar-thumb:hover { background: #982c68; }
        *::-webkit-scrollbar-corner { background: #08070e; }
        .ie-orb { width: 30px; height: 30px; border-radius: 50%; position: relative;
          background: conic-gradient(from 210deg, #46106b, #982c68, #e0553a, #fca50a, #fcffa4, #46106b); }
        .ie-orb::after { content: ""; position: absolute; inset: 7px; border-radius: 50%; background: #08070e; }
        /* Indicator detail chips: a fixed corner radius reads as a clean pill on one line and a tidy
           rounded rectangle when the text wraps (rounded-full = 9999px turned wrapped chips into blobs). */
        .ie-detail .rounded-full { border-radius: 12px; }
        /* One fixed line height for every chip, so 12px and 11px chips (and +Add buttons) are the same height. */
        .ie-detail [class*="rounded"][class*="py-0.5"] { line-height: 19px; }
        .ie-detail { line-height: 1.5; }
        .ie-detail b, .ie-detail .font-bold { color: inherit; }
        .ie-detail .rounded-full:has(> .animate-spin) { display: inline-flex; align-items: center; gap: 4px; }
        .sitroom-sonar { position: absolute; inset: 0; pointer-events: none; }
        .sitroom-sonar i {
          position: absolute; inset: 0; border-radius: 50%; border: 1.4px solid #fca50a;
          opacity: 0; animation: sitroomPing 4.2s cubic-bezier(.2,.6,.4,1) infinite;
        }
        .sitroom-sonar i:nth-child(2) { animation-delay: 1.4s; }
        .sitroom-sonar i:nth-child(3) { animation-delay: 2.8s; }
        @keyframes sitroomPing { 0% { transform: scale(1); opacity: .55; } 100% { transform: scale(6.5); opacity: 0; } }
        @media (prefers-reduced-motion: reduce) { .sitroom-sonar i { animation: none; opacity: 0; } }
      `}</style>
      <div className="w-full px-4 py-6 sm:px-6 lg:px-8">
        {!tokenBannerDismissed && expiringTokens.length > 0 && (() => {
          const mostUrgent = expiringTokens.reduce((a, b) => (a.daysLeft <= b.daysLeft ? a : b));
          const isCritical = mostUrgent.daysLeft <= 7;
          const isExpired = mostUrgent.daysLeft < 0;
          const color = isExpired || isCritical ? "#f2545b" : "#f5b53a";
          const bg = isExpired || isCritical ? "rgba(242,84,91,0.10)" : "rgba(245,181,58,0.10)";
          const border = isExpired || isCritical ? "rgba(242,84,91,0.4)" : "rgba(245,181,58,0.4)";
          return (
            <div className="mb-4 rounded-xl px-4 py-3 flex items-start gap-3 flex-wrap"
              style={{ backgroundColor: bg, border: `1px solid ${border}`, color }}>
              <span className="text-lg leading-none"><AlertTriangle size={18} /></span>
              <div className="flex-1 min-w-0">
                <div className="text-sm font-semibold mb-1">
                  {expiringTokens.length === 1
                    ? isExpired
                      ? `${mostUrgent.label} token has expired (${Math.abs(mostUrgent.daysLeft)} days ago)`
                      : `${mostUrgent.label} token expires in ${mostUrgent.daysLeft} day${mostUrgent.daysLeft !== 1 ? "s" : ""}`
                    : `${expiringTokens.length} API tokens are near expiry`}
                </div>
                <div className="text-xs opacity-90 flex flex-wrap gap-x-3 gap-y-1">
                  {expiringTokens.map((t) => (
                    <span key={t.label}>
                      <span className="font-semibold">{t.label}</span>: {t.daysLeft < 0 ? `expired ${Math.abs(t.daysLeft)}d ago` : `${t.daysLeft}d left`} · <a href={t.portal} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline" }}>renew</a>
                    </span>
                  ))}
                </div>
                <div className="text-[10px] opacity-70 mt-1">
                  After renewing, update <code style={{ fontFamily: "monospace" }}>*_TOKEN_ISSUED</code> in the Cloudflare Worker variables.
                </div>
              </div>
              <button onClick={() => setTokenBannerDismissed(true)}
                className="rounded-md p-1 opacity-60 hover:opacity-100 shrink-0"
                title="Hide until next reload">
                <X size={14} />
              </button>
            </div>
          );
        })()}
        <div style={{ position: "relative", zIndex: 0 }}>
        <div className="relative flex items-start gap-3 mb-5 flex-wrap">
          <button onClick={goHome} title="Back to home" aria-label="Back to home"
            className="relative flex h-11 w-11 items-center justify-center shrink-0"
            style={{ background: "none", border: "none", cursor: "pointer" }}>
            <span className="ie-orb" aria-hidden="true"></span>
          </button>
          <div className="min-w-0">
            <h1 className="text-xl sm:text-[22px] font-bold" style={{ color: "#f4f1fb", letterSpacing: "-0.02em" }}>
              <button onClick={goHome} title="Back to home" style={{ color: "inherit", background: "none", border: "none", padding: 0, font: "inherit", cursor: "pointer", textShadow: "inherit" }}>
                Intel Extractor
              </button>
            </h1>
            <p className="text-[11.5px] flex items-center gap-2" style={{ color: "#8b84a6", marginTop: "1px" }}>
              Extract · Enrich · Hunt
              <span className="ie-label rounded-full px-2 py-px text-[9.5px]" style={{ color: "#b4acd0", border: "1px solid rgba(132,116,190,0.3)" }}>{APP_VERSION}</span>
            </p>
          </div>
          <div className="sm:ml-auto flex flex-col sm:items-end gap-1.5">
            <p className="text-xs" style={{ color: "#8b84a6" }}>
              <span style={{ color: "#f4f1fb", fontWeight: 700 }}>Aamir Muhammad</span>
              <span style={{ color: "#6a6385" }}> · Threat Hunter | Incident Responder</span>
            </p>
            <div className="flex flex-wrap gap-1.5 sm:justify-end">
              <a href="https://www.linkedin.com/in/aamirmohammad/" target="_blank" rel="noreferrer noopener"
                className="flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
                style={{ color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)", backgroundColor: "rgba(185,165,255,0.06)" }}>
                <Linkedin size={13} /> LinkedIn
              </a>
              <a href="https://github.com/Aamir-Muhammad/CrowdStrike-Queries" target="_blank" rel="noreferrer noopener"
                title="CrowdStrike hunting queries on GitHub"
                className="flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
                style={{ color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)", backgroundColor: "rgba(185,165,255,0.06)" }}>
                <Github size={13} /><Target size={13} /> CrowdStrike Queries
              </a>
              <a href="https://github.com/Aamir-Muhammad/KQL-Queries" target="_blank" rel="noreferrer noopener"
                title="Defender XDR hunting queries on GitHub"
                className="flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
                style={{ color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)", backgroundColor: "rgba(185,165,255,0.06)" }}>
                <Github size={13} /><ShieldCheck size={13} /> Defender XDR Queries
              </a>
            </div>
          </div>
        </div>

        {total > 0 && (<>
        <div className="flex items-center gap-3 mb-4 py-3 flex-wrap" style={{ borderBottom: "1px solid rgba(132,116,190,0.08)" }}>
          <span className="text-3xl font-semibold tabular-nums" style={{ color: "#f4f1fb", letterSpacing: "-0.03em" }}>{total}</span>
          <span className="text-[10px] uppercase" style={{ color: "#6a6385", letterSpacing: "1.5px" }}>indicators</span>
          <div className="shrink-0" style={{ width: "1px", height: "28px", background: "rgba(132,116,190,0.15)" }}></div>
          <span className="text-3xl font-semibold tabular-nums" style={{ color: "#f4f1fb", letterSpacing: "-0.03em" }}>{entries.length}</span>
          <span className="text-[10px] uppercase" style={{ color: "#6a6385", letterSpacing: "1.5px" }}>types</span>
          <div className="flex items-center gap-2 flex-wrap w-full sm:w-auto sm:ml-auto">
            <button onClick={() => { setCondensed((v) => !v); setRowOverride({}); setCardCondensed({}); }}
              title={condensed ? "Expand all enrichment sections" : "Collapse to verdicts only"}
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] font-medium"
              style={{
                color: condensed ? "#160b02" : "#cdb8ff",
                backgroundColor: condensed ? "#cdb8ff" : "rgba(205,184,255,0.14)",
                border: `1px solid rgba(205,184,255,${condensed ? "1" : "0.55"})`,
              }}>
              {condensed ? "Expand" : "Compact"}
            </button>
            <button onClick={() => setDefangAll((v) => !v)}
              title="Defang every IOC type at once"
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] font-medium"
              style={{
                color: defangAll ? "#160b02" : "#fcb045",
                backgroundColor: defangAll ? "#fcb045" : "rgba(252,176,69,0.14)",
                border: `1px solid rgba(252,176,69,${defangAll ? "1" : "0.55"})`,
              }}>
              <ShieldOff size={15} /> {defangAll ? "Defanged" : "Defang"}
            </button>
            <button onClick={() => { setShowAddArticle((v) => !v); setShowAddCustom(false); }}
              title="Fetch another article and merge its IOCs into these results, without losing what's already here"
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] font-medium"
              style={{
                color: showAddArticle ? "#160b02" : "#fca50a",
                backgroundColor: showAddArticle ? "#fca50a" : "rgba(252,165,10,0.14)",
                border: `1px solid rgba(252,165,10,${showAddArticle ? "1" : "0.55"})`,
              }}>
              <Globe size={15} /> Add Article
            </button>
            <button onClick={() => { setShowAddCustom((v) => !v); setShowAddArticle(false); }}
              title="Paste additional IOCs and merge them into these results"
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] font-medium"
              style={{
                color: showAddCustom ? "#160b02" : "#b9a5ff",
                backgroundColor: showAddCustom ? "#b9a5ff" : "rgba(185,165,255,0.14)",
                border: `1px solid rgba(185,165,255,${showAddCustom ? "1" : "0.55"})`,
              }}>
              <Wand2 size={15} /> Add IOCs
            </button>
            <div className="shrink-0" style={{ width: "1px", height: "28px", background: "rgba(132,116,190,0.15)" }}></div>
            <GButton onClick={exportAllCSV} disabled={!total} color="#3ee0a1" icon={<Download size={15} />}>CSV</GButton>
            <GButton onClick={exportAllXLSX} disabled={!total} color="#fca50a" icon={<Download size={15} />}>XLSX</GButton>
            <button onClick={() => setReportOpen(true)} disabled={!total}
              title="Generate professional threat intelligence report (HTML / Markdown / PDF)"
              className="flex items-center gap-1.5 rounded-full px-4 py-1.5 text-[13px] font-semibold transition-opacity"
              style={{
                color: "#160b02",
                background: "linear-gradient(90deg, #e0553a, #fca50a)",
                border: "1px solid transparent",
                boxShadow: "none",
                opacity: !total ? 0.4 : 1,
                cursor: !total ? "not-allowed" : "pointer",
              }}>
              <FileBarChart size={15} /> Report
            </button>
          </div>
        </div>

        {articleSources.length > 1 && (
          <div className="flex items-center gap-1.5 flex-wrap mb-3 -mt-2 text-[10px]" style={{ color: "#6a6385" }}>
            <span className="uppercase" style={{ letterSpacing: "1px" }}>Sources:</span>
            {articleSources.map((s, i) => (
              <span key={i} className="rounded-full px-2 py-0.5" title={s.url}
                style={{ color: i === 0 ? "#fca50a" : "#b9a5ff", backgroundColor: i === 0 ? "rgba(252,165,10,0.10)" : "rgba(185,165,255,0.10)", border: `1px solid ${i === 0 ? "rgba(252,165,10,0.3)" : "rgba(185,165,255,0.3)"}` }}>
                {s.label}{i === 0 ? " (AI summary source)" : ""}
              </span>
            ))}
          </div>
        )}

        {showAddArticle && (
          <div className="rounded-xl p-4 mb-4 flex flex-col gap-2" style={{ background: "rgba(252,165,10,0.06)", border: "1px solid rgba(252,165,10,0.3)" }}>
            <div className="text-xs font-bold flex items-center gap-1.5" style={{ color: "#fca50a" }}><Globe size={14} /> Add Another Article</div>
            <div className="text-[11px]" style={{ color: "#8b84a6" }}>Fetches and merges a second article's IOCs into the current results. The AI summary keeps referring to {articleSources[0]?.label || "Article 1"}.</div>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                value={addArticleUrl}
                onChange={(e) => setAddArticleUrl(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && addArticleUrl && !addArticleLoading && runFetch(addArticleUrl, { merge: true })}
                placeholder="https://another-threat-report.example/article"
                className="flex-1 rounded-lg px-3 py-2.5 text-sm outline-none"
                style={{ backgroundColor: "rgba(0,0,0,0.45)", border: "1px solid rgba(132,116,190,0.22)", color: "#efecf8" }}
              />
              <GButton onClick={() => runFetch(addArticleUrl, { merge: true })} disabled={!addArticleUrl || addArticleLoading} color="#fca50a" solid
                icon={addArticleLoading ? <Loader2 size={16} className="animate-spin" /> : <Search size={16} />}>
                {addArticleLoading ? "Fetching…" : "Fetch & Merge"}
              </GButton>
            </div>
          </div>
        )}

        {showAddCustom && (
          <div className="rounded-xl p-4 mb-4 flex flex-col gap-2" style={{ background: "rgba(185,165,255,0.06)", border: "1px solid rgba(185,165,255,0.3)" }}>
            <div className="text-xs font-bold flex items-center gap-1.5" style={{ color: "#b9a5ff" }}><Wand2 size={14} /> Add Custom IOCs</div>
            <div className="text-[11px]" style={{ color: "#8b84a6" }}>Paste any text — same engine as Paste IOCs — and merge what it finds into the current results instead of replacing them.</div>
            <textarea
              value={addCustomText}
              onChange={(e) => setAddCustomText(e.target.value)}
              placeholder="Paste extra IOCs — IPs, domains, hashes, URLs, defanged or not…"
              rows={4}
              className="w-full rounded-lg px-3 py-2.5 text-sm outline-none resize-y"
              style={{ backgroundColor: "rgba(0,0,0,0.45)", border: "1px solid rgba(132,116,190,0.22)", color: "#efecf8" }}
            />
            <div className="flex items-center gap-2">
              <GButton onClick={addCustomIocs} disabled={!addCustomText.trim()} color="#b9a5ff" solid icon={<Wand2 size={16} />}>Add to Results</GButton>
              {addCustomText && <GButton onClick={() => setAddCustomText("")} color="#958fb0" icon={<Trash2 size={15} />}>Clear</GButton>}
            </div>
          </div>
        )}
        </>)}

        <div className="rounded-xl p-4 mb-5" style={panel}>
          <div className="inline-flex flex-wrap gap-1 mb-3 rounded-full p-1" style={{ background: "rgba(8,7,14,0.6)", border: "1px solid rgba(132,116,190,0.2)" }}>
            <Tab active={mode === "url"} onClick={() => setMode("url")} icon={<Globe size={14} />}>Fetch URL</Tab>
            <Tab active={mode === "upload"} onClick={() => setMode("upload")} icon={<FileUp size={14} />}>Upload File</Tab>
            <Tab active={mode === "paste"} onClick={() => setMode("paste")} icon={<ClipboardPaste size={14} />}>Paste JSON</Tab>
            <Tab active={mode === "raw"} onClick={() => setMode("raw")} icon={<Wand2 size={14} />}>Paste IOCs</Tab>
          </div>

          {mode === "url" && (
            <div className="flex flex-col gap-2">
              <div className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2" style={{ color: "#6a6385" }} />
                  <input
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && url && !loading && runFetch()}
                    placeholder="https://threat-report.example/article"
                    className="w-full rounded-full pl-10 pr-4 py-2.5 text-sm outline-none"
                    style={{ backgroundColor: "rgba(0,0,0,0.45)", border: "1px solid rgba(132,116,190,0.22)", color: "#efecf8" }}
                  />
                </div>
                <GButton onClick={() => runFetch()} disabled={!url || loading} color="#fca50a" solid gradient icon={loading ? <Loader2 size={16} className="animate-spin" /> : <Search size={16} />}>
                  {loading ? "Fetching…" : "Fetch & Extract"}
                </GButton>
              </div>
            </div>
          )}

          {mode === "upload" && (
            <div className="flex flex-col gap-2">
              <div
                onDragOver={(e) => { e.preventDefault(); setUploadDragging(true); }}
                onDragLeave={() => setUploadDragging(false)}
                onDrop={handleFileDrop}
                onClick={() => fileInputRef.current?.click()}
                className="rounded-lg px-6 py-8 text-center cursor-pointer transition-colors"
                style={{
                  backgroundColor: uploadDragging ? "rgba(252,165,10,0.08)" : "rgba(0,0,0,0.35)",
                  border: `2px dashed ${uploadDragging ? "rgba(252,165,10,0.5)" : "rgba(132,116,190,0.25)"}`,
                }}>
                <FileUp size={28} className="mx-auto mb-2" style={{ color: uploadDragging ? "#fca50a" : "#6a6385" }} />
                {loading ? (
                  <p className="text-sm animate-pulse" style={{ color: "#b4acd0" }}>Processing file…</p>
                ) : (
                  <>
                    <p className="text-sm" style={{ color: "#b4acd0" }}>
                      <span style={{ color: "#fca50a", fontWeight: 600 }}>Click to browse</span> or drag & drop a file
                    </p>
                    <p className="text-[11px] mt-1.5" style={{ color: "#6a6385" }}>
                      PDF · DOCX · PPTX · XLSX · HTML · TXT · CSV · JSON · MD · EML
                    </p>
                  </>
                )}
              </div>
              <input ref={fileInputRef} type="file" accept={UPLOAD_ACCEPT} onChange={handleFileSelect}
                className="hidden" />
            </div>
          )}

          {mode === "paste" && (
            <div className="flex flex-col gap-2">
              <textarea
                value={jsonText}
                onChange={(e) => setJsonText(e.target.value)}
                placeholder='Paste JSON with arrays per type, e.g. {"IPV4":["1.2.3.4"],"DOMAIN":["evil.com"]} or {"data":{...}}'
                rows={5}
                className="w-full rounded-lg px-3 py-2.5 text-sm outline-none resize-y"
                style={{ backgroundColor: "rgba(0,0,0,0.45)", border: "1px solid rgba(132,116,190,0.22)", color: "#efecf8" }}
              />
              <div className="flex gap-2">
                <GButton onClick={() => { setParseFlash("paste"); setTimeout(() => setParseFlash(null), 600); runPaste(); }} disabled={!jsonText.trim()} color="#3ee0a1" solid icon={<ClipboardPaste size={16} />}
                  flash={parseFlash === "paste"}>Parse JSON</GButton>
                {jsonText && <GButton onClick={() => setJsonText("")} color="#958fb0" icon={<Trash2 size={15} />}>Clear</GButton>}
              </div>
            </div>
          )}

          {mode === "raw" && (
            <div className="flex flex-col gap-2">
              <textarea
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                placeholder={"Paste IOCs in ANY format — markdown reports, defanged, or messy:\n\n[c7f38cbb99c8b74fa0465293feeba700](https://opentip.kaspersky.com/…) Financial Reports.vbs\ntemu.baskwms[.]top   202.61.160[.]202\nhxxps://evil[.]com/payload   CVE-2025-1234   T1059.005\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v Updater /t REG_SZ /d \"C:\\Users\\x\\evil.exe\""}
                rows={7}
                className="w-full rounded-lg px-3 py-2.5 text-sm outline-none resize-y"
                style={{ backgroundColor: "rgba(0,0,0,0.45)", border: "1px solid rgba(132,116,190,0.22)", color: "#efecf8" }}
              />
              <div className="flex items-center gap-2">
                <GButton onClick={() => { setParseFlash("raw"); setTimeout(() => setParseFlash(null), 600); runRaw(); }} disabled={!rawText.trim()} color="#cdb8ff" solid icon={<Wand2 size={16} />}
                  flash={parseFlash === "raw"}>Refang &amp; Parse</GButton>
                {rawText && <GButton onClick={() => setRawText("")} color="#958fb0" icon={<Trash2 size={15} />}>Clear</GButton>}
                <span className="text-xs ml-auto" style={{ color: "#6a6385" }}>
                  Handles <span style={{ color: "#8b84a6" }}>[md](links)</span>, defang, reg add &amp; paths with spaces
                </span>
              </div>
            </div>
          )}

          {error && (
            <div className="mt-3 flex items-start gap-2 rounded-lg px-3 py-2.5 text-xs" style={{ backgroundColor: "rgba(255,59,59,0.08)", border: "1px solid rgba(255,59,59,0.3)", color: "#ffb4b4" }}>
              <AlertTriangle size={15} className="mt-0.5 shrink-0" /> <span>{error}</span>
            </div>
          )}
        </div>

        {!total && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 mb-5">
            {[
              { icon: <Search size={19} />, title: "IOC Extraction", desc: "Pull IPs, hashes, domains, and URLs from pasted text, JSON, or a live article URL." },
              { icon: <Database size={19} />, title: "Multi-Engine Enrichment", desc: "Cross-reference every indicator against 10+ engines — OTX, Kaspersky, Hybrid Analysis, and more." },
              { icon: <Share2 size={19} />, title: "Threat Graph", desc: "Pivot across shared infrastructure and visualize the blast radius as a live node graph." },
              { icon: <Crosshair size={19} />, title: "Hunting Artifacts", desc: "Auto-generate Sigma and YARA rules plus EDR-ready artifacts from what was found." },
              { icon: <Terminal size={19} />, title: "Query Generation", desc: "Ship straight to KQL, SPL, AQL, or CQL — no manual translation between platforms." },
              { icon: <FileBarChart size={19} />, title: "Report Builder", desc: "Export a TLP-marked, analyst-ready report as HTML, Markdown, or PDF." },
            ].map((f, i) => (
              <div key={i} className="relative rounded-xl p-4"
                style={{ backgroundColor: "rgba(15,13,25,0.5)", border: "1px solid rgba(252,165,10,0.16)", borderTop: "2px solid rgba(252,165,10,0.5)" }}>
                <span className="absolute top-4 right-4 text-[10px]" style={{ color: "#6a6385", fontFamily: 'ui-monospace, "Cascadia Code", Consolas, monospace', letterSpacing: "0.08em" }}>
                  {String(i + 1).padStart(2, "0")}
                </span>
                <div style={{ color: "#fca50a", marginBottom: 10 }}>{f.icon}</div>
                <div className="text-sm font-bold mb-1" style={{ color: "#f4f1fb" }}>{f.title}</div>
                <div className="text-xs leading-relaxed" style={{ color: "#8b84a6" }}>{f.desc}</div>
              </div>
            ))}
          </div>
        )}

        {!total && <ThreatWire onHunt={huntArticle} />}
        {total > 0 && <DecisionBoard entries={viewEntries} enrichCache={enrichCache} onReveal={(cat) => setFocusCat((f) => (f ? cat : f))} />}
        </div>

        {meta && (meta.title || meta.description) && (
          <div className="flex items-start gap-3 mb-3 py-3" style={{ borderBottom: "1px solid rgba(132,116,190,0.06)" }}>
            <FileText size={16} className="shrink-0 mt-0.5" style={{ color: "#6a6385" }} />
            <div className="min-w-0 flex-1">
              {meta.title && (
                <h2 className="text-sm font-medium leading-snug" style={{ color: "#f4f1fb" }}>{meta.title}</h2>
              )}
              {meta.description && (
                <p className="text-xs mt-1 leading-relaxed overflow-hidden" style={{ color: "#8b84a6", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical" }}>{meta.description}</p>
              )}
              <div className="flex flex-wrap items-center gap-2 mt-1.5">
                {sourceUrl && sourceUrl !== "(pasted JSON)" && sourceUrl !== "(raw paste)" && (
                  <a href={sourceUrl} target="_blank" rel="noreferrer noopener"
                    className="inline-flex items-center gap-1 text-[11px] truncate max-w-full"
                    style={{ color: "#6a6385" }}>
                    <Globe size={10} className="shrink-0" /> <span className="truncate">{defang(stripScheme(sourceUrl))}</span>
                  </a>
                )}
                {Array.isArray(meta.tags) && meta.tags.filter(Boolean).map((t, i) => (
                  <span key={i} className="text-[10px] rounded-full px-2 py-0.5"
                    style={{ color: "#cdb8ff", border: "1px solid rgba(205,184,255,0.2)", backgroundColor: "rgba(205,184,255,0.04)" }}>
                    #{String(t)}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}

        {(articleClean || rawArticle) && sourceUrl && (
          <div className="mb-4">
            <div className="flex flex-col sm:flex-row gap-3 items-start">
              <div className="rounded-xl overflow-hidden flex-1 w-full" style={{ ...panel, borderColor: "rgba(205,184,255,0.35)", boxShadow: aiOpen ? "0 0 24px rgba(205,184,255,0.10)" : "none" }}>
                <button onClick={toggleAiPanel}
                  className="w-full flex items-center justify-between px-4 py-3 text-left gap-3"
                  style={{ backgroundColor: aiOpen ? "rgba(205,184,255,0.06)" : "transparent" }}>
                  <span className="flex items-center gap-2.5 min-w-0">
                    <span className="shrink-0 flex h-7 w-7 items-center justify-center rounded-lg"
                      style={{ backgroundColor: "rgba(205,184,255,0.08)", border: "1px solid rgba(205,184,255,0.35)" }}>
                      <Sparkles size={14} style={{ color: "#cdb8ff" }} />
                    </span>
                    <span className="text-sm font-bold tracking-wide truncate" style={{ color: "#cdb8ff" }}>AI Summary</span>
                    {aiState === "idle" && (
                      <span className="text-[10px] uppercase tracking-widest rounded-full px-2 py-0.5 hidden sm:inline shrink-0"
                        style={{ color: "#8b84a6", border: "1px solid rgba(132,116,190,0.3)" }}>
                        click to generate
                      </span>
                    )}
                  </span>
                  <ChevronDown size={18} className="shrink-0 transition-transform"
                    style={{ color: "#cdb8ff", transform: aiOpen ? "rotate(180deg)" : "rotate(0deg)" }} />
                </button>
              </div>

              <div className="rounded-xl overflow-hidden flex-1 w-full" style={{ ...panel, borderColor: "rgba(252,255,164,0.35)", boxShadow: aiScanOpen ? "0 0 24px rgba(252,255,164,0.10)" : "none" }}>
                <button onClick={() => setAiScanOpen((v) => !v)}
                  className="w-full flex items-center justify-between px-4 py-3 text-left gap-3"
                  style={{ backgroundColor: aiScanOpen ? "rgba(252,255,164,0.06)" : "transparent" }}>
                  <span className="flex items-center gap-2.5 min-w-0">
                    <span className="shrink-0 flex h-7 w-7 items-center justify-center rounded-lg"
                      style={{ backgroundColor: "rgba(252,255,164,0.08)", border: "1px solid rgba(252,255,164,0.35)" }}>
                      <Brain size={15} style={{ color: "#fcffa4" }} />
                    </span>
                    <span className="text-sm font-bold tracking-wide truncate" style={{ color: "#fcffa4" }}>AI Scan Artifacts</span>
                    {aiScanState === "loading" && (
                      <span className="text-[10px] uppercase tracking-widest flex items-center gap-1 shrink-0" style={{ color: "#8b84a6" }}>
                        <Loader2 size={11} className="animate-spin" /> scanning
                      </span>
                    )}
                    {aiScanState === "done" && aiScanCounts && (
                      <span className="text-[10px] uppercase tracking-widest rounded-full px-2 py-0.5 shrink-0"
                        style={{ color: "#3ee0a1", border: "1px solid rgba(62,224,161,0.35)", backgroundColor: "rgba(62,224,161,0.06)" }}>
                        +{aiScanCounts.scheduled_tasks + aiScanCounts.services + aiScanCounts.registry_ops + aiScanCounts.command_lines + aiScanCounts.file_paths} merged
                      </span>
                    )}
                    {aiScanState === "idle" && (
                      <span className="text-[10px] uppercase tracking-widest rounded-full px-2 py-0.5 hidden sm:inline shrink-0"
                        style={{ color: "#8b84a6", border: "1px solid rgba(132,116,190,0.3)" }}>
                        click to scan
                      </span>
                    )}
                  </span>
                  <ChevronDown size={18} className="shrink-0 transition-transform"
                    style={{ color: "#fcffa4", transform: aiScanOpen ? "rotate(180deg)" : "rotate(0deg)" }} />
                </button>
              </div>
            </div>

            {(aiOpen || aiScanOpen) && (
              <div className="mt-3" style={{ overflow: "hidden" }}>
                {aiScanOpen && (
                  <div className="float-none sm:float-right w-full sm:w-80 sm:ml-3 mb-3 rounded-xl overflow-hidden"
                    style={{ ...panel, borderColor: "rgba(252,255,164,0.35)" }}>
                    <div className="px-4 py-4">
                      <div>
                        {aiScanState === "done" ? (
                          <button onClick={() => { setAiScanState("idle"); setAiScanCounts(null); }}
                            className="text-[11px] underline" style={{ color: "#8b84a6", cursor: "pointer", background: "none", border: "none" }}>
                            re-scan
                          </button>
                        ) : (
                          <button onClick={runAIScan}
                            disabled={aiScanState === "loading"}
                            title="Deep artifact extraction — scheduled tasks, services, registry ops, command lines, file paths"
                            className="flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold"
                            style={{
                              color: "#160b02",
                              backgroundColor: "#fcffa4",
                              border: "1px solid rgba(252,255,164,0.6)",
                              cursor: aiScanState === "loading" ? "not-allowed" : "pointer",
                            }}>
                            {aiScanState === "loading" ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />}
                            {aiScanState === "loading" ? "Scanning…" : "AI Scan Artifacts"}
                          </button>
                        )}
                      </div>
                      {aiScanState === "error" && (
                        <p className="pt-2 text-xs" style={{ color: "#ffb4b4" }}>
                          {aiScanError || "AI scan failed. Please retry."}
                          <button onClick={() => { setAiScanState("idle"); setAiScanError(""); }}
                            className="ml-2 underline" style={{ color: "#fcffa4" }}>reset</button>
                        </p>
                      )}
                      {aiScanState === "done" && aiScanCounts && (aiScanCounts.scheduled_tasks + aiScanCounts.services + aiScanCounts.registry_ops + aiScanCounts.command_lines + aiScanCounts.file_paths) === 0 && (
                        <p className="pt-2 text-xs" style={{ color: "#8b84a6" }}>
                          No additional artifacts found beyond what regex already captured.
                        </p>
                      )}
                    </div>
                  </div>
                )}

                {aiOpen && (
                  <div className="rounded-xl" style={{ ...panel, borderColor: "rgba(205,184,255,0.35)" }}>
                    <div className="px-4 py-4">
                      {aiState === "loading" && (
                        <p className="text-xs sm:text-sm animate-pulse" style={{ color: "#b4acd0" }}>
                          Analyzing article and generating summary…
                        </p>
                      )}

                      {aiState === "done" && aiSummary && (
                        <div>
                          <h2 className="text-sm sm:text-base font-extrabold leading-snug" style={{ color: "#f4f1fb" }}>{aiSummary.headline}</h2>
                          {aiSummary.executive_summary && (
                            <>
                              <p className="text-xs sm:text-sm uppercase tracking-widest font-bold mt-2.5 mb-1" style={{ color: "#fca50a" }}>Executive Summary</p>
                              <p className="text-xs sm:text-sm leading-relaxed" style={{ color: "#d4e3ea" }}>{defangProse(aiSummary.executive_summary)}</p>
                            </>
                          )}
                          <p className="text-xs sm:text-sm uppercase tracking-widest font-bold mt-3 mb-1" style={{ color: "#fca50a" }}>Technical Analysis</p>
                          <p className="text-xs sm:text-sm font-medium leading-relaxed" style={{ color: "#b8c9d1" }}>{defangProse(aiSummary.summary)}</p>
                          {aiSummary.recommendations.length > 0 && (
                            <div className="mt-2.5">
                              <p className="text-xs sm:text-sm uppercase tracking-widest font-bold mb-1" style={{ color: "#fca50a" }}>Recommendations</p>
                              {aiSummary.recommendations.map((rec, i) => (
                                <div key={i} className="flex items-start gap-1.5 text-xs sm:text-sm py-0.5 leading-relaxed font-medium" style={{ color: "#b4acd0" }}>
                                  <span className="shrink-0" style={{ color: "#cdb8ff" }}>▸</span> <span>{defangProse(rec)}</span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {aiState === "error" && (
                        <div>
                          <p className="text-xs sm:text-sm leading-relaxed" style={{ color: "#ffb4b4" }}>
                            The AI engines are experiencing high traffic right now, so a summary couldn't be generated. Please give it a moment and retry.
                          </p>
                          <button onClick={retryAi} disabled={cooldown > 0}
                            className="mt-2.5 flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold"
                            style={{
                              color: cooldown > 0 ? "#6a6385" : "#cdb8ff",
                              border: `1px solid ${cooldown > 0 ? "rgba(132,116,190,0.25)" : "rgba(205,184,255,0.45)"}`,
                              backgroundColor: cooldown > 0 ? "rgba(132,116,190,0.06)" : "rgba(205,184,255,0.10)",
                              cursor: cooldown > 0 ? "not-allowed" : "pointer",
                            }}>
                            <RefreshCw size={13} />
                            {cooldown > 0 ? `Retry available in ${cooldown}s` : "Retry AI Summary"}
                          </button>
                        </div>
                      )}

                      {aiState === "idle" && (
                        <p className="text-xs sm:text-sm animate-pulse" style={{ color: "#b4acd0" }}>
                          Initializing…
                        </p>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {dragging && (
          <div className="fixed inset-0 z-[9998] pointer-events-none">
            <div className="fixed bottom-6 left-1/2 -translate-x-1/2 pointer-events-auto rounded-2xl px-5 py-3"
              style={{ backgroundColor: "rgba(15,13,25,0.95)", border: "2px solid rgba(252,165,10,0.4)", backdropFilter: "blur(12px)", boxShadow: "0 0 40px rgba(252,165,10,0.15)" }}>
              <p className="text-[10px] uppercase tracking-widest text-center mb-2" style={{ color: "#6a6385" }}>
                Drop <span style={{ color: "#fca50a", fontWeight: 700 }}>{dragging.value.length > 30 ? dragging.value.slice(0, 30) + "…" : dragging.value}</span> into:
              </p>
              <div className="flex flex-wrap gap-1.5 justify-center">
                {ORDER.filter((k) => k !== dragging.cat).slice(0, 16).map((targetCat) => {
                  const tc = colorFor(targetCat);
                  const isOver = dragOverCat === targetCat;
                  return (
                    <button key={targetCat}
                      onDragOver={(e) => { e.preventDefault(); setDragOverCat(targetCat); }}
                      onDragLeave={() => setDragOverCat(null)}
                      onDrop={(e) => { e.preventDefault(); handleDropOnCat(targetCat); }}
                      className="rounded-lg px-3 py-1.5 text-xs font-bold transition-all"
                      style={{
                        color: isOver ? "#160b02" : tc,
                        backgroundColor: isOver ? tc : `${tc}18`,
                        border: `1px solid ${tc}${isOver ? "" : "55"}`,
                        transform: isOver ? "scale(1.1)" : "scale(1)",
                        boxShadow: isOver ? `0 0 16px ${tc}55` : "none",
                      }}>
                      {targetCat}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {entries.length > 0 && (
          <div className="mb-4" style={{ position: "relative" }}>
            <div className="px-1 pb-2.5 flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
              <span className="text-sm font-semibold" style={{ color: "#f4f1fb" }}>Threat graph</span>
              <span className="text-[11.5px]" style={{ color: "#8b84a6" }}>{entries.length} indicator type{entries.length !== 1 ? "s" : ""} · drag to explore · click a node to investigate</span>
            </div>
            {/* Hash collapse flash overlay — visible confirmation of arc animation */}
            {hashCollapseAnims.length > 0 && (
              <div className="absolute inset-0 pointer-events-none z-20 flex items-center justify-center" style={{ top: "32px" }}>
                <div style={{
                  position: "absolute", inset: 0,
                  background: "radial-gradient(ellipse at center, rgba(252,165,10,0.08) 0%, transparent 70%)",
                  animation: "hashBlast 1.4s ease-out forwards",
                }} />
                {hashCollapseAnims.map(anim => (
                  <div key={anim.id} className="absolute flex items-center gap-1.5 rounded-full px-3 py-1.5"
                    style={{
                      top: "50%", left: "50%", transform: "translate(-50%,-80%)",
                      background: "rgba(252,165,10,0.15)", border: "1px solid rgba(252,165,10,0.5)",
                      backdropFilter: "blur(4px)", animation: "hashFlash 1.4s ease-out forwards",
                    }}>
                    <span className="text-[11px] font-bold" style={{ color: "#fca50a" }}>
                      {anim.fromId.slice(0,10)}… → SHA256
                    </span>
                  </div>
                ))}
              </div>
            )}
            <div style={{ width: "100vw", marginLeft: "calc(50% - 50vw)", marginRight: "calc(50% - 50vw)" }}>
              <GraphErrorBoundary>
                <ThreatGraph iocData={iocData} enrichCache={enrichCache} colorFor={colorFor}
                  enrichIOC={enrichIOC} copyText={copyText}
                  addPivotIOC={addPivotIOC} isPivotAdded={isPivotAdded}
                  removeIoc={removeIoc}
                  anyEnriched={iocData ? Object.entries(iocData).some(([cat, arr]) =>
                    Array.isArray(arr) && arr.some(v => enrichCache[`${cat}::${v}`]?.data)
                  ) : false}
                  hashCollapseAnims={hashCollapseAnims} />
              </GraphErrorBoundary>
            </div>
          </div>
        )}

        {/* Hash dedup banner */}
        {Object.keys(mergedHashes).length > 0 && (() => {
          const totalMerged = Object.values(mergedHashes).reduce((s, m) => s + m.removed.length, 0);
          return (
            <div className="rounded-xl mb-4 overflow-hidden"
              style={{ border: "1px solid rgba(185,165,255,0.25)", background: "rgba(185,165,255,0.05)" }}>
              {/* Header row */}
              <div className="flex items-center justify-between px-4 py-2.5"
                style={{ borderBottom: showMerged ? "1px solid rgba(185,165,255,0.15)" : "none" }}>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold" style={{ color: "#b9a5ff" }}>
                    {totalMerged} {totalMerged === 1 ? "hash" : "hashes"} consolidated into SHA256
                  </span>
                  <span className="text-xs" style={{ color: "#6a6385" }}>
                    · duplicate identifiers removed
                  </span>
                </div>
                <button onClick={() => setShowMerged(v => !v)}
                  className="text-[11px] rounded-md px-2.5 py-1"
                  style={{ color: "#b9a5ff", background: "rgba(185,165,255,0.1)", border: "1px solid rgba(185,165,255,0.3)", cursor: "pointer" }}>
                  {showMerged ? "Hide" : "Show details"}
                </button>
              </div>
              {/* Expanded detail — full hashes in clean table */}
              {showMerged && (
                <div className="px-4 py-3 flex flex-col gap-3">
                  {Object.entries(mergedHashes).map(([sha256, m]) => (
                    <div key={sha256}>
                      {/* Target SHA256 */}
                      <div className="flex items-center gap-2 mb-1.5">
                        <span className="text-[9px] uppercase tracking-widest font-bold w-12 shrink-0" style={{ color: "#6a6385" }}>SHA256</span>
                        <span className="font-mono text-[11px] break-all" style={{ color: "#b9a5ff" }}>{sha256}</span>
                      </div>
                      {/* Merged sources */}
                      {m.removed.map(r => (
                        <div key={r.cat + r.value} className="flex items-center gap-2 ml-14 mb-1">
                          <span className="text-[9px] uppercase tracking-widest font-bold w-12 shrink-0" style={{ color: "#6a6385" }}>{r.cat}</span>
                          <span className="font-mono text-[11px] break-all" style={{ color: "#cdb8ff" }}>{r.value}</span>
                          <span className="text-[9px] shrink-0 rounded-full px-1.5 py-0.5" style={{
                            color: r.manual ? "#f2545b" : "#b9a5ff",
                            backgroundColor: r.manual ? "rgba(242,84,91,0.10)" : "rgba(185,165,255,0.10)",
                            border: `1px solid ${r.manual ? "rgba(242,84,91,0.3)" : "rgba(185,165,255,0.25)"}`
                          }}>
                            {r.manual ? "Manually converted" : "→ Auto-deduplicated"}
                          </span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })()}

        {total > 0 && (
        <div ref={iocLayoutRef} className="flex flex-col md:flex-row gap-4 md:items-stretch" style={{ scrollMarginTop: 8 }}>
          {/* ── Side menu: indicator types (full height of the column; menu stays in view) ── */}
          <aside className="md:w-[212px] shrink-0 rounded-2xl" style={{ background: "rgba(15,13,25,0.82)", border: "1px solid rgba(132,116,190,0.18)" }}>
            <nav aria-label="Indicator types" className="md:sticky p-2.5 md:max-h-[calc(100vh-16px)] md:overflow-y-auto" style={{ top: 8 }}>
              <div className="ie-label hidden md:block px-2 pt-1 pb-2 text-[9.5px] uppercase tracking-widest" style={{ color: "#8b84a6" }}>Indicators</div>
              <div className="flex md:flex-col gap-1 overflow-x-auto md:overflow-visible pb-1 md:pb-0">
                {[["__ALL__", null], ...entries.map(([cat]) => [cat, cat])].map(([key, cat]) => {
                  const active = focusCat === cat;
                  const c = cat ? colorFor(cat) : "#d6c8ff";
                  const all = cat ? (entries.find(([x]) => x === cat)?.[1].length || 0) : total;
                  const shownN = cat ? (filterActive ? (viewMap.get(cat) || []).length : all) : viewTotal;
                  const empty = filterActive && shownN === 0;
                  return (
                    <button key={key} onClick={() => focusType(cat)} aria-pressed={active}
                      title={cat ? `Show only ${cat} (${all})` : "Show every indicator type"}
                      className="flex items-center gap-2 rounded-xl px-2.5 py-2 text-left shrink-0 md:w-full"
                      style={{ background: active ? "#1d1830" : "transparent", border: `1px solid ${active ? `${c}66` : "transparent"}`, opacity: empty && !active ? 0.45 : 1 }}>
                      {cat
                        ? <span className="shrink-0 rounded-full" style={{ width: 8, height: 8, background: c, boxShadow: active ? `0 0 8px ${c}` : "none" }} />
                        : <span className="shrink-0 rounded-sm" style={{ width: 8, height: 8, border: "1.5px solid #d6c8ff" }} />}
                      <span className="text-[12.5px] font-semibold truncate" style={{ color: active ? "#f4f1fb" : cat ? c : "#d6c8ff" }}>{cat || "All types"}</span>
                      <span className="ml-auto pl-2 text-[11px] tabular-nums whitespace-nowrap" style={{ color: active ? "#f4f1fb" : "#8b84a6" }}>
                        {filterActive ? `${shownN}/${all}` : all}
                      </span>
                    </button>
                  );
                })}
                <div className="shrink-0 md:mt-2 md:pt-2 md:border-t" style={{ borderColor: "rgba(132,116,190,0.16)" }}>
                  <div className="relative">
                  <select
                    value={customAddCat && customAddCat !== "__NEW__" ? customAddCat : ""}
                    onChange={(e) => { const v = e.target.value; if (v) { setCustomAddCat(v); setCustomAddValue(""); if (focusCat) setFocusCat(iocData?.[v] ? v : null); } }}
                    className="w-full rounded-full px-3 py-1.5 text-xs font-semibold outline-none cursor-pointer appearance-none pr-7"
                    style={{ background: "rgba(252,165,10,0.06)", border: "1px solid rgba(252,165,10,0.35)", color: "#fca50a" }}>
                    <option value="" style={{ background: "#0f0d19", color: "#6a6385" }}>+ Add Category / IOC</option>
                    {ALL_IOC_CATS.map((c) => (
                      <option key={c} value={c} style={{ background: "#0f0d19", color: colorFor(c) }}>{c}</option>
                    ))}
                  </select>
                  <ChevronDown size={12} className="absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none" style={{ color: "#fca50a" }} />
                  </div>
                </div>
              </div>
            </nav>
          </aside>
          <div className="flex-1 min-w-0">
        {/* Floating input for adding to a new category that has no card yet */}
          {customAddCat && customAddCat !== "__NEW__" && !iocData?.[customAddCat] && (
            <div className="flex items-center gap-2 mb-3 rounded-lg px-3 py-2" style={{ border: `1px solid ${colorFor(customAddCat)}55`, backgroundColor: `${colorFor(customAddCat)}0a` }}>
              <span className="text-xs font-bold shrink-0" style={{ color: colorFor(customAddCat) }}>{customAddCat}</span>
              <input autoFocus value={customAddValue} onChange={(e) => setCustomAddValue(e.target.value)}
                placeholder={`Enter ${customAddCat} value…`}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && customAddValue.trim()) { addPivotIOC(customAddCat, customAddValue.trim(), "Manual"); setCustomAddValue(""); setCustomAddCat(null); }
                  if (e.key === "Escape") { setCustomAddCat(null); setCustomAddValue(""); }
                }}
                className="flex-1 rounded-md px-2 py-1 text-xs outline-none"
                style={{ background: "rgba(0,0,0,0.3)", border: "1px solid rgba(132,116,190,0.3)", color: "#efecf8" }} />
              <button onClick={() => { if (customAddValue.trim()) { addPivotIOC(customAddCat, customAddValue.trim(), "Manual"); setCustomAddValue(""); setCustomAddCat(null); } }}
                className="text-xs rounded-md px-2 py-1 shrink-0"
                style={{ color: "#160b02", background: colorFor(customAddCat), cursor: "pointer", border: "none" }}>Add</button>
              <button onClick={() => { setCustomAddCat(null); setCustomAddValue(""); }} style={{ color: "#6a6385", background: "none", border: "none", cursor: "pointer" }}><X size={13} /></button>
            </div>
          )}


          {focusCat && (
            <div className="flex flex-wrap items-center gap-2 mb-3 text-[12px]" style={{ color: "#8b84a6" }}>
              <span>Showing only <b style={{ color: colorFor(focusCat) }}>{focusCat}</b>, full list</span>
              <button onClick={() => focusType(null)} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                style={{ color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)" }}>Show all types</button>
            </div>
          )}
        {total > 0 && (anyEnrichedCase || filterActive) && (
          <IocFilterBar options={filterOptions} filter={iocFilter} setFilter={setIocFilter} shown={viewTotal} total={total} />
        )}
        <div className="grid grid-cols-1 gap-4">
          {entries.map(([cat, allArr]) => {
            if (focusCat && cat !== focusCat) return null;
            const c = colorFor(cat);
            const arr = filterActive ? (viewMap.get(cat) || []) : allArr;
            if (filterActive && !arr.length) {
              return (
                <div key={cat} id={`cat-${cat}`} className="rounded-xl px-4 py-2.5 flex items-center gap-2 text-[12px]" style={{ ...panel, borderColor: `${c}30` }}>
                  <span style={{ width: 8, height: 8, borderRadius: 99, backgroundColor: c, opacity: 0.6 }} />
                  <span className="font-semibold" style={{ color: c, opacity: 0.8 }}>{cat}</span>
                  <span style={{ color: "#8b84a6" }}>· no matches for the current filters ({allArr.length} hidden)</span>
                </div>
              );
            }
            // Card-level effective collapse: explicit card state wins over global.
            const cardCollapseState = cardCondensed[cat];
            const inheritedCollapse = cardCollapseState !== undefined ? cardCollapseState : condensed;
            const isDefanged = defangAll || !!defangMap[cat];
            const shown = proc(arr, cat);
            const fmt = {
              lines: shown.join("\n"),
              pipe: shown.join("|"),
              quoted: shown.map((v) => `"${v}"`).join(", "),
              comma: shown.join(", "),
            };
            const isReg = cat === "REGISTRY";
            return (
              <div key={cat} id={`cat-${cat}`} className="rounded-xl overflow-hidden flex flex-col" style={{ ...panel, borderColor: `${c}40` }}>
                <div className="flex flex-wrap items-center justify-between px-3 sm:px-4 py-2.5 gap-2" style={{ borderBottom: `1px solid ${c}33`, backgroundColor: `${c}0d` }}>
                  <div className="flex items-center gap-2 min-w-0">
                    <span style={{ width: 9, height: 9, borderRadius: 99, backgroundColor: c, boxShadow: `0 0 10px ${c}` }} />
                    <span className="font-bold tracking-wide truncate" style={{ color: c, textShadow: `0 0 12px ${c}55` }}>{cat}</span>
                    {filterActive && <span className="shrink-0 text-[11px]" style={{ color: "#8b84a6" }}>{arr.length} of {allArr.length}</span>}
                    <span className="sm:hidden shrink-0 flex items-center justify-center text-sm font-extrabold tabular-nums rounded-lg px-2 py-0.5"
                      style={{ backgroundColor: `${c}22`, color: c, border: `1px solid ${c}66` }}>{arr.length}</span>
                  </div>
                  <div className="flex flex-wrap items-center justify-end gap-1.5 sm:gap-2 min-w-0 ml-auto">
                    {["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512","CVE","FILE_NAME","FILE_PATH","REGISTRY","SCHEDULED_TASK","SERVICE","COMMAND_LINE","EMAIL","MAC_ADDRESS"].includes(cat) && (
                      <button onClick={() => { setCustomAddCat(customAddCat === cat ? null : cat); setCustomAddValue(""); }}
                        title="Add custom IOC"
                        className="rounded-md px-1.5 py-1 text-xs font-bold"
                        style={{ color: customAddCat === cat ? "#160b02" : c, backgroundColor: customAddCat === cat ? c : `${c}14`, border: `1px solid ${c}55`, cursor: "pointer" }}>
                        +
                      </button>
                    )}
                    {["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512","EMAIL","CVE","FILE_NAME"].includes(cat) && (
                      <button onClick={() => { const pending = arr.filter((v) => { const e = enrichCache[`${cat}::${v}`]; return !e || e.error; }); pending.forEach((v, i) => setTimeout(() => enrichIOC(cat, v), i * 1500)); setEnrichAllDone((p) => ({ ...p, [cat]: true })); setTimeout(() => setEnrichAllDone((p) => { const n = { ...p }; delete n[cat]; return n; }), 5000); }}
                        disabled={!!enrichAllDone[cat]}
                        className="flex items-center gap-1 rounded-md px-2 py-1 text-xs"
                        style={{ color: enrichAllDone[cat] ? "#6a6385" : "#e86aa6", backgroundColor: enrichAllDone[cat] ? "rgba(132,116,190,0.06)" : "rgba(232,106,166,0.10)", border: `1px solid ${enrichAllDone[cat] ? "rgba(132,116,190,0.2)" : "rgba(232,106,166,0.4)"}`, cursor: enrichAllDone[cat] ? "not-allowed" : "pointer" }}>
                        <Search size={12} /> {enrichAllDone[cat] ? "Enriched" : <>Enrich<span className="hidden sm:inline"> All</span></>}
                      </button>
                    )}
                    <button onClick={() => { setCardCondensed((p) => ({ ...p, [cat]: !inheritedCollapse })); setRowOverride((p) => { const n = { ...p }; arr.forEach((v) => delete n[`${cat}::${v}`]); return n; }); }}
                      title={inheritedCollapse ? "Expand enrichment details" : "Collapse to verdicts only"}
                      className="flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold"
                      style={{ color: inheritedCollapse ? "#160b02" : "#cdb8ff", backgroundColor: inheritedCollapse ? "#cdb8ff" : "rgba(205,184,255,0.12)", border: "1px solid rgba(205,184,255,0.4)", cursor: "pointer" }}>
                      <ChevronDown size={11} style={{ transform: inheritedCollapse ? "rotate(-90deg)" : "rotate(0deg)", transition: "transform 0.2s" }} />
                      {inheritedCollapse ? "Expand" : "Collapse"}
                    </button>
                    <button onClick={() => toggleDefang(cat)} className="flex items-center gap-1 rounded-md px-2 py-1 text-xs"
                      title="Defang this type for safe sharing (display, copy & export)"
                      style={{ color: isDefanged ? "#160b02" : "#fcb045", backgroundColor: isDefanged ? "#fcb045" : "rgba(252,176,69,0.10)", border: "1px solid rgba(252,176,69,0.5)" }}>
                      <ShieldOff size={12} /> {isDefanged ? "Defanged" : "Defang"}
                    </button>
                    {/* https:// prepend toggle — URL card only, View/Copy only, queries unaffected */}
                    {cat === "URL" && (
                      <button onClick={() => setPrependHttps((v) => !v)}
                        title="Toggle https:// prefix for View and Copy only — does not affect hunt queries"
                        className="flex items-center gap-1 rounded-md px-2 py-1 text-xs font-bold"
                        style={{
                          color: prependHttps ? "#160b02" : "#e86aa6",
                          backgroundColor: prependHttps ? "#e86aa6" : "rgba(232,106,166,0.10)",
                          border: "1px solid rgba(232,106,166,0.5)",
                          cursor: "pointer",
                        }}>
                        https://
                      </button>
                    )}
                    {/* "Convert to SHA256" — MD5/SHA1 cards only. Cheap preflight-only
                        lookup (Tri.age/Kaspersky/HA hash-search), no full enrichment
                        cascade and no auto-triggered enrichment afterward — for when
                        the analyst just wants the SHA256 form, not a threat report. */}
                    {["MD5","SHA1"].includes(cat) && (() => {
                      const isConverting = arr.some((v) => converting[`${cat}::${v}`]);
                      return (
                        <button
                          onClick={() => convertToSHA256Preflight(cat, arr)}
                          disabled={isConverting}
                          title={`Resolve ${cat} hashes to SHA256 via Tri.age/Kaspersky/Hybrid Analysis lookups only — no full enrichment triggered`}
                          className="flex items-center gap-1 rounded-md px-2 py-1 text-xs font-bold"
                          style={{
                            color: isConverting ? "#6a6385" : "#160b02",
                            backgroundColor: isConverting ? "rgba(132,116,190,0.06)" : "#e86aa6",
                            border: `1px solid ${isConverting ? "rgba(132,116,190,0.25)" : "rgba(232,106,166,0.7)"}`,
                            cursor: isConverting ? "not-allowed" : "pointer",
                          }}>
                          {isConverting ? <Loader2 size={11} className="animate-spin" /> : <RefreshCw size={11} />}
                          {isConverting ? "Converting…" : "Convert to SHA256"}
                        </button>
                      );
                    })()}
                    {/* Manual "Consolidate as SHA256 IOC" — MD5/SHA1 cards only.
                        Shows resolved canonical SHA256 count for any IOC in this card.
                        Click promotes all resolvable weak hashes to SHA256 in one go. */}
                    {["MD5","SHA1"].includes(cat) && (() => {
                      const resolvable = arr.filter(v => {
                        const k = `${cat}::${String(v).toLowerCase()}`;
                        const canonical = enrichCache[k]?.data?._canonicalSHA256;
                        if (!canonical) return false;
                        const alreadyIn = ((iocData || {}).SHA256 || []).some(s => s.toLowerCase() === canonical);
                        return !alreadyIn;
                      });
                      if (!resolvable.length) return null;
                      return (
                        <button
                          onClick={() => manualConsolidateToSHA256(cat, resolvable)}
                          title={`Manually promote ${resolvable.length} ${cat}${resolvable.length !== 1 ? "es" : ""} to SHA256 IOCs (using canonical SHA256 resolved from enrichment)`}
                          className="flex items-center gap-1 rounded-md px-2 py-1 text-xs font-bold"
                          style={{
                            color: "#160b02",
                            backgroundColor: "#ff9f43",
                            border: "1px solid rgba(255,159,67,0.7)",
                            boxShadow: "0 0 12px rgba(255,159,67,0.4)",
                            cursor: "pointer",
                          }}>
                          <Zap size={11} /> Consolidate as SHA256 ({resolvable.length})
                        </button>
                      );
                    })()}
                    <span className="hidden sm:flex items-center justify-center text-base font-extrabold tabular-nums rounded-lg px-2.5 py-0.5 min-w-[2.2rem]"
                      style={{ backgroundColor: `${c}22`, color: c, border: `1px solid ${c}66`, textShadow: `0 0 10px ${c}66` }}>
                      {arr.length}
                    </span>
                    {/* Inline remove-card confirmation: click X → shows Confirm/Cancel */}
                    {confirmRemoveCat === cat ? (
                      <div className="flex items-center gap-1 rounded-md px-1.5 py-1"
                        style={{ background: "rgba(242,84,91,0.08)", border: "1px solid rgba(242,84,91,0.4)" }}>
                        <span className="text-[10px] font-semibold" style={{ color: "#ff9aa0" }}>Remove {arr.length}?</span>
                        <button onClick={(e) => {
                            e.stopPropagation();
                            // Wipe entire cat + its enrichCache entries + associated pivots
                            setIocData(prev => {
                              if (!prev) return prev;
                              const next = { ...prev };
                              delete next[cat];
                              return next;
                            });
                            setEnrichCache(prev => {
                              const next = { ...prev };
                              arr.forEach(v => { delete next[`${cat}::${v}`]; });
                              return next;
                            });
                            setConfirmRemoveCat(null);
                          }}
                          title="Confirm removal"
                          className="flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-bold"
                          style={{ color: "#160b02", background: "#f2545b", border: "none", cursor: "pointer" }}>
                          <Check size={10} /> Yes
                        </button>
                        <button onClick={(e) => { e.stopPropagation(); setConfirmRemoveCat(null); }}
                          title="Cancel"
                          className="rounded px-1.5 py-0.5 text-[10px] font-bold"
                          style={{ color: "#8b84a6", background: "rgba(132,116,190,0.1)", border: "1px solid rgba(132,116,190,0.25)", cursor: "pointer" }}>
                          No
                        </button>
                      </div>
                    ) : (
                      <button onClick={(e) => { e.stopPropagation(); setConfirmRemoveCat(cat); }}
                        title={`Remove all ${arr.length} ${cat} IOC${arr.length !== 1 ? "s" : ""} and delete this card`}
                        className="rounded-md p-1"
                        style={{ color: "#8b84a6", background: "transparent", border: "1px solid rgba(132,116,190,0.2)", cursor: "pointer" }}>
                        <X size={12} />
                      </button>
                    )}
                  </div>
                </div>

                <div className="px-4 py-2 overflow-y-auto flex-1" style={{ maxHeight: focusCat === cat ? "none" : 420 }}>
                  {customAddCat === cat && (
                    <div className="flex gap-1.5 mb-2 pb-2" style={{ borderBottom: `1px solid ${c}22` }}>
                      <input
                        autoFocus
                        value={customAddValue}
                        onChange={(e) => setCustomAddValue(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && customAddValue.trim()) {
                            addPivotIOC(cat, customAddValue.trim(), "Manual");
                            setCustomAddValue("");
                          }
                          if (e.key === "Escape") setCustomAddCat(null);
                        }}
                        placeholder={`Add ${cat} indicator...`}
                        className="flex-1 rounded px-2 py-1 text-xs outline-none"
                        style={{ backgroundColor: "rgba(0,0,0,0.4)", border: `1px solid ${c}44`, color: "#efecf8" }}
                      />
                      <button onClick={() => { if (customAddValue.trim()) { addPivotIOC(cat, customAddValue.trim(), "Manual"); setCustomAddValue(""); } }}
                        className="rounded px-2 py-1 text-xs font-bold"
                        style={{ color: "#160b02", backgroundColor: c, cursor: "pointer", border: "none" }}>
                        Add</button>
                    </div>
                  )}
                  {shown.map((ioc, i) => {
                    const huntReady = isReg && huntReadySet.has(arr[i]);
                    const rowKey = `${cat}-i-${i}`;
                    const isCopied = copied === rowKey;
                    const isEditing = editingKey === rowKey;
                    const eKey = `${cat}::${arr[i]}`;
                    const enr = enrichCache[eKey];
                    const enrichable = ["IPV4","IPV6","DOMAIN","URL","MD5","SHA1","SHA256","SHA512","SSDEEP","IMPHASH","AUTHENTIHASH","CVE","FILE_NAME"].includes(cat);
                    // Precedence: row override > card/global effective (inheritedCollapse from card scope).
                    const isRowCollapsed = rowOverride[eKey] !== undefined ? rowOverride[eKey] : inheritedCollapse;
                    const isBlasting = blastNodes.has(arr[i]) || blastNodes.has(arr[i].toLowerCase());
                    return (
                      <div key={i} data-ioc={eKey} style={
                        isBlasting ? {
                          borderRadius: "6px",
                          animation: "hashBlast 0.95s ease-out forwards",
                        } : hoveredActionRow === eKey ? {
                          background: `${c}14`, borderRadius: "6px",
                          boxShadow: `inset 0 0 0 1px ${c}44`,
                          transition: "background 0.15s, box-shadow 0.15s",
                        } : {
                          transition: "background 0.15s, box-shadow 0.15s",
                        }
                      }>
                        <div className="group flex items-start gap-1.5 py-0.5 leading-relaxed"
                          draggable
                          onDragStart={(e) => { e.dataTransfer.setData("text/plain", arr[i]); handleDragStart(cat, arr[i]); }}
                          onDragEnd={handleDragEnd}
                          title={huntReady ? "Hunt-ready: key + value captured — enriches the hunt queries below" : undefined}
                          style={{ cursor: "grab" }}>
                          <span className="text-xs shrink-0" style={{ color: `${c}aa`, userSelect: "none" }}>›</span>
                          {isEditing ? (
                            <input
                              autoFocus
                              value={editValue}
                              onChange={(e) => setEditValue(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") editIoc(cat, arr[i], editValue);
                                if (e.key === "Escape") setEditingKey(null);
                              }}
                              onBlur={() => editIoc(cat, arr[i], editValue)}
                              className="text-xs flex-1 min-w-0 rounded px-1 py-0.5 outline-none"
                              style={{ backgroundColor: "rgba(252,165,10,0.08)", border: "1px solid rgba(252,165,10,0.4)", color: "#efecf8" }}
                            />
                          ) : (
                          <span className="ie-mono text-xs break-all flex-1 min-w-0"
                            style={{ color: huntReady ? "#f3ddfa" : "#d9d3ef", fontWeight: huntReady ? 600 : 400 }}>
                            {ioc}
                            {originData?.[cat]?.[arr[i]]?.startsWith?.("pivot:") && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle"
                                style={{ color: "#e86aa6", backgroundColor: "rgba(232,106,166,0.12)", border: "1px solid rgba(232,106,166,0.3)" }}>
                                Pivot: {originData[cat][arr[i]].slice(6)}
                              </span>
                            )}
                            {/* Source provenance — only shown once more than one source has been
                                merged in (Add Another Article / Add Custom IOCs); a single-source
                                session has nothing ambiguous to label. */}
                            {articleSources.length > 1 && originData?.[cat]?.[arr[i]]?.startsWith?.("article:") && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle" title="Which merged-in article this indicator came from"
                                style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.12)", border: "1px solid rgba(185,165,255,0.3)" }}>
                                {originData[cat][arr[i]].slice(8)}
                              </span>
                            )}
                            {originData?.[cat]?.[arr[i]] === "custom" && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle" title="Manually added via Add Custom IOCs"
                                style={{ color: "#a3e635", backgroundColor: "rgba(163,230,53,0.12)", border: "1px solid rgba(163,230,53,0.3)" }}>
                                Custom
                              </span>
                            )}
                            {enr?.data?.domainReg?.state === "deleted" && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle font-bold"
                                style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.15)", border: "1px solid rgba(255,159,67,0.3)" }}>
                                ● Domain Deleted / Taken Down
                              </span>
                            )}
                            {["DOMAIN","URL"].includes(cat) && !/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(arr[i]) && (() => {
                              const dr = enr?.data?.domainReg;
                              const sd = enr?.data?.urlscan;
                              const hasReg = dr?.state === "active" && dr?.ageDays != null;
                              const ageDays = hasReg ? dr.ageDays : (sd?.apexAgeDays != null ? sd.apexAgeDays : null);
                              if (ageDays == null) return null;
                              const isNew = ageDays < 90;
                              const isYoung = ageDays >= 90 && ageDays < 180;
                              if (!isNew && !isYoung) return null;
                              return (
                                <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle font-bold"
                                  style={{
                                    color: isNew ? "#ff9f43" : "#f5b53a",
                                    backgroundColor: isNew ? "rgba(255,159,67,0.15)" : "rgba(245,181,58,0.15)",
                                    border: `1px solid ${isNew ? "rgba(255,159,67,0.3)" : "rgba(245,181,58,0.3)"}`,
                                  }}>
                                  {isNew ? "● Newly Created Domain" : "● Young Domain"}
                                </span>
                              );
                            })()}
                            {/* In-flight indicator: partial data exists but more engines still running */}
                            {enr?.loading && enr?.data && (
                              <span className="ml-1 inline-flex items-center" title="Enrichment still in progress — more data arriving">
                                <Loader2 size={10} className="animate-spin" style={{ color: "#6a6385" }} />
                              </span>
                            )}
                            {isRowCollapsed && enr?.data?._verdict && (
                              <span className="ml-1.5 text-[9px] rounded px-1.5 py-0.5 align-middle font-bold"
                                title={enr.data._verdict === "Unknown" ? "Overall verdict: no source flagged or cleared this IOC" : `Overall verdict across all engines: ${enr.data._verdict}`} style={{
                                color: enr.data._verdict === "Malicious" ? "#f2545b" : enr.data._verdict === "Suspicious" ? "#f5b53a" : enr.data._verdict === "Whitelisted" ? "#3ee0a1" : "#8b84a6",
                                backgroundColor: enr.data._verdict === "Malicious" ? "rgba(242,84,91,0.15)" : enr.data._verdict === "Suspicious" ? "rgba(245,181,58,0.15)" : enr.data._verdict === "Whitelisted" ? "rgba(62,224,161,0.15)" : "rgba(145,136,170,0.15)",
                                border: `1px solid ${enr.data._verdict === "Malicious" ? "rgba(242,84,91,0.4)" : enr.data._verdict === "Suspicious" ? "rgba(245,181,58,0.4)" : enr.data._verdict === "Whitelisted" ? "rgba(62,224,161,0.4)" : "rgba(145,136,170,0.3)"}`,
                              }}>
                                {enr.data._verdict === "Malicious" ? "●" : enr.data._verdict === "Suspicious" ? "●" : enr.data._verdict === "Whitelisted" ? "●" : "○"} {enr.data._verdict === "Unknown" ? (enr.data.virustotal ? "Unknown" : "Unknown - Check VirusTotal") : enr.data._verdict}
                              </span>
                            )}
                            {enr?.data?.domainReg?.state === "active" && enr?.data?.domainReg?.status && /client.?hold|server.?hold/i.test(enr.data.domainReg.status) && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle font-bold"
                                style={{ color: "#f0a030", backgroundColor: "rgba(245,158,11,0.15)", border: "1px solid rgba(245,158,11,0.3)" }}>
                                ● Domain Suspended / Registrar Hold
                              </span>
                            )}
                            {enr?.data?.domainReg?.state === "active" && enr?.data?.domainReg?.status && /redemption.?period|pending.?delete/i.test(enr.data.domainReg.status) && (
                              <span className="ml-1.5 text-[9px] rounded px-1 py-0.5 align-middle font-bold"
                                style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.15)", border: "1px solid rgba(255,159,67,0.3)" }}>
                                ● Domain Pending Deletion
                              </span>
                            )}
                          </span>
                          )}
                          {enr?.data && (
                            <button onClick={() => setRowOverride((p) => ({ ...p, [eKey]: !isRowCollapsed }))}
                              title={isRowCollapsed ? "Expand this indicator" : "Collapse this indicator"}
                              className="shrink-0 rounded-md p-1 opacity-60 hover:opacity-100 transition-opacity"
                              style={{ color: c }}>
                              <ChevronDown size={14} style={{ transform: isRowCollapsed ? "rotate(-90deg)" : "rotate(0deg)", transition: "transform 0.2s ease" }} />
                            </button>
                          )}
                          {enrichable && (
                            <button onClick={() => enrichIOC(cat, arr[i])}
                              onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                              title="Enrich via ThreatFox / URLhaus / MalwareBazaar / OTX"
                              className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                              style={{ color: enr?.data ? "#3ee0a1" : enr?.error ? "#ff7a70" : "#cdb8ff" }}>
                              {enr?.loading ? <Loader2 size={14} className="animate-spin" /> : <Search size={14} />}
                            </button>
                          )}
                          {enrichable && enr?.data && !enr?.loading && (
                            <button onClick={() => enrichIOC(cat, arr[i], { fresh: true })}
                              onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                              title="Refresh: re-run every engine with live data, skipping the cache (results are cached for 6h to 3 days)"
                              className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                              style={{ color: "#cdb8ff" }}>
                              <RefreshCw size={13} />
                            </button>
                          )}
                          {vtLink(cat, arr[i]) && (
                            <a href={vtLink(cat, arr[i])} target="_blank" rel="noreferrer noopener"
                              onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                              title="Open in VirusTotal"
                              className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity flex items-center justify-center"
                              style={{ width: 26, height: 26 }}>
                              <img src="https://www.virustotal.com/gui/images/favicon.png" alt="VT" width={14} height={14} style={{ display: "block", marginTop: "-1px" }} />
                            </a>
                          )}
                          <button onClick={() => copyText(ioc, rowKey)}
                            onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                            title="Copy this indicator"
                            className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                            style={{ color: isCopied ? c : "#8b84a6" }}>
                            {isCopied ? <Check size={16} /> : <Copy size={16} />}
                          </button>
                          <button onClick={() => { setEditingKey(rowKey); setEditValue(arr[i]); }}
                            onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                            title="Edit this indicator"
                            className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                            style={{ color: "#8b84a6" }}>
                            <Pencil size={14} />
                          </button>
                          {/* Move to category — inline dropdown when active */}
                          {movingKey === eKey ? (
                            <div className="relative shrink-0">
                              <select
                                autoFocus
                                defaultValue=""
                                onChange={(e) => { if (e.target.value) moveIoc(cat, arr[i], e.target.value); }}
                                onBlur={() => setMovingKey(null)}
                                className="rounded-md text-[10px] px-1.5 py-0.5 outline-none"
                                style={{ background: "rgba(15,13,25,0.97)", border: "1px solid rgba(252,165,10,0.5)", color: "#fca50a", cursor: "pointer" }}>
                                <option value="" disabled>Move to…</option>
                                {ALL_IOC_CATS.filter((c) => c !== cat).map((c) => (
                                  <option key={c} value={c}>{c}</option>
                                ))}
                              </select>
                            </div>
                          ) : (
                            <button onClick={() => setMovingKey(eKey)}
                              onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                              title="Move to another category"
                              className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                              style={{ color: "#8b84a6" }}>
                              <Share2 size={13} />
                            </button>
                          )}
                          <button onClick={() => removeIoc(cat, arr[i])}
                            onMouseEnter={() => setHoveredActionRow(eKey)} onMouseLeave={() => setHoveredActionRow(null)}
                            title="Discard this indicator"
                            className="shrink-0 rounded-md p-1 opacity-50 hover:opacity-100 transition-opacity"
                            style={{ color: "#ff7a70" }}>
                            <X size={16} />
                          </button>
                        </div>
                        {enr?.data && (() => {
                          const d = enr.data;
                          const isHash = ["MD5","SHA1","SHA256","SHA512"].includes(cat);
                          const isIP = ["IPV4","IPV6"].includes(cat);
                          // Safety net beyond the parse-time reserved-range filter (which
                          // already keeps most of these from ever becoming a card) —
                          // catches a manually-added IOC, or a range that filter doesn't
                          // know about, using the same local classifier plus authoritative
                          // "this is reserved" signals from AbuseIPDB (isPublic: false) and
                          // VirusTotal (tags: ["reserved"]) when they're stronger/more
                          // specific than the local check. When it fires, everything else
                          // (verdict, ThreatFox, reputation, etc.) is skipped — a reserved
                          // address is never real attacker infrastructure.
                          const reservedLabel = isIP ? (
                            classifyIPPurpose(arr[i])
                            || (d.abuseipdb?.isPublic === false ? (d.abuseipdb.usageType || "Reserved") : null)
                            || (Array.isArray(d.virustotal?.tags) && d.virustotal.tags.some((t) => /reserved/i.test(t)) ? "Reserved" : null)
                          ) : null;
                          if (reservedLabel) {
                            return (
                              <div className="ie-detail ml-4 mb-1.5 text-[12px]">
                                <span className="rounded-full px-2 py-0.5 font-bold inline-flex items-center gap-1" style={{ color: "#f5b53a", backgroundColor: "rgba(245,181,58,0.10)", border: "1px solid rgba(245,181,58,0.35)" }}
                                  title="This address is within a special-purpose/non-routable range — never real attacker infrastructure, so no further enrichment is shown.">
                                  ● {reservedLabel} — Non-Routable IP Address
                                </span>
                              </div>
                            );
                          }
                          const isDomUrl = ["DOMAIN","URL"].includes(cat);
                          const isIpAsDomain = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(arr[i]);
                          const hasVerdict = d._verdict && d._verdict !== "Unknown";
                          // "Clean" no longer gets its own card — it's not a
                          // dominant signal anymore (see verdict cascade), so
                          // surfacing it here would visually overstate it.
                          const hasCrowdstrike = !!d.crowdstrike && d.crowdstrike.status !== "clean";
                          const hasThreatfox = !!d.threatfox;
                          const hasMalBaz = !!d.malwarebazaar;
                          const hasUrlhaus = !!d.urlhaus;
                          const hasPhishtank = !!d.phishtank;
                          const hasRockyRaccoon = !!d.rockyRaccoon;
                          const hasOtx = !!d.otx;
                          const hasAbuse = !!d.abuseipdb;
                          const hasValidin = !!d.validin;
                          const hasGeo = !!d.whoisASN;
                          const hasUrlscan = !!d.urlscan;
                          const hasTimeline = !!d._timeline;
                          const hasDomainReg = isDomUrl && !isIpAsDomain && !!d.domainReg;
                          // Layer 1 = RDAP registration date (authoritative).
                          // Layer 2 = urlscan apex first-sighting (observational),
                          // used only when Layer 1 produced no registration date.
                          const layer1Ok = hasDomainReg && d.domainReg.state === "active" && d.domainReg.ageDays != null;
                          const hasApexObs = isDomUrl && !isIpAsDomain && !layer1Ok
                            && d.domainReg?.state !== "deleted" && d.urlscan?.apexAgeDays != null;
                          const hasWhois = !!d.whois;
                          const hasShodan = !!d.shodan;
                          const hasSansIsc = !!d.sansIsc;
                          const hasCisaKev = !!d.cisaKev;
                          const hasEpss = !!d.epss;
                          const hasNvd = !!d.nvd;
                          const hasCircl = !!d.circl;
                          const hasKaspersky = !!d.kaspersky;
                          const hasVT = !!d.virustotal;
                          const hasPivotIP = hasUrlscan && d.urlscan.servingIP && d.urlscan.servingIP !== arr[i];
                          const isCondensed = isRowCollapsed;
                          // Compact row: bold label on the left, chips flowing right
                          const secRow = (label, children, hint) => (
                            <div className="flex items-start gap-2 py-0.5">
                              <span className="shrink-0 pt-0.5" style={{ width: "124px" }}>
                                <span className="block text-[11px] uppercase tracking-widest font-black" style={{ color: "#bcb5d8", letterSpacing: "1.4px" }}>{label}</span>
                                {hint && <span className="block text-[10px] leading-tight mt-0.5" style={{ color: "#a29bc2" }}>{hint}</span>}
                              </span>
                              <div className="flex flex-wrap items-start gap-1 flex-1 min-w-0">{children}</div>
                            </div>
                          );
                          // Shared building blocks for the evidence panels below.
                          const pill = (color) => ({ color, backgroundColor: `${color}14`, border: `1px solid ${color}40` });
                          const accent = (color) => ({ background: `${color}0d`, borderLeft: `3px solid ${color}`, borderRadius: 6 });
                          const kvRow = (label, content, k) => content ? (
                            <div key={k || label} className="flex items-start gap-2 py-0.5">
                              <span className="shrink-0 text-[11px] uppercase tracking-wider font-bold pt-0.5" style={{ color: "#aaa3c8", width: 108 }}>{label}</span>
                              <span className="min-w-0 flex-1 flex flex-wrap items-center gap-1" style={{ color: "#ddd7f1" }}>{content}</span>
                            </div>
                          ) : null;
                          const copyChip = (val, ck, opts = {}) => (
                            <button key={ck} onClick={() => copyText(val, `${eKey}::cp::${ck}`)} title="Click to copy"
                              className="rounded px-1.5 py-0.5 text-left"
                              style={{ ...pill(opts.color || "#c8c2e0"), cursor: "pointer", fontFamily: opts.mono ? "monospace" : "inherit", wordBreak: "break-all" }}>
                              {copied === `${eKey}::cp::${ck}` ? "Copied!" : val}
                            </button>
                          );
                          const extLink = (href, text, color) => (
                            <a key={href} href={href} target="_blank" rel="noreferrer noopener" className="rounded px-1.5 py-0.5"
                              style={{ ...pill(color || "#e86aa6"), textDecoration: "none" }}>{text} ↗</a>
                          );
                          return (
                          <div className="ie-detail ml-4 mb-1.5 text-[12px]">
                            {/* Provenance badge — shown when this SHA256 card received data via hash dedup */}
                            {d._sourcedFrom && (
                              <div className="flex items-center gap-2 mb-2 rounded-lg px-2.5 py-1.5"
                                style={{ background: "rgba(185,165,255,0.08)", border: "1px solid rgba(185,165,255,0.3)" }}>
                                <span style={{ color: "#b9a5ff" }}>Enrichment data sourced from {d._sourcedFrom.cat} <span style={{ fontFamily: "monospace" }}>{d._sourcedFrom.value.slice(0,16)}…</span> — partial results until re-enriched as SHA256</span>
                                <button onClick={() => { const newKey = `SHA256::${arr[i]}`; setEnrichCache(c=>({...c,[newKey]:undefined})); enrichIOC("SHA256", arr[i]); }}
                                  className="shrink-0 rounded-md px-2 py-0.5 text-[12px] font-bold"
                                  style={{ color: "#160b02", background: "#b9a5ff", border: "none", cursor: "pointer" }}>
                                  Re-enrich as SHA256
                                </button>
                              </div>
                            )}
                            {/* ── WHY THIS VERDICT (deciding engines, conflicts, family consensus, FP-risk) ── */}
                            {!isCondensed && (() => {
                              const sig = deriveVerdictSignals(d, cat);
                              const polOf = { Malicious: "mal", Suspicious: "susp", Whitelisted: "clean" }[d._verdict];
                              const drivers = polOf ? sig.filter((x) => x.polarity === polOf).sort((a, b) => b.weight - a.weight) : [];
                              const against = polOf === "clean" ? sig.filter((x) => x.polarity !== "clean") : polOf ? sig.filter((x) => x.polarity === "clean") : [];
                              const family = deriveFamilyConsensus(d);
                              const risk = deriveRiskContext(d);
                              const flaggedBad = d._verdict === "Malicious" || d._verdict === "Suspicious";
                              const vc = d._verdict === "Malicious" ? "#f2545b" : d._verdict === "Suspicious" ? "#f5b53a" : d._verdict === "Whitelisted" ? "#3ee0a1" : "#bcb5d8";
                              const dr = d.domainReg;
                              const vtCertDays = d.virustotal?.cert?.notBefore ? Math.floor((Date.now() - new Date(d.virustotal.cert.notBefore).getTime()) / 86400000) : null;
                              const certAge = d.urlscan?.tlsAgeDays ?? (vtCertDays != null && !isNaN(vtCertDays) ? vtCertDays : null);
                              const fresh = isDomUrl && !isIpAsDomain && dr?.state === "active" && dr.ageDays != null && dr.ageDays < 90 && certAge != null && certAge < 30
                                ? `Domain ${smartAge(dr.ageDays)} old · TLS certificate ${smartAge(certAge)} old` : null;
                              const roles = deriveInfraRole(d, cat);
                              const cves = cat === "CVE" ? [] : deriveExploitedCves(d);
                              // Unknown: say plainly that nothing decided it, and show what each source returned.
                              const isUnknown = !d._verdict || d._verdict === "Unknown";
                              const checked = [];
                              if (isUnknown) {
                                const st = d.virustotal?.detectionStats;
                                if (st) {
                                  const tot = st.malicious + st.suspicious + st.harmless + st.undetected;
                                  checked.push(["VirusTotal", `${st.malicious + st.suspicious}/${tot} engines flagged`]);
                                } else if (d.virustotal) checked.push(["VirusTotal", "no detections or votes"]);
                                if (d.abuseipdb) checked.push(["AbuseIPDB", `${d.abuseipdb.score || 0}% confidence · ${d.abuseipdb.reports || 0} report${d.abuseipdb.reports === 1 ? "" : "s"}`]);
                                if (d.otx) checked.push(["OTX", `${d.otx.pulses || 0} threat report${d.otx.pulses === 1 ? "" : "s"}`]);
                                if (d.kaspersky) checked.push(["Kaspersky", d.kaspersky.zone === "green" && !isHash ? "unclassified" : `${d.kaspersky.zone || "no"} zone`]);
                                if (d.sansIsc) checked.push(["SANS ISC", `${d.sansIsc.attacks || 0} reported attack${d.sansIsc.attacks === 1 ? "" : "s"}`]);
                                if (d.validin) checked.push(["Validin", d.validin.verdict || "no annotations"]);
                                if (d.urlscan) checked.push(["urlscan.io", d.urlscan.overallMalicious ? "malicious" : "not flagged"]);
                                if (d.hybridAnalysis) checked.push(["Hybrid Analysis", d.hybridAnalysis.threatScore != null ? `threat score ${d.hybridAnalysis.threatScore}/100` : (d.hybridAnalysis.verdict || "no verdict")]);
                                if (d.triage) checked.push(["Tri.age", d.triage.score != null ? `score ${d.triage.score}/10` : "no score"]);
                              }
                              if (!isUnknown && !drivers.length && !family.length && !risk.reasons.length && !fresh && !roles.length && !cves.length) return null;
                              return secRow("Why This Verdict", (
                                <div className="w-full rounded-md p-2 flex flex-col gap-1.5" style={accent(vc)}>
                                  {isUnknown && (
                                    <div className="flex flex-col gap-1">
                                      <div className="flex flex-wrap items-center gap-1">
                                        <span className="rounded px-1.5 py-0.5 font-bold" style={pill(vc)}>○ Unknown</span>
                                        <span style={{ color: "#cfc9e4" }}>No source flagged this {isIP ? "IP" : cat === "DOMAIN" ? "domain" : cat === "URL" ? "URL" : isHash ? "file" : "indicator"} as malicious or suspicious, and none confirmed it as legitimate. Treat it as unverified, not clean.</span>
                                      </div>
                                      {checked.length > 0 && (
                                        <div className="flex flex-wrap items-center gap-1">
                                          <span style={{ color: "#bcb5d8" }}>Sources checked:</span>
                                          {checked.map(([eng, txt]) => (
                                            <span key={eng} className="rounded px-1.5 py-0.5" style={pill("#bcb5d8")}><b>{eng}</b> · {txt}</span>
                                          ))}
                                        </div>
                                      )}
                                      {!d.virustotal && <span style={{ color: "#bcb5d8" }}>VirusTotal was not checked for this one. Worth a manual look.</span>}
                                    </div>
                                  )}
                                  {drivers.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill(vc)}>{d._verdict === "Malicious" ? "●" : d._verdict === "Suspicious" ? "●" : "●"} {d._verdict}</span>
                                      <span style={{ color: "#bcb5d8" }}>decided by</span>
                                      {drivers.slice(0, 5).map((x, i) => (
                                        <span key={i} className="rounded px-1.5 py-0.5" style={pill(vc)}><b>{x.engine}</b> · {x.text}</span>
                                      ))}
                                    </div>
                                  )}
                                  {against.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#f0a030")}>Conflicting signals</span>
                                      {against.slice(0, 4).map((x, i) => (
                                        <span key={i} className="rounded px-1.5 py-0.5" style={pill(x.polarity === "clean" ? "#3ee0a1" : "#f5b53a")}><b>{x.engine}</b> · {x.text}</span>
                                      ))}
                                      <span style={{ color: "#bcb5d8" }}>— verify before acting</span>
                                    </div>
                                  )}
                                  {family.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#cdb8ff")}>Malware family</span>
                                      {family.map((f) => (
                                        <span key={f.name} className="rounded px-1.5 py-0.5" style={pill("#cdb8ff")}>
                                          <b>{f.name}</b> <span style={{ color: "#bcb5d8" }}>· {f.sources.join(", ")}</span>
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                  {roles.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#9ad0ff")} title="What this infrastructure is used for, from the sources that reported it">Infrastructure role</span>
                                      {roles.map((r) => (
                                        <span key={r.role} className="rounded px-1.5 py-0.5" style={pill(INFRA_ROLE_COLOR[r.role] || "#9ad0ff")}>
                                          <b>{r.role}</b> <span style={{ color: "#bcb5d8" }}>· {r.sources.join(", ")}</span>
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                  {cves.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#f0a6ff")} title="CVE IDs named in this indicator's detections, tags or rules">Exploits</span>
                                      {cves.map((c) => {
                                        const inList = (iocData?.CVE || []).some((x) => String(x).toUpperCase() === c.id);
                                        return (
                                          <button key={c.id} type="button"
                                            onClick={() => { if (!inList) mergeIntoResults({ CVE: [c.id] }, { CVE: { [c.id]: "custom" } }, "custom"); enrichIOC("CVE", c.id); }}
                                            title={inList ? `${c.id} is already in the CVE list` : `Add ${c.id} to the CVE list and enrich it (CISA KEV, EPSS, NVD)`}
                                            className="rounded px-1.5 py-0.5 text-left" style={{ ...pill("#f0a6ff"), cursor: "pointer" }}>
                                            <b className="ie-mono">{c.id}</b> <span style={{ color: "#bcb5d8" }}>· {c.sources.join(", ")}{inList ? " · in CVE list" : " · + add & enrich"}</span>
                                          </button>
                                        );
                                      })}
                                    </div>
                                  )}
                                  {risk.reasons.length > 0 && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill(flaggedBad ? "#f0a030" : "#e86aa6")}>Shared / popular infrastructure</span>
                                      {risk.reasons.map((r) => <span key={r} className="rounded px-1.5 py-0.5" style={pill("#e86aa6")}>{r}</span>)}
                                      <span style={{ color: flaggedBad ? "#f5b53a" : "#bcb5d8" }}>
                                        {flaggedBad
                                          ? "— flagged despite this: could be a compromised site or an abused legitimate service — verify before blocking outright"
                                          : "— blocking this indicator outright may cause collateral damage"}
                                      </span>
                                    </div>
                                  )}
                                  {fresh && (
                                    <div className="flex flex-wrap items-center gap-1">
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#ff9f43")}>Freshly stood-up infrastructure</span>
                                      <span style={{ color: "#ddd7f1" }}>{fresh}</span>
                                      <span style={{ color: "#bcb5d8" }}>— typical of phishing / C2 kits</span>
                                    </div>
                                  )}
                                </div>
                              ), "Deciding engines · conflicts · risk context");
                            })()}
                            {/* ── VERDICT & IDENTITY ── */}
                            {!isCondensed && cat === "CVE" && (hasCisaKev || hasEpss || hasNvd) && secRow("Vulnerability Brief", (
                              <>
                                  {hasCisaKev && d.cisaKev.listed && (
                                    <span className="rounded-full px-2 py-0.5 font-bold" style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.15)", border: "1px solid rgba(255,159,67,0.4)" }}
                                      title="CISA Known Exploited Vulnerabilities catalog — confirmed active exploitation in the wild">
                                      ● CISA KEV · Actively Exploited{d.cisaKev.dateAdded ? ` · Added ${d.cisaKev.dateAdded}` : ""}{d.cisaKev.dueDate ? ` · Remediate by ${d.cisaKev.dueDate}` : ""}{d.cisaKev.ransomwareUse ? ` · Ransomware use: ${d.cisaKev.ransomwareUse}` : ""}
                                    </span>
                                  )}
                                  {hasCisaKev && !d.cisaKev.listed && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#bcb5d8", backgroundColor: "rgba(145,136,170,0.08)", border: "1px solid rgba(145,136,170,0.25)" }}>
                                      ○ CISA KEV · Not listed
                                    </span>
                                  )}
                                  {hasEpss && (
                                    <span className="rounded-full px-2 py-0.5" style={{
                                      color: d.epss.score >= 50 ? "#f5b53a" : "#bcb5d8",
                                      backgroundColor: d.epss.score >= 50 ? "rgba(245,181,58,0.10)" : "rgba(145,136,170,0.08)",
                                      border: `1px solid ${d.epss.score >= 50 ? "rgba(245,181,58,0.35)" : "rgba(145,136,170,0.25)"}`,
                                    }} title="EPSS — Exploit Prediction Scoring System (first.org): probability of exploitation in the next 30 days">
                                      {d.epss.score >= 50 ? "●" : "○"} EPSS · {d.epss.score}% (30-day exploitation probability, {d.epss.percentile}th percentile)
                                    </span>
                                  )}
                                  {hasNvd && (
                                    <span className="flex flex-col gap-0.5">
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: (d.nvd.cvss || 0) >= 9 ? "#ff9f43" : (d.nvd.cvss || 0) >= 7 ? "#f5b53a" : "#3ee0a1",
                                        backgroundColor: (d.nvd.cvss || 0) >= 9 ? "rgba(255,159,67,0.10)" : (d.nvd.cvss || 0) >= 7 ? "rgba(245,181,58,0.10)" : "rgba(62,224,161,0.08)",
                                        border: `1px solid ${(d.nvd.cvss || 0) >= 9 ? "rgba(255,159,67,0.3)" : (d.nvd.cvss || 0) >= 7 ? "rgba(245,181,58,0.3)" : "rgba(62,224,161,0.3)"}`,
                                      }} title="NVD (National Vulnerability Database) — severity is shown as context only and does not by itself drive the verdict">
                                        NVD · CVSS {d.nvd.cvss ?? "—"}{d.nvd.severity ? ` (${d.nvd.severity})` : ""}{d.nvd.published ? ` · Published ${d.nvd.published}` : ""}
                                      </span>
                                      {(d.nvd.kevName || d.nvd.description) && (
                                        <span className="rounded-md px-2 py-1 text-[12px] leading-snug" style={{ color: "#b4acd0", backgroundColor: "rgba(150,140,180,0.05)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                          {d.nvd.kevName && <b style={{ color: "#f4f1fb" }}>{d.nvd.kevName}{d.cisaKev?.vendorProject || d.cisaKev?.product ? ` — ${[d.cisaKev.vendorProject, d.cisaKev.product].filter(Boolean).join(" ")}` : ""}. </b>}
                                          {d.nvd.description ? (d.nvd.description.length > 380 ? d.nvd.description.slice(0, 380) + "…" : d.nvd.description) : ""}
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {hasNvd && (d.nvd.attackVector || d.nvd.complexity || d.nvd.privileges) && (() => {
                                    const n = d.nvd;
                                    const up = (x) => String(x || "").toUpperCase();
                                    const remote = up(n.attackVector) === "NETWORK" && up(n.complexity) === "LOW" && (up(n.privileges) === "NONE") && (!n.userInteraction || up(n.userInteraction) === "NONE");
                                    const title = (x) => { const t = String(x || ""); return t.charAt(0) + t.slice(1).toLowerCase(); };
                                    return (
                                      <div className="w-full rounded-md p-2 mt-0.5" style={accent(remote ? "#ff9f43" : "#b9a5ff")}>
                                        <div className="flex flex-wrap items-center gap-1">
                                          {remote && <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#ff9f43")}>Remotely exploitable · no authentication · no user interaction</span>}
                                          {n.attackVector && <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>Attack vector: {title(n.attackVector)}</span>}
                                          {n.complexity && <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>Complexity: {title(n.complexity)}</span>}
                                          {n.privileges && <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>Privileges: {title(n.privileges)}</span>}
                                          {n.userInteraction && <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>User interaction: {title(n.userInteraction)}</span>}
                                          {n.scope && <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>Scope: {title(n.scope)}</span>}
                                          {n.exploitability != null && <span className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")} title="NVD exploitability sub-score">Exploitability {n.exploitability}</span>}
                                          {n.impact != null && <span className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")} title="NVD impact sub-score">Impact {n.impact}</span>}
                                          {n.vector && copyChip(n.vector, "cvss-vector", { mono: true, color: "#c8c2e0" })}
                                        </div>
                                        {n.cwes?.length > 0 && kvRow("Weakness", n.cwes.map((w) => extLink(`https://cwe.mitre.org/data/definitions/${w.replace("CWE-", "")}.html`, w, "#cdb8ff")), "cwe")}
                                        {(n.products?.length > 0 || d.cisaKev?.product) && kvRow("Affected", (n.products?.length ? n.products : [[d.cisaKev.vendorProject, d.cisaKev.product].filter(Boolean).join(" ")]).map((pName) => <span key={pName} className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{pName}</span>), "affected")}
                                        {n.kevAction && kvRow("Required action", <span className="text-[12px] leading-snug" style={{ color: "#ffb4b4" }}>{n.kevAction.length > 300 ? n.kevAction.slice(0, 300) + "…" : n.kevAction}</span>, "action")}
                                        {n.refs?.patch?.length > 0 && kvRow("Patch / fix", n.refs.patch.map((r) => extLink(r.url, r.host, "#3ee0a1")), "patch")}
                                        {n.refs?.advisory?.length > 0 && kvRow("Vendor advisory", n.refs.advisory.map((r) => extLink(r.url, r.host, "#e86aa6")), "adv")}
                                        {n.refs?.mitigation?.length > 0 && kvRow("Mitigation", n.refs.mitigation.map((r) => extLink(r.url, r.host, "#f5b53a")), "mit")}
                                        {n.refs?.exploit?.length > 0 && kvRow("Public exploit", n.refs.exploit.map((r) => extLink(r.url, r.host, "#ff9f43")), "exp")}
                                        {(n.status || n.modified) && kvRow("Record", <span style={{ color: "#bcb5d8" }}>{n.status || ""}{n.modified ? ` · last modified ${fmtDate(n.modified)}` : ""}</span>, "rec")}
                                      </div>
                                    );
                                  })()}
                              </>
                            ), "Exploitation · severity · affected · fixes")}
                            {!isCondensed && (d._verdict || hasCrowdstrike || hasThreatfox || hasMalBaz || hasUrlhaus || hasPhishtank || hasCircl || (hasKaspersky && isHash)) && secRow("Verdict & Identity", (
                              <>
                                  {hasCrowdstrike && (
                                    <span className="rounded-full px-2 py-0.5 font-bold" style={{
                                      color: d.crowdstrike.status === "malicious" ? "#f2545b" : d.crowdstrike.status === "clean" ? "#3ee0a1" : "#bcb5d8",
                                      backgroundColor: d.crowdstrike.status === "malicious" ? "rgba(242,84,91,0.15)" : d.crowdstrike.status === "clean" ? "rgba(62,224,161,0.15)" : "rgba(145,136,170,0.15)",
                                      border: `1px solid ${d.crowdstrike.status === "malicious" ? "rgba(242,84,91,0.4)" : d.crowdstrike.status === "clean" ? "rgba(62,224,161,0.4)" : "rgba(145,136,170,0.3)"}`,
                                    }} title="CrowdStrike Falcon Static Analysis (ML), via Hybrid Analysis — treated as authoritative and supersedes every other engine's verdict when confident (clean/malicious)">
                                      CrowdStrike Falcon (ML) · {d.crowdstrike.statusRaw || d.crowdstrike.status}{d.crowdstrike.positives != null && d.crowdstrike.total != null ? ` · ${d.crowdstrike.positives}/${d.crowdstrike.total}` : ""}
                                    </span>
                                  )}
                                  {d._verdict && (
                                    <span className="rounded-full px-2 py-0.5 font-bold"
                                      title={hasVerdict ? "Overall verdict across all engines" : "Overall verdict: no source flagged or cleared this indicator"} style={{
                                      color: d._verdict === "Malicious" ? "#f2545b" : d._verdict === "Suspicious" ? "#f5b53a" : d._verdict === "Whitelisted" ? "#3ee0a1" : "#bcb5d8",
                                      backgroundColor: d._verdict === "Malicious" ? "rgba(242,84,91,0.15)" : d._verdict === "Suspicious" ? "rgba(245,181,58,0.15)" : d._verdict === "Whitelisted" ? "rgba(62,224,161,0.15)" : "rgba(145,136,170,0.15)",
                                      border: `1px solid ${d._verdict === "Malicious" ? "rgba(242,84,91,0.4)" : d._verdict === "Suspicious" ? "rgba(245,181,58,0.4)" : d._verdict === "Whitelisted" ? "rgba(62,224,161,0.4)" : "rgba(145,136,170,0.3)"}`,
                                    }}>
                                      {d._verdict === "Malicious" ? "●" : d._verdict === "Suspicious" ? "●" : d._verdict === "Whitelisted" ? "●" : "○"} {d._verdict === "Unknown" ? "Unknown · not enough evidence either way" : d._verdict}
                                    </span>
                                  )}
                                  {hasThreatfox && (
                                    <span className="flex flex-col gap-0.5">
                                      <span className="rounded-full px-2 py-0.5" style={{ color: "#f2545b", backgroundColor: "rgba(242,84,91,0.12)", border: "1px solid rgba(242,84,91,0.3)" }}>
                                        ThreatFox · {d.threatfox.malware}{d.threatfox.port ? <> · <b>C2 port {d.threatfox.port}</b></> : ""} · {d.threatfox.threat}{d.threatfox.confidence ? ` · ${d.threatfox.confidence}%` : ""}{d.threatfox.tags ? ` · ${d.threatfox.tags}` : ""}
                                        {d.threatfox.link && <>{" · "}<a href={d.threatfox.link} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>View</a></>}
                                      </span>
                                      {(d.threatfox.aliases?.length > 0 || d.threatfox.families?.length > 1 || d.threatfox.recordCount > 1 || d.threatfox.reference || d.threatfox.malpedia || d.threatfox.reporter) && (
                                        <span className="rounded-full px-2 py-0.5 text-[11px] flex flex-wrap items-center gap-x-2" style={{ color: "#ff9aa0", backgroundColor: "rgba(242,84,91,0.06)", border: "1px solid rgba(242,84,91,0.2)" }}>
                                          {d.threatfox.families?.length > 1 && <span>{d.threatfox.families.length} different families reported: {d.threatfox.families.join(", ")}</span>}
                                          {d.threatfox.recordCount > 1 && <span>{d.threatfox.recordCount} records</span>}
                                          {d.threatfox.aliases?.length > 0 && <span>aka {d.threatfox.aliases.join(", ")}</span>}
                                          {d.threatfox.reporter && <span>reported by {d.threatfox.reporter}</span>}
                                          {d.threatfox.reference && <a href={d.threatfox.reference} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>Reference ↗</a>}
                                          {d.threatfox.malpedia && <a href={d.threatfox.malpedia} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>Malpedia ↗</a>}
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {hasUrlhaus && (
                                    <span className="flex flex-col gap-0.5">
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: d.urlhaus.status === "online" ? "#f2545b" : "#f5b53a",
                                        backgroundColor: d.urlhaus.status === "online" ? "rgba(242,84,91,0.12)" : "rgba(245,181,58,0.12)",
                                        border: `1px solid ${d.urlhaus.status === "online" ? "rgba(242,84,91,0.3)" : "rgba(245,181,58,0.3)"}`,
                                      }}>
                                        URLhaus · {d.urlhaus.status === "online" ? "● Online" : "○ Offline"}{d.urlhaus.urls_total ? ` · ${d.urlhaus.urls_total} URLs${d.urlhaus.online != null ? ` (${d.urlhaus.online} online)` : ""}` : ""}{d.urlhaus.tags ? ` · ${d.urlhaus.tags}` : ""}
                                      </span>
                                      {d.urlhaus.blacklists?.length > 0 && (
                                        <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9aa0", backgroundColor: "rgba(242,84,91,0.06)", border: "1px solid rgba(242,84,91,0.2)" }}
                                          title="Host-level reputation lists returned alongside the URLhaus record">
                                          Blocklisted: {d.urlhaus.blacklists.join(" · ")}
                                        </span>
                                      )}
                                      {d.urlhaus.topUrls?.length > 0 && (
                                        <span className="rounded-md px-2 py-1 text-[11px] flex flex-col gap-0.5" style={{ color: "#b4acd0", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                          {d.urlhaus.topUrls.map((u) => (
                                            <span key={u.url} className="break-all" style={{ fontFamily: "monospace" }}>
                                              {u.status === "online" ? "●" : "○"} {defang(u.url)}{u.threat ? ` · ${u.threat.replace(/_/g, " ")}` : ""}{u.added ? ` · ${u.added}` : ""}
                                            </span>
                                          ))}
                                        </span>
                                      )}
                                      {d.urlhaus.payloadList?.length > 0 && (
                                        <span className="rounded-md px-2 py-1 text-[11px] flex flex-col gap-0.5" style={{ color: "#b4acd0", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                          {d.urlhaus.payloadList.map((p) => (
                                            <span key={p.sha256} className="flex flex-wrap items-center gap-1">
                                              <span>{p.filename || "payload"}{p.fileType ? ` (${p.fileType})` : ""}{p.signature ? ` · ${p.signature}` : ""}{p.vtPercent != null ? ` · VT ${p.vtPercent}%` : ""}</span>
                                              <span style={{ fontFamily: "monospace", color: "#bcb5d8" }}>{p.sha256.slice(0, 16)}…</span>
                                              {isPivotAdded("SHA256", p.sha256)
                                                ? <><span className="rounded px-1 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1" }}>Added</span><button onClick={() => removePivotIOC("SHA256", p.sha256)} className="rounded px-1 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: 11, lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button></>
                                                : <button onClick={() => addPivotIOC("SHA256", p.sha256, `URLhaus payload of ${arr[i]}`)} className="rounded px-1 font-bold" style={{ color: "#160b02", backgroundColor: "#e86aa6", cursor: "pointer", border: "none" }}>+ Add as IOC</button>}
                                            </span>
                                          ))}
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {hasPhishtank && (
                                    <span className="rounded-full px-2 py-0.5" style={{
                                      color: d.phishtank.verified && d.phishtank.valid ? "#f2545b" : "#bcb5d8",
                                      backgroundColor: d.phishtank.verified && d.phishtank.valid ? "rgba(242,84,91,0.12)" : "rgba(145,136,170,0.12)",
                                      border: `1px solid ${d.phishtank.verified && d.phishtank.valid ? "rgba(242,84,91,0.3)" : "rgba(145,136,170,0.25)"}`,
                                    }} title="PhishTank community-verified phishing report">
                                      {d.phishtank.verified && d.phishtank.valid ? "● PhishTank · Verified Phishing" : "○ PhishTank · Reported, unverified"}
                                      {d.phishtank.submittedAt ? ` · submitted ${d.phishtank.submittedAt.split("T")[0]}` : ""}{d.phishtank.verifiedAt ? ` · verified ${d.phishtank.verifiedAt.split("T")[0]}` : ""}
                                      {d.phishtank.detailPage && <>{" · "}<a href={d.phishtank.detailPage} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>Report</a></>}
                                    </span>
                                  )}
                                  {hasMalBaz && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#fca50a", backgroundColor: "rgba(252,165,10,0.12)", border: "1px solid rgba(252,165,10,0.3)" }}>
                                      MalBazaar · {d.malwarebazaar.family}{d.malwarebazaar.delivery ? ` · via ${d.malwarebazaar.delivery}` : ""}{d.malwarebazaar.tags ? ` · ${d.malwarebazaar.tags}` : ""}{d.malwarebazaar.originCountry ? ` · origin ${d.malwarebazaar.originCountry}` : ""}{d.malwarebazaar.reporter ? ` · reported by ${d.malwarebazaar.reporter}` : ""}
                                    </span>
                                  )}
                                  {d.circl && (
                                    <span className="flex flex-col gap-0.5">
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: d.circl.legit ? "#3ee0a1" : "#c8c2e0",
                                        backgroundColor: d.circl.legit ? "rgba(62,224,161,0.10)" : "rgba(150,140,180,0.08)",
                                        border: `1px solid ${d.circl.legit ? "rgba(62,224,161,0.35)" : "rgba(150,140,180,0.25)"}`,
                                      }} title="CIRCL hashlookup — NSRL and community-attested known files">
                                        {d.circl.legit ? "● Known Legitimate" : "● CIRCL Known"}
                                        {d.circl.trust != null ? ` · Trust ${d.circl.trust}/100` : ""}
                                        {d.circl.parentTotal != null ? ` · Found in ${d.circl.parentTotal} packages` : ""}
                                        {d.circl.source ? ` · Source: ${d.circl.source}` : ""}
                                      </span>
                                      {(d.circl.productName || d.circl.packageVersion || d.circl.maintainer) && (
                                        <span className="rounded-full px-2 py-0.5 text-[12px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                          {[
                                            d.circl.productName,
                                            d.circl.packageVersion,
                                            d.circl.os,
                                          ].filter(Boolean).join(" ")}
                                          {d.circl.maintainer ? ` · ${d.circl.maintainer}` : ""}
                                        </span>
                                      )}
                                      {d.circl.description && (
                                        <span className="rounded-full px-2 py-0.5 text-[12px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                          {d.circl.description}
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {d.triage && (() => {
                                    const score = d.triage.score || 0;
                                    const col = score >= 8 ? "#f2545b" : score >= 5 ? "#f5b53a" : "#3ee0a1";
                                    const bg = score >= 8 ? "rgba(242,84,91,0.12)" : score >= 5 ? "rgba(245,181,58,0.10)" : "rgba(62,224,161,0.08)";
                                    const bd = score >= 8 ? "rgba(242,84,91,0.35)" : score >= 5 ? "rgba(245,181,58,0.35)" : "rgba(62,224,161,0.3)";
                                    const icon = score >= 8 ? "●" : score >= 5 ? "●" : "●";
                                    return (
                                      <span className="flex flex-col gap-0.5">
                                        <span className="rounded-full px-2 py-0.5" style={{ color: col, backgroundColor: bg, border: `1px solid ${bd}` }}
                                          title="Tri.age (Recorded Future Sandbox) behavioral analysis">
                                          {icon} Tri.age · Score {score}/10
                                          {d.triage.families?.length ? ` · ${d.triage.families.join(", ")}` : ""}
                                          {d.triage.submitted ? ` · Submitted ${fmtDate(d.triage.submitted)}` : ""}
                                          {" · "}<a href={d.triage.triageUrl} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>View</a>
                                        </span>
                                        {d.triage.tags?.length > 0 && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                            {d.triage.tags.join(", ")}
                                          </span>
                                        )}
                                        {d.triage.c2Urls?.length > 0 && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9aa0", backgroundColor: "rgba(242,84,91,0.08)", border: "1px solid rgba(242,84,91,0.3)" }}>
                                            C2: {d.triage.c2Urls.slice(0, 3).join(", ")}{d.triage.c2Urls.length > 3 ? ` +${d.triage.c2Urls.length - 3} more` : ""}
                                          </span>
                                        )}
                                      </span>
                                    );
                                  })()}
                                  {d.hybridAnalysis && (() => {
                                    const ha = d.hybridAnalysis;
                                    const isHashHA = ["MD5","SHA1","SHA256","SHA512"].includes(cat);
                                    const score = ha.threatScore || 0;
                                    const col = ha.verdict === "malicious" || score >= 70 ? "#f2545b" : ha.verdict === "suspicious" || score >= 30 ? "#f5b53a" : "#3ee0a1";
                                    const bg = ha.verdict === "malicious" || score >= 70 ? "rgba(242,84,91,0.12)" : ha.verdict === "suspicious" || score >= 30 ? "rgba(245,181,58,0.10)" : "rgba(62,224,161,0.08)";
                                    const bd = ha.verdict === "malicious" || score >= 70 ? "rgba(242,84,91,0.35)" : ha.verdict === "suspicious" || score >= 30 ? "rgba(245,181,58,0.35)" : "rgba(62,224,161,0.3)";
                                    const icon = ha.verdict === "malicious" || score >= 70 ? "●" : ha.verdict === "suspicious" || score >= 30 ? "●" : "●";
                                    return (
                                      <span className="flex flex-col gap-0.5">
                                        <span className="rounded-full px-2 py-0.5" style={{ color: col, backgroundColor: bg, border: `1px solid ${bd}` }}
                                          title="Hybrid Analysis (Falcon Sandbox) — CrowdStrike behavioral sandbox">
                                          {icon} Hybrid Analysis{isHashHA && score > 0 ? ` · Score ${score}/100` : ""}
                                          {isHashHA ? ` · ${(ha.verdict || "unknown").charAt(0).toUpperCase() + (ha.verdict || "unknown").slice(1)}` : ` · ${ha.submissions} submission${ha.submissions !== 1 ? "s" : ""}`}
                                          {ha.family ? ` · ${ha.family}` : (ha.families ? ` · ${ha.families}` : "")}
                                          {ha.avDetect ? ` · AV ${ha.avDetect}%` : ""}
                                          {isHashHA && ha.envDesc ? ` · ${ha.envDesc}` : ""}
                                          {!isHashHA && ha.malicious > 0 ? ` · ● ${ha.malicious} malicious` : ""}
                                          {!isHashHA && ha.suspicious > 0 ? ` · ● ${ha.suspicious} suspicious` : ""}
                                          {ha.reportUrl ? <>{" · "}<a href={ha.reportUrl} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>View</a></> : ""}
                                        </span>
                                        {ha.classifTags && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                            {ha.classifTags}
                                          </span>
                                        )}
                                        {ha.tags && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                            {ha.tags}
                                          </span>
                                        )}
                                        {ha.compromised && ha.compromised.length > 0 && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9aa0", backgroundColor: "rgba(242,84,91,0.08)", border: "1px solid rgba(242,84,91,0.3)" }}>
                                            C2: {ha.compromised.join(", ")}
                                          </span>
                                        )}
                                        {ha.submitContext && ha.submitContext.length > 0 && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#fcb045", backgroundColor: "rgba(252,176,69,0.08)", border: "1px solid rgba(252,176,69,0.3)" }}>
                                            Downloaded from: {ha.submitContext.join(", ")}
                                          </span>
                                        )}
                                        {isHashHA && (ha.netConns > 0 || ha.totalProcs > 0 || ha.totalSigs > 0) && (
                                          <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                            {ha.totalProcs} processes · {ha.netConns} network · {ha.totalSigs} signatures
                                          </span>
                                        )}
                                      </span>
                                    );
                                  })()}
                                  {isHash && d.kaspersky && (() => {
                                    const z = d.kaspersky.zone;
                                    const c = z === "red" ? "#f2545b" : z === "yellow" ? "#f5b53a" : z === "green" ? "#3ee0a1" : "#c8c2e0";
                                    const bg = z === "red" ? "rgba(242,84,91,0.12)" : z === "yellow" ? "rgba(245,181,58,0.10)" : z === "green" ? "rgba(62,224,161,0.10)" : "rgba(150,140,180,0.08)";
                                    const bd = z === "red" ? "rgba(242,84,91,0.35)" : z === "yellow" ? "rgba(245,181,58,0.35)" : z === "green" ? "rgba(62,224,161,0.35)" : "rgba(150,140,180,0.25)";
                                    const icon = z === "red" ? "●" : z === "yellow" ? "●" : z === "green" ? "●" : "○";
                                    return (
                                      <span className="rounded-full px-2 py-0.5" style={{ color: c, backgroundColor: bg, border: `1px solid ${bd}` }}
                                        title="Kaspersky OpenTIP — vendor threat intelligence">
                                        {icon} Kaspersky · {z.charAt(0).toUpperCase() + z.slice(1)} Zone
                                        {d.kaspersky.fileStatus ? ` · ${d.kaspersky.fileStatus}` : ""}
                                      </span>
                                    );
                                  })()}
                              </>
                            ))}

                            {/* ── FILE IDENTITY (hashes) — one merged record, not one per engine ── */}
                            {!isCondensed && isHash && (() => {
                              const fi = mergeFileIdentity(d);
                              if (!fi.hasAny) return null;
                              const hashRows = [
                                ["imphash", "Import hash", fi.hashes.imphash],
                                ["ssdeep", "ssdeep", fi.hashes.ssdeep],
                                ["authentihash", "Authentihash", fi.hashes.authentihash],
                                ["tlsh", "TLSH", fi.hashes.tlsh],
                              ].filter((h) => h[2].value);
                              const yr = fi.compiled ? new Date(fi.compiled).getUTCFullYear() : null;
                              const implausible = yr != null && (yr < 1995 || new Date(fi.compiled).getTime() > Date.now() + 86400000);
                              return secRow("File Identity", (
                                <div className="w-full rounded-md p-2" style={accent("#fca50a")}>
                                  {fi.names.length > 0 && kvRow("Known names", fi.names.map((n) => (
                                    <span key={n.name} className="rounded px-1.5 py-0.5" style={pill("#fca50a")} title={`Reported by: ${n.sources.join(", ")}`}>
                                      {n.name}{n.sources.length > 1 ? ` ×${n.sources.length}` : ""}
                                    </span>
                                  )), "names")}
                                  {(fi.type || fi.size) && kvRow("Type · Size", <span>{[fi.type, fi.size].filter(Boolean).join(" · ")}</span>, "ts")}
                                  {fi.product && kvRow("Product", <span>{fi.product}</span>, "prod")}
                                  {fi.compiled && kvRow("Compiled", (
                                    <span style={{ color: implausible ? "#f5b53a" : "#ddd7f1" }}>
                                      {fmtDate(fi.compiled)}{implausible ? " implausible compile timestamp — possibly forged/timestomped" : ""}
                                    </span>
                                  ), "compiled")}
                                  {fi.signer && kvRow("Signature", (
                                    <>
                                      <span className="rounded px-1.5 py-0.5" style={pill(fi.signer.status === "Signed" ? "#bcb5d8" : "#f5b53a")}
                                        title={`Source: ${fi.signer.source}${fi.signer.issuer ? ` · Issuer: ${fi.signer.issuer}` : ""} — signed malware usually means a stolen or abused certificate`}>
                                        {fi.signer.status}{fi.signer.who ? ` · ${fi.signer.who}` : ""}
                                      </span>
                                    </>
                                  ), "signer")}
                                  {hashRows.map(([k, label, h]) => kvRow(label, (
                                    <>
                                      {copyChip(h.value, `fh-${k}`, { mono: true })}
                                      {h.cat && (isPivotAdded(h.cat, h.value)
                                        ? <><span className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: 11 }}>Added to {h.cat}</span><button onClick={() => removePivotIOC(h.cat, h.value)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: 11, lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button></>
                                        : <button onClick={() => addPivotIOC(h.cat, h.value, `${label} of ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold"
                                            style={{ color: "#160b02", backgroundColor: "#e86aa6", fontSize: 11, cursor: "pointer", border: "none" }}
                                            title="Pivot: hunt for other samples sharing this value">+ Add as IOC</button>)}
                                    </>
                                  ), k))}
                                  {fi.origin && kvRow("First seen from", <span>{fi.origin}</span>, "origin")}
                                </div>
                              ), "Names · type · size · signer · fuzzy hashes");
                            })()}

                            {/* ── DETECTIONS & BEHAVIOR (hashes) — vendor names, rule hits, ATT&CK, sandbox ── */}
                            {!isCondensed && isHash && (() => {
                              const { vendor, yara, sigma, clam, ids, sandbox, sigs, attack, cfg } = deriveDetections(d);
                              const vt = d.virustotal || {};
                              if (!vendor.length && !yara.length && !sigma.length && !(vt.sigmaHits > 0) && !clam.length && !ids.length && !sandbox.length && !sigs.length && !attack.length && !cfg.length) return null;
                              return secRow("Detections & Behavior", (
                                <div className="w-full rounded-md p-2" style={accent("#f2545b")}>
                                  {vendor.length > 0 && kvRow("Vendor names", vendor.slice(0, 10).map((v, vi) => (
                                    <span key={vi} className="rounded px-1.5 py-0.5" style={pill(v.cat === "suspicious" ? "#f5b53a" : "#f2545b")}>
                                      <b>{v.vendor}</b> · {v.name}
                                    </span>
                                  )), "vendor")}
                                  {yara.length > 0 && kvRow("YARA", yara.map((y) => <span key={y} className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>{y}</span>), "yara")}
                                  {(sigma.length > 0 || vt.sigmaHits > 0) && kvRow("Sigma", sigma.length
                                    ? sigma.map((g) => <span key={g.title} className="rounded px-1.5 py-0.5" style={pill(g.level === "critical" || g.level === "high" ? "#ff9f43" : "#b9a5ff")}>{g.title}{g.level ? ` · ${g.level}` : ""}</span>)
                                    : <span className="rounded px-1.5 py-0.5" style={pill("#b9a5ff")}>{vt.sigmaHits} rule match{vt.sigmaHits !== 1 ? "es" : ""}</span>, "sigma")}
                                  {clam.length > 0 && kvRow("ClamAV", clam.map((c) => <span key={c} className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")}>{c}</span>), "clam")}
                                  {ids.length > 0 && kvRow("IDS / network", ids.map((x) => <span key={x.msg} className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{x.msg}</span>), "ids")}
                                  {sandbox.length > 0 && kvRow("Sandbox verdicts", sandbox.map((x) => (
                                    <span key={x.sandbox} className="rounded px-1.5 py-0.5" style={pill(x.category === "malicious" ? "#f2545b" : "#f5b53a")}>
                                      <b>{x.sandbox}</b> · {x.category}{x.names?.length ? ` · ${x.names.join(", ")}` : ""}
                                    </span>
                                  )), "sandbox")}
                                  {sigs.length > 0 && kvRow("Behaviors", sigs.map((g) => (
                                    <span key={g.name} className="rounded px-1.5 py-0.5" style={pill((g.score || 0) >= 8 ? "#ff9f43" : (g.score || 0) >= 5 ? "#f5b53a" : "#c8c2e0")}>
                                      {g.name}{g.score != null ? ` · ${g.score}/10` : ""}
                                    </span>
                                  )), "sigs")}
                                  {attack.length > 0 && kvRow("ATT&CK", attack.map((t) => (
                                    <a key={t.id} href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener"
                                      className="rounded px-1.5 py-0.5" style={{ ...pill("#f2545b"), textDecoration: "none" }}
                                      title={`Reported by: ${t.sources.join(", ")}`}>
                                      {t.id}{t.name ? ` · ${t.name}` : ""}{t.sources.length > 1 ? ` ×${t.sources.length}` : ""}
                                    </a>
                                  )), "attack")}
                                  {cfg.length > 0 && kvRow("Extracted config", cfg.map(([k, v]) => (
                                    <span key={k} className="rounded px-1.5 py-0.5" style={pill("#cdb8ff")}><b>{k}</b> · {String(v).slice(0, 60)}</span>
                                  )), "cfg")}
                                </div>
                              ), "Vendor names · rules · ATT&CK · sandbox");
                            })()}

                            {/* ── ROCKY RACCOON (process behavioral intel — FILE_NAME only, context only) ── */}
                            {!isCondensed && hasRockyRaccoon && secRow("Process Intel", (
                              <>
                                  <span className="rounded-full px-2 py-0.5" style={{
                                    color: d.rockyRaccoon.riskLevel && /high|critical/i.test(d.rockyRaccoon.riskLevel) ? "#f5b53a" : "#bcb5d8",
                                    backgroundColor: d.rockyRaccoon.riskLevel && /high|critical/i.test(d.rockyRaccoon.riskLevel) ? "rgba(245,181,58,0.10)" : "rgba(150,140,180,0.08)",
                                    border: `1px solid ${d.rockyRaccoon.riskLevel && /high|critical/i.test(d.rockyRaccoon.riskLevel) ? "rgba(245,181,58,0.35)" : "rgba(150,140,180,0.25)"}`,
                                  }} title="Rocky Raccoon — Windows process behavioral baseline (EchoTrail dataset). Context/investigative only, does not drive the verdict.">
                                    {d.rockyRaccoon.category || "Process"}{d.rockyRaccoon.publisher ? ` · ${d.rockyRaccoon.publisher}` : ""}{d.rockyRaccoon.riskLevel ? ` · Risk: ${d.rockyRaccoon.riskLevel}` : ""}
                                    {d.rockyRaccoon.isLOLBin ? " · LOLBin" : ""}
                                  </span>
                                  {d.rockyRaccoon.expectedParent && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                      Expected parent: {d.rockyRaccoon.expectedParent}
                                    </span>
                                  )}
                                  {d.rockyRaccoon.suspiciousIndicators.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#f5b53a", backgroundColor: "rgba(245,181,58,0.08)", border: "1px solid rgba(245,181,58,0.3)" }}>
                                      {d.rockyRaccoon.suspiciousIndicators.join(" · ")}
                                    </span>
                                  )}
                                  {d.rockyRaccoon.mitreAttacks.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.08)", border: "1px solid rgba(255,159,67,0.25)" }}>
                                      MITRE: {d.rockyRaccoon.mitreAttacks.join(", ")}
                                    </span>
                                  )}
                                  {d.rockyRaccoon.executionsTotal != null && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}
                                      title="How often this process name appears in the EchoTrail telemetry — a very low count is itself unusual for a system binary">
                                      Seen in {d.rockyRaccoon.executionsTotal.toLocaleString()} observed executions{d.rockyRaccoon.confidence ? ` · confidence ${d.rockyRaccoon.confidence}` : ""}
                                    </span>
                                  )}
                                  {d.rockyRaccoon.abusePatterns?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.08)", border: "1px solid rgba(255,159,67,0.25)" }}
                                      title="Known abuse patterns for this binary (EchoTrail)">
                                      Known abuse: {d.rockyRaccoon.abusePatterns.join(" · ")}
                                    </span>
                                  )}
                                  {d.rockyRaccoon.description && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}>
                                      {d.rockyRaccoon.description}
                                    </span>
                                  )}
                              </>
                            ))}

                            {/* ── REPUTATION (VT Intel merged in here — VT is weighted above the
                                other engines below it when it was actually called, see the
                                verdict cascade's Tier 2 clean-consensus check) ── */}
                            {!isCondensed && (hasVT || hasOtx || hasAbuse || hasValidin || (hasKaspersky && !isHash)) && secRow("Reputation", (
                              <>
                                  {hasVT && d.virustotal.detectionStats?.harmless >= 5 && !d.virustotal.detectionStats?.malicious && !d.virustotal.detectionStats?.suspicious && (
                                    <span className="rounded-full px-2 py-0.5 font-bold" style={{ color: "#3ee0a1", backgroundColor: "rgba(62,224,161,0.12)", border: "1px solid rgba(62,224,161,0.35)" }}
                                      title="VirusTotal — several engines actively voted this harmless, with none flagging malicious/suspicious. Weighted above the other signals below.">
                                      ● VirusTotal · Clean ({d.virustotal.detectionStats.harmless}/{d.virustotal.detectionStats.harmless + d.virustotal.detectionStats.malicious + d.virustotal.detectionStats.suspicious + d.virustotal.detectionStats.undetected})
                                    </span>
                                  )}
                                  {hasVT && d.virustotal.noNotableData && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#bcb5d8", backgroundColor: "rgba(145,136,170,0.08)", border: "1px solid rgba(145,136,170,0.25)" }}
                                      title="VirusTotal has a record for this indicator but returned no detections, harmless votes, categorization, or pivots">
                                      ○ VirusTotal · Unknown
                                    </span>
                                  )}
                                  {hasVT && (d.virustotal.detectionStats?.malicious > 0 || d.virustotal.detectionStats?.suspicious > 0) && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#f2545b", backgroundColor: "rgba(242,84,91,0.10)", border: "1px solid rgba(242,84,91,0.3)" }}
                                      title="VirusTotal multi-vendor detection ratio — feeds the verdict (5+ malicious = Malicious, 1+ malicious or 3+ suspicious = Suspicious)">
                                      VT · {d.virustotal.detectionStats.malicious + d.virustotal.detectionStats.suspicious}/{d.virustotal.detectionStats.malicious + d.virustotal.detectionStats.suspicious + d.virustotal.detectionStats.harmless + d.virustotal.detectionStats.undetected} engines flagged
                                    </span>
                                  )}
                                  {hasVT && cat === "DOMAIN" && d.virustotal.categories?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                      {d.virustotal.categories.join(", ")}
                                    </span>
                                  )}
                                  {hasVT && cat === "DOMAIN" && d.virustotal.popularityRank && d.virustotal.popularityRank.rank > 100000 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#3ee0a1", backgroundColor: "rgba(62,224,161,0.06)", border: "1px solid rgba(62,224,161,0.25)" }}
                                      title="Lower rank = more popular — a counter-signal against this being a throwaway malicious domain">
                                      {d.virustotal.popularityRank.source} rank #{d.virustotal.popularityRank.rank.toLocaleString()}
                                    </span>
                                  )}
                                  {hasVT && cat === "DOMAIN" && d.virustotal.subdomains?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.08)", border: "1px solid rgba(185,165,255,0.3)" }}>
                                      {d.virustotal.subdomains.length} subdomain{d.virustotal.subdomains.length !== 1 ? "s" : ""}
                                    </span>
                                  )}
                                  {hasVT && ["IPV4","IPV6"].includes(cat) && d.virustotal.tags?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                      {d.virustotal.tags.join(", ")}
                                    </span>
                                  )}
                                  {hasVT && !["DOMAIN","IPV4","IPV6"].includes(cat) && (d.virustotal.threatLabel || d.virustotal.threatCategory?.length > 0) && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#cdb8ff", backgroundColor: "rgba(205,184,255,0.10)", border: "1px solid rgba(205,184,255,0.3)" }}
                                      title="VirusTotal community threat classification — context only, does not drive the verdict">
                                      VT · {d.virustotal.threatLabel || d.virustotal.threatCategory.join(", ")}
                                      {d.virustotal.timesSubmitted != null ? ` · Submitted ${d.virustotal.timesSubmitted}×` : ""}
                                      {d.virustotal.firstSubmission ? ` · First seen ${d.virustotal.firstSubmission}` : ""}
                                    </span>
                                  )}
                                  {hasVT && !["DOMAIN","IPV4","IPV6"].includes(cat) && d.virustotal.capabilities?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                      {d.virustotal.capabilities.join(", ")}
                                    </span>
                                  )}
                                  {hasVT && ["DOMAIN","IPV4","IPV6"].includes(cat) && d.virustotal.engineFlags?.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#ff9aa0", backgroundColor: "rgba(242,84,91,0.06)", border: "1px solid rgba(242,84,91,0.2)" }}
                                      title="Which VirusTotal engines flagged it, and the label each one gave it (phishing vs malware vs C2…)">
                                      {d.virustotal.engineFlags.slice(0, 6).map((f) => `${f.engine}: ${f.result || f.category}`).join(" · ")}{d.virustotal.engineFlags.length > 6 ? ` +${d.virustotal.engineFlags.length - 6} more` : ""}
                                    </span>
                                  )}
                                  {hasVT && d.virustotal.votes && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: d.virustotal.votes.malicious > d.virustotal.votes.harmless ? "#f5b53a" : "#bcb5d8", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}
                                      title="VirusTotal community votes">
                                      Community: {d.virustotal.votes.harmless} harmless / {d.virustotal.votes.malicious} malicious
                                    </span>
                                  )}
                                  {(hasVT ? (d.virustotal.communicatingFiles?.length > 0 || d.virustotal.downloadedFiles?.length > 0) && !d.virustotal.linkedFiles : false) && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{ color: "#cdb8ff", backgroundColor: "rgba(205,184,255,0.10)", border: "1px solid rgba(205,184,255,0.3)" }}
                                      title="Pivotable in ThreatGraph">
                                      {d.virustotal.downloadedFiles?.length > 0 ? `${d.virustotal.downloadedFiles.length} downloaded file${d.virustotal.downloadedFiles.length !== 1 ? "s" : ""}` : ""}
                                      {d.virustotal.downloadedFiles?.length > 0 && d.virustotal.communicatingFiles?.length > 0 ? " · " : ""}
                                      {d.virustotal.communicatingFiles?.length > 0 ? `${d.virustotal.communicatingFiles.length} communicating file${d.virustotal.communicatingFiles.length !== 1 ? "s" : ""}` : ""}
                                    </span>
                                  )}
                                  {d.virustotal?.reputation != null && d.virustotal.reputation !== 0 && (
                                    <span className="rounded-full px-2 py-0.5 text-[11px]" style={{
                                      color: d.virustotal.reputation < 0 ? "#f5b53a" : "#bcb5d8",
                                      backgroundColor: d.virustotal.reputation < 0 ? "rgba(245,181,58,0.10)" : "rgba(150,140,180,0.06)",
                                      border: `1px solid ${d.virustotal.reputation < 0 ? "rgba(245,181,58,0.35)" : "rgba(150,140,180,0.2)"}`,
                                    }} title="VirusTotal community reputation score — negative means the community has flagged it more than voted for it">
                                      Reputation: {d.virustotal.reputation > 0 ? "+" : ""}{d.virustotal.reputation}
                                    </span>
                                  )}
                                  {hasOtx && d._verdict !== "Unknown" && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#e86aa6", backgroundColor: "rgba(232,106,166,0.12)", border: "1px solid rgba(232,106,166,0.3)" }}>
                                      OTX · {d.otx.pulses} pulses{d.otx.validation ? ` · ${d.otx.validation}` : ""}{!d.otx.pulseList?.length && d.otx.tags ? ` · ${d.otx.tags}` : ""}{d.otx.parentDomain ? ` (via ${d.otx.parentDomain})` : ""}{d.otx.whitelisted === true ? " · whitelisted" : ""}
                                    </span>
                                  )}
                                  {hasAbuse && (
                                    <span className="flex flex-col gap-0.5">
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: (d.abuseipdb.score || 0) >= 80 ? "#f2545b" : (d.abuseipdb.score || 0) >= 25 ? "#f5b53a" : "#e86aa6",
                                        backgroundColor: (d.abuseipdb.score || 0) >= 80 ? "rgba(242,84,91,0.12)" : (d.abuseipdb.score || 0) >= 25 ? "rgba(245,181,58,0.12)" : "rgba(232,106,166,0.08)",
                                        border: `1px solid ${(d.abuseipdb.score || 0) >= 80 ? "rgba(242,84,91,0.3)" : (d.abuseipdb.score || 0) >= 25 ? "rgba(245,181,58,0.3)" : "rgba(232,106,166,0.25)"}`,
                                      }}>
                                        AbuseIPDB · {d.abuseipdb.score}% Confidence · {d.abuseipdb.reports} Report{d.abuseipdb.reports !== 1 ? "s" : ""}{d.abuseipdb.distinctReporters != null && d.abuseipdb.reports > 0 ? ` from ${d.abuseipdb.distinctReporters} distinct reporter${d.abuseipdb.distinctReporters !== 1 ? "s" : ""}` : ""}{d.abuseipdb.categories ? ` · ${d.abuseipdb.categories}` : ""}{d.abuseipdb.lastReported ? ` · Last: ${d.abuseipdb.lastReported}` : ""}{d.abuseipdb.isWhitelisted ? " · whitelisted by AbuseIPDB" : ""}
                                      </span>
                                      {d.abuseipdb.recentReports?.length > 0 && (
                                        <span className="rounded-md px-2 py-1 text-[11px] flex flex-col gap-0.5" style={{ color: "#b4acd0", backgroundColor: "rgba(150,140,180,0.04)", border: "1px solid rgba(150,140,180,0.15)" }}
                                          title="Most recent community reports — free text written by reporters">
                                          {d.abuseipdb.recentReports.map((r, ri) => (
                                            <span key={ri}>{r.date || ""}{r.cc ? ` (${r.cc})` : ""} — {defangProse(r.comment)}</span>
                                          ))}
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {hasValidin && (
                                    <span className="rounded-full px-2 py-0.5" style={{
                                      color: d.validin.verdict === "malicious" ? "#f2545b" : d.validin.verdict === "suspicious" ? "#f5b53a" : "#e86aa6",
                                      backgroundColor: d.validin.verdict === "malicious" ? "rgba(242,84,91,0.12)" : d.validin.verdict === "suspicious" ? "rgba(245,181,58,0.12)" : "rgba(232,106,166,0.12)",
                                      border: `1px solid ${d.validin.verdict === "malicious" ? "rgba(242,84,91,0.3)" : d.validin.verdict === "suspicious" ? "rgba(245,181,58,0.3)" : "rgba(232,106,166,0.3)"}`,
                                    }}>
                                      Validin{d.validin.verdict ? ` · ${d.validin.verdict}` : ""}{d.validin.score !== null ? ` (${d.validin.score}/10)` : ""}{d.validin.maliciousCount > 0 ? ` · Malicious x ${d.validin.maliciousCount}` : ""}{d.validin.titles?.length ? ` · ${d.validin.titles.join(" · ")}` : ""}
                                    </span>
                                  )}
                                  {!isHash && d.kaspersky && (() => {
                                    const z = d.kaspersky.zone;
                                    // For domain/URL/IP, green means "unclassified", not trusted → show as Unknown.
                                    const greenIsUnknown = z === "green";
                                    const c = z === "red" ? "#f2545b" : z === "yellow" ? "#f5b53a" : "#bcb5d8";
                                    const bg = z === "red" ? "rgba(242,84,91,0.12)" : z === "yellow" ? "rgba(245,181,58,0.10)" : "rgba(150,140,180,0.08)";
                                    const bd = z === "red" ? "rgba(242,84,91,0.35)" : z === "yellow" ? "rgba(245,181,58,0.35)" : "rgba(150,140,180,0.25)";
                                    const icon = z === "red" ? "●" : z === "yellow" ? "●" : "○";
                                    const label = greenIsUnknown ? "Unknown" : (z.charAt(0).toUpperCase() + z.slice(1) + " Zone");
                                    return (
                                      <span className="rounded-full px-2 py-0.5" style={{ color: c, backgroundColor: bg, border: `1px solid ${bd}` }}
                                        title="Kaspersky OpenTIP — for domains/IPs, green means unclassified, not trusted">
                                        {icon} Kaspersky · {label}
                                        {!greenIsUnknown && d.kaspersky.categories ? ` · ${d.kaspersky.categories}` : ""}
                                        {!greenIsUnknown && d.kaspersky.hits != null ? ` · ${d.kaspersky.hits} hits` : ""}
                                        {d.kaspersky.country ? ` · ${d.kaspersky.country}` : ""}
                                      </span>
                                    );
                                  })()}
                              </>
                            ))}

                            {/* ── LINKED SAMPLES (VirusTotal related files: name, detections, hash — pivotable) ── */}
                            {!isCondensed && !isHash && d.virustotal?.linkedFiles && (() => {
                              const lf = d.virustotal.linkedFiles;
                              const groups = [
                                ["communicating", `Communicating with this ${isIP ? "IP" : "domain"}`],
                                ["downloaded", "Downloaded from this domain"],
                              ].filter(([k]) => lf[k]?.items?.length);
                              if (!groups.length) return null;
                              return secRow("Linked Samples", (
                                <div className="w-full rounded-md p-2" style={accent("#cdb8ff")}>
                                  {groups.map(([k, title]) => (
                                    <div key={k} className="mb-1">
                                      <div className="text-[11px] uppercase tracking-wider font-bold mb-1" style={{ color: "#aaa3c8" }}>
                                        {title} — {lf[k].total} file{lf[k].total !== 1 ? "s" : ""}{lf[k].total > lf[k].items.length ? ` (showing ${lf[k].items.length})` : ""}
                                      </div>
                                      {lf[k].items.map((f) => {
                                        const flagged = f.malicious + f.suspicious;
                                        const col = f.malicious >= 5 ? "#f2545b" : flagged > 0 ? "#f5b53a" : "#3ee0a1";
                                        return (
                                          <div key={f.sha256} className="flex flex-wrap items-center gap-1.5 rounded px-2 py-1 mb-1" style={{ background: "rgba(0,0,0,0.22)" }}>
                                            <span className="rounded px-1.5 py-0.5 font-bold" style={pill(col)} title="VirusTotal detections (engines flagging / engines that ran)">{flagged}/{f.total}</span>
                                            <b style={{ color: "#f4f1fb" }}>{f.name || "unnamed file"}</b>
                                            {f.label && <span className="rounded px-1.5 py-0.5" style={pill("#cdb8ff")}>{f.label}</span>}
                                            {(f.type || f.size || f.firstSeen) && <span style={{ color: "#aaa3c8" }}>{[f.type, f.size, f.firstSeen ? `first seen ${fmtDate(f.firstSeen)}` : null].filter(Boolean).join(" · ")}</span>}
                                            {copyChip(f.sha256, `lf-${f.sha256}`, { mono: true, color: "#c8c2e0" })}
                                            {isPivotAdded("SHA256", f.sha256)
                                              ? <><span className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: 11 }}>Added to SHA256</span><button onClick={() => removePivotIOC("SHA256", f.sha256)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: 11, lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button></>
                                              : <button onClick={() => addPivotIOC("SHA256", f.sha256, `VT ${k} file of ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold"
                                                  style={{ color: "#160b02", backgroundColor: "#e86aa6", fontSize: 11, cursor: "pointer", border: "none" }}>+ Add as IOC</button>}
                                            {extLink(`https://www.virustotal.com/gui/file/${f.sha256}`, "VT", "#e86aa6")}
                                          </div>
                                        );
                                      })}
                                    </div>
                                  ))}
                                </div>
                              ), "Files tied to this host · name · detections · hash");
                            })()}

                            {/* ── THREAT REPORTS & ATTRIBUTION (OTX pulses) ── */}
                            {!isCondensed && hasOtx && (d.otx.pulseList?.length > 0 || d.otx.validationDetail?.length > 0 || d.otx.falsePositive?.length > 0) && (() => {
                              const o = d.otx;
                              const rel = o.related || {};
                              return secRow("Threat Reports", (
                                <div className="w-full rounded-md p-2" style={accent("#e86aa6")}>
                                  {(rel.adversaries?.length > 0 || rel.families?.length > 0 || rel.industries?.length > 0) && (
                                    <div className="mb-1">
                                      {rel.adversaries?.length > 0 && kvRow("Threat actors", rel.adversaries.map((x) => <span key={x} className="rounded px-1.5 py-0.5 font-bold" style={pill("#ff9f43")}>{x}</span>), "adv")}
                                      {rel.families?.length > 0 && kvRow("Malware", rel.families.map((x) => <span key={x} className="rounded px-1.5 py-0.5" style={pill("#cdb8ff")}>{x}</span>), "fam")}
                                      {rel.industries?.length > 0 && kvRow("Targets", rel.industries.map((x) => <span key={x} className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{x}</span>), "ind")}
                                    </div>
                                  )}
                                  {o.pulseList?.length > 0 && (
                                    <div className="flex flex-col gap-1">
                                      <span className="text-[11px] uppercase tracking-wider font-bold" style={{ color: "#aaa3c8" }}>
                                        {o.pulses} report{o.pulses !== 1 ? "s" : ""} reference this indicator{o.parentDomain ? ` (via parent domain ${o.parentDomain})` : ""} — newest {Math.min(o.pulseList.length, 4)} shown
                                      </span>
                                      {o.pulseList.slice(0, 4).map((p) => (
                                        <div key={p.id || p.name} className="rounded px-2 py-1" style={{ background: "rgba(0,0,0,0.22)" }}>
                                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                                            {p.id
                                              ? <a href={`https://otx.alienvault.com/pulse/${p.id}`} target="_blank" rel="noreferrer noopener" className="font-bold" style={{ color: "#f39bc6", textDecoration: "underline" }}>{p.name}</a>
                                              : <b style={{ color: "#f39bc6" }}>{p.name}</b>}
                                            <span style={{ color: "#aaa3c8" }}>{[p.author, p.created ? fmtDate(p.created) : null].filter(Boolean).join(" · ")}</span>
                                            {p.ref && <a href={p.ref} target="_blank" rel="noreferrer noopener" style={{ color: "#e86aa6", textDecoration: "underline" }}>{hostOfUrl(p.ref)} ↗</a>}
                                          </div>
                                          {(p.adversary || p.families.length > 0 || p.attack.length > 0 || p.industries.length > 0) && (
                                            <div className="flex flex-wrap items-center gap-1 mt-0.5">
                                              {p.adversary && <span className="rounded px-1.5 py-0.5" style={pill("#ff9f43")}>{p.adversary}</span>}
                                              {p.families.map((f) => <span key={f} className="rounded px-1.5 py-0.5" style={pill("#cdb8ff")}>{f}</span>)}
                                              {p.attack.length > 0 && <span className="rounded px-1.5 py-0.5" style={pill("#ff9f43")}>{p.attack.join(", ")}</span>}
                                              {p.industries.map((f) => <span key={f} className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{f}</span>)}
                                            </div>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                  {o.validationDetail?.length > 0 && kvRow("OTX validation", o.validationDetail.map((v, vi) => (
                                    <span key={vi} className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{[v.source, v.message].filter(Boolean).join(" — ")}</span>
                                  )), "val")}
                                  {o.falsePositive?.length > 0 && kvRow("False-positive notes", o.falsePositive.map((v) => <span key={v} className="rounded px-1.5 py-0.5" style={pill("#3ee0a1")}>{v}</span>), "fp")}
                                </div>
                              ), "OTX pulses · actors · malware · targets");
                            })()}

                            {/* ── NETWORK & OWNERSHIP (IPs) — one profile, best source per field ── */}
                            {!isCondensed && isIP && (() => {
                              const np = buildNetworkProfile(d);
                              const g = d.whoisASN || {};
                              if (!np.has && !g.country) return null;
                              const ipForReport = arr[i];
                              const buildIpAbuseReport = () => {
                                const L = [];
                                if (np.abuse?.email) L.push(`To: ${np.abuse.email}`);
                                L.push(`Subject: Abuse report - malicious activity from ${ipForReport}`, "");
                                L.push(`Hello${np.abuse?.name ? ` ${np.abuse.name}` : ""} Abuse Team,`, "");
                                L.push(`We are reporting the IP address ${ipForReport} for suspected malicious activity and request that you investigate.`, "");
                                L.push("Details:", `- IP: ${ipForReport}`);
                                if (np.asn) L.push(`- ASN: ${np.asn}${np.asnName ? ` (${np.asnName})` : ""}`);
                                if (np.route) L.push(`- Network: ${np.route}`);
                                if (d._verdict && d._verdict !== "Unknown") L.push(`- Assessment: ${d._verdict}`);
                                if (d.abuseipdb?.reports) L.push(`- AbuseIPDB: ${d.abuseipdb.score}% confidence, ${d.abuseipdb.reports} reports`);
                                if (d.threatfox?.malware) L.push(`- Malware association: ${d.threatfox.malware}${d.threatfox.port ? `:${d.threatfox.port}` : ""}`);
                                L.push("", "Thank you.");
                                return L.join("\n");
                              };
                              const loc = [g.city, g.region].filter(Boolean).join(", ");
                              return secRow("Network & Ownership", (
                                <div className="w-full rounded-md p-2" style={accent("#b9a5ff")}>
                                  {np.asn && kvRow("ASN", (
                                    <>
                                      <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#b9a5ff")} title={`Source: ${np.asnSrc}`}>{np.asn}{np.asnName ? ` · ${np.asnName}` : ""}</span>
                                      {np.type && <span className="rounded px-1.5 py-0.5" style={pill(np.type === "hosting" ? "#f5b53a" : "#c8c2e0")} title="Network type per IPLocate">{np.type}</span>}
                                    </>
                                  ), "asn")}
                                  {np.owner && kvRow("Owner", <span>{np.owner}{g.companyType ? <span style={{ color: "#aaa3c8" }}> · {g.companyType}</span> : null}</span>, "owner")}
                                  {np.route && kvRow("Network", (
                                    <>
                                      {copyChip(np.route, "route", { mono: true, color: "#b9a5ff" })}
                                      {np.netname && <span style={{ color: "#bcb5d8" }}>netname {np.netname}</span>}
                                      {np.rir && <span style={{ color: "#aaa3c8" }}>· {np.rir}</span>}
                                    </>
                                  ), "route")}
                                  {np.hostingProvider && kvRow("Hosting", <span className="rounded px-1.5 py-0.5" style={pill("#f5b53a")}>{np.hostingProvider}</span>, "host")}
                                  {np.isp && kvRow("ISP", <span>{np.isp}</span>, "isp")}
                                  {np.usage && kvRow("Usage type", <span>{np.usage}</span>, "usage")}
                                  {(g.country || loc) && kvRow("Location", (
                                    <>
                                      <span>{g.flag ? g.flag + " " : ""}{g.country || ""}{loc ? ` · ${loc}` : ""}{g.timezone ? ` · ${g.timezone}` : ""}</span>
                                      {np.anycast && <span className="rounded px-1.5 py-0.5 font-bold" style={pill("#e86aa6")} title="Anycast: the same IP is announced from many places, so geolocation is not meaningful">Anycast — location unreliable</span>}
                                    </>
                                  ), "loc")}
                                  {np.flags.length > 0 && kvRow("Flags", np.flags.map((f) => <span key={f} className="rounded px-1.5 py-0.5 font-bold" style={pill(/abuser|tor/i.test(f) ? "#ff9f43" : "#f5b53a")}>{f}</span>), "flags")}
                                  {np.hostnames.length > 0 && kvRow("Reverse DNS", np.hostnames.map((h) => (
                                    <span key={`rdns-${h}`} className="inline-flex items-center gap-1">
                                      {copyChip(h, `rdns-${h}`, { mono: true })}
                                      {np.ptrLive.includes(String(h).toLowerCase()) && <span className="rounded px-1 py-0.5 text-[11px] font-bold" style={pill("#5fd4ff")} title={`Live PTR record via ${d.ptr?.resolver || "DNS-over-HTTPS"}. Set by the IP's owner, so context only.`}>PTR</span>}
                                    </span>
                                  )), "rdns")}
                                  {np.abuse && kvRow("Abuse contact", (
                                    <>
                                      {np.abuse.name && <span>{np.abuse.name}</span>}
                                      {np.abuse.email && copyChip(np.abuse.email, "abuse-email", { mono: true, color: "#ff7a59" })}
                                      {np.abuse.phone && copyChip(np.abuse.phone, "abuse-phone", { mono: true, color: "#ff7a59" })}
                                      <button onClick={() => copyText(buildIpAbuseReport(), `${eKey}::cp::ip-abuse-report`)}
                                        className="rounded-lg px-2 py-0.5 font-semibold flex items-center gap-1"
                                        style={{ color: "#ff7a59", border: "1px solid rgba(255,122,89,0.45)", backgroundColor: "rgba(255,122,89,0.10)", cursor: "pointer" }}
                                        title="Copies a ready-to-send takedown request addressed to the network's abuse contact">
                                        <Copy size={11} /> {copied === `${eKey}::cp::ip-abuse-report` ? "Copied!" : "Copy abuse report"}
                                      </button>
                                      <span style={{ color: "#a29bc2" }}>via {np.abuse.source}</span>
                                    </>
                                  ), "abuse")}
                                </div>
                              ), "Operator · BGP · abuse contact · rDNS");
                            })()}

                            {/* ── INFRASTRUCTURE (skip for hashes) ── */}
                            {!isCondensed && !isHash && (hasUrlscan || (hasWhois && !(d.domainContacts?.registrar?.name || d.domainReg?.date)) || hasShodan || hasSansIsc) && secRow("Infrastructure", (
                              <>
                                  {hasUrlscan && (
                                    <span className="rounded-full px-2 py-0.5" style={{
                                      color: d.urlscan.malicious > 0 ? "#f2545b" : "#e86aa6",
                                      backgroundColor: d.urlscan.malicious > 0 ? "rgba(242,84,91,0.12)" : "rgba(232,106,166,0.10)",
                                      border: `1px solid ${d.urlscan.malicious > 0 ? "rgba(242,84,91,0.3)" : "rgba(232,106,166,0.3)"}`,
                                    }}>
                                      Urlscan.io · {d.urlscan.isPrimaryTarget ? `${d.urlscan.primaryScans} Scan${d.urlscan.primaryScans !== 1 ? "s" : ""}` : `${d.urlscan.scans} apex scan${d.urlscan.scans !== 1 ? "s" : ""}`}{d.urlscan.isPrimaryTarget && d.urlscan.malicious > 0 ? ` · ● ${d.urlscan.malicious} Malicious` : ""}{d.urlscan.isPrimaryTarget && d.urlscan.title ? ` · "${d.urlscan.title}"` : ""}{d.urlscan.isPrimaryTarget && d.urlscan.country && d.urlscan.flag ? ` · ${d.urlscan.flag}` : ""}
                                      {!d.urlscan.isPrimaryTarget && (
                                        <span className="text-[11px] ml-1" style={{ color: "#f5b53a" }} title="No urlscan scan targets this exact host. It only appears as a contacted domain / redirect hop inside scans of other URLs, so no host-specific verdict, title, or screenshot is shown.">host only seen as contacted domain — no direct scan</span>
                                      )}
                                      {d.urlscan.link && <>{" · "}<a href={d.urlscan.link} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "inherit" }}>View</a></>}
                                      {" · "}<a href={d.urlscan.hostSearchLink || (isIP ? `https://urlscan.io/ip/${encodeURIComponent(arr[i])}` : `https://urlscan.io/domain/${encodeURIComponent(arr[i].replace(/^https?:\/\//i, "").split("/")[0])}`)} target="_blank" rel="noreferrer noopener" style={{ textDecoration: "underline", color: "#f5b53a" }}>History</a>
                                      {d.urlscan.isPrimaryTarget && d.urlscan.screenshot && (
                                        <span className="relative inline-block ml-1" style={{ cursor: "pointer" }}>
                                          <a href={d.urlscan.screenshot} target="_blank" rel="noreferrer noopener"
                                            className="peer text-[12px] px-1 py-0.5 rounded inline-block"
                                            style={{ color: "#cdb8ff", border: "1px solid rgba(205,184,255,0.3)", backgroundColor: "rgba(205,184,255,0.08)", textDecoration: "none" }}>
                                            Screen
                                          </a>
                                          <span className="hidden peer-hover:block fixed z-[9999] rounded-lg shadow-2xl pointer-events-none"
                                            style={{ border: "2px solid rgba(205,184,255,0.5)", backgroundColor: "#0f0d19", padding: "4px", width: "400px", maxWidth: "90vw", left: "50%", top: "50%", transform: "translate(-50%, -50%)" }}>
                                            <img src={d.urlscan.screenshot} alt="Screenshot" loading="lazy"
                                              style={{ width: "100%", borderRadius: "6px", display: "block" }}
                                              onError={(e) => { e.target.parentElement.style.display = "none"; }} />
                                            <p className="text-[11px] text-center mt-1" style={{ color: "#a29bc2" }}>{arr[i]}</p>
                                          </span>
                                        </span>
                                      )}
                                    </span>
                                  )}
                                  {hasUrlscan && d.urlscan.brands && d.urlscan.brands.length > 0 && (
                                    <span className="rounded-full px-2 py-0.5 font-bold" style={{ color: "#ff9f43", backgroundColor: "rgba(255,159,67,0.12)", border: "1px solid rgba(255,159,67,0.4)" }}
                                      title="urlscan detected this page impersonating a known brand — strong phishing signal">
                                      Impersonates: {d.urlscan.brands.slice(0, 3).join(", ")}
                                    </span>
                                  )}
                                  {hasWhois && !(d.domainContacts?.registrar?.name || d.domainReg?.date) && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.12)", border: "1px solid rgba(185,165,255,0.3)" }}>
                                      WHOIS{d.whois.org ? ` · ${d.whois.org}` : ""}{d.whois.country ? ` · ${d.whois.country}` : ""}{d.whois.ageDays !== null ? ` · ${Math.floor(d.whois.ageDays)}d old` : ""}
                                    </span>
                                  )}
                                  {hasShodan && (() => {
                                    const s = d.shodan;
                                    const vulnCount = s.vulns.length;
                                    // Bare-minimum snapshot always fits: N ports · CPEs · tags · CVEs.
                                    // Vulnerabilities carry the strongest signal → gate the colour on them.
                                    const hasCritical = vulnCount > 0;
                                    return (
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: hasCritical ? "#f5b53a" : "#3ee0a1",
                                        backgroundColor: hasCritical ? "rgba(245,181,58,0.10)" : "rgba(62,224,161,0.08)",
                                        border: `1px solid ${hasCritical ? "rgba(245,181,58,0.35)" : "rgba(62,224,161,0.3)"}`,
                                      }} title="Shodan InternetDB — weekly refresh, exposure snapshot">
                                        Shodan
                                        {s.ports.length ? ` · ${s.ports.length} port${s.ports.length !== 1 ? "s" : ""}: ${s.ports.slice(0, 8).join(", ")}${s.ports.length > 8 ? "…" : ""}` : ""}
                                        {s.tags.length ? ` · ${s.tags.join(", ")}` : ""}
                                        {s.cpes.length ? ` · ${s.cpes.slice(0, 3).join(", ")}${s.cpes.length > 3 ? "…" : ""}` : ""}
                                        {vulnCount ? (
                                          <> · <span style={{ color: "#ff9f43", fontWeight: 700 }}>● {vulnCount} CVE{vulnCount !== 1 ? "s" : ""}: {s.vulns.slice(0, 3).join(", ")}{vulnCount > 3 ? "…" : ""}</span></>
                                        ) : null}
                                      </span>
                                    );
                                  })()}
                                  {hasSansIsc && (
                                    <span className="rounded-full px-2 py-0.5" style={{
                                      color: d.sansIsc.attacks >= 5 ? "#f5b53a" : "#bcb5d8",
                                      backgroundColor: d.sansIsc.attacks >= 5 ? "rgba(245,181,58,0.10)" : "rgba(145,136,170,0.08)",
                                      border: `1px solid ${d.sansIsc.attacks >= 5 ? "rgba(245,181,58,0.35)" : "rgba(145,136,170,0.25)"}`,
                                    }} title="SANS ISC / DShield — crowd-sourced firewall log submissions">
                                      SANS ISC · {d.sansIsc.attacks > 0 || d.sansIsc.count > 0 ? <>{d.sansIsc.attacks} attack{d.sansIsc.attacks !== 1 ? "s" : ""} reported{d.sansIsc.count ? ` (${d.sansIsc.count} total reports)` : ""}</> : "no attack reports"}{d.sansIsc.minDate && d.sansIsc.maxDate ? ` · active ${d.sansIsc.minDate} → ${d.sansIsc.maxDate}` : ""}{d.sansIsc.maxRisk != null ? ` · max risk ${d.sansIsc.maxRisk}` : ""}{d.sansIsc.feeds?.length ? ` · Listed in: ${d.sansIsc.feeds.slice(0, 4).map((f) => `${f.name}${f.first ? ` (since ${f.first})` : ""}`).join(", ")}${d.sansIsc.feeds.length > 4 ? ` +${d.sansIsc.feeds.length - 4}` : ""}` : (d.sansIsc.threatFeeds.length ? ` · Listed: ${d.sansIsc.threatFeeds.slice(0, 3).join(", ")}` : "")}
                                    </span>
                                  )}
                                {hasPivotIP && !dismissedPivots.has(`ip::${d.urlscan.servingIP}::${arr[i]}`) && (
                                    <span className="rounded-full px-2 py-0.5 flex items-center gap-1.5 flex-wrap" style={{ color: "#e86aa6", backgroundColor: "rgba(232,106,166,0.08)", border: "1px solid rgba(232,106,166,0.25)" }}>
                                      <span>Serving IP: {d.urlscan.servingIP}{d.urlscan.servingASN ? ` · ${d.urlscan.servingASN}` : ""}{d.urlscan.servingASNName ? ` · ${d.urlscan.servingASNName}` : ""}</span>
                                      {isPivotAdded(ipCat(d.urlscan.servingIP), d.urlscan.servingIP) ? (
                                        <>
                                          <span className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: "9px", lineHeight: 1 }}>Added to {ipCat(d.urlscan.servingIP)}</span>
                                          <button onClick={() => removePivotIOC(ipCat(d.urlscan.servingIP), d.urlscan.servingIP)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button>
                                        </>
                                      ) : (
                                        <button onClick={() => addPivotIOC(ipCat(d.urlscan.servingIP), d.urlscan.servingIP, `Serving IP of ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#e86aa6", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ Add as IOC</button>
                                      )}
                                      <button onClick={() => dismissPivot(`ip::${d.urlscan.servingIP}::${arr[i]}`)} className="rounded p-0.5" style={{ color: "#a29bc2", cursor: "pointer", border: "none", background: "none" }}><X size={10} /></button>
                                    </span>
                                )}
                              </>
                            ))}

                            {/* ── WEB & TLS PROFILE (urlscan page facts + certificate, VT cert as fallback) ── */}
                            {!isCondensed && !isHash && (() => {
                              const u = d.urlscan || {};
                              const prim = hasUrlscan && u.isPrimaryTarget;
                              const vc = d.virustotal?.cert || null;
                              const certIssuer = (prim && u.tlsIssuer) || vc?.issuer || null;
                              const certFrom = (prim && u.tlsValidFrom) || vc?.notBefore || null;
                              const certTo = (prim && u.tlsValidTo) || vc?.notAfter || null;
                              const vcDays = vc?.notBefore ? Math.floor((Date.now() - new Date(vc.notBefore).getTime()) / 86400000) : null;
                              const certAge = (prim && u.tlsAgeDays != null) ? u.tlsAgeDays : (vcDays != null && !isNaN(vcDays) ? vcDays : null);
                              const sans = (vc?.san || []).filter(Boolean);
                              const hasWeb = prim && (u.httpStatus || u.mimeType || u.server || u.tech || u.ptr || u.scanStats || u.redirectChain || u.engineVerdict || u.communityVotes);
                              if (!hasWeb && !certIssuer) return null;
                              const freshCert = certAge != null && certAge < 30;
                              return secRow("Web & TLS Profile", (
                                <div className="w-full rounded-md p-2" style={accent("#e86aa6")}>
                                  {prim && (u.httpStatus || u.mimeType || u.server || u.language) && kvRow("Page", (
                                    <>
                                      {u.httpStatus && <span className="rounded px-1.5 py-0.5" style={pill(String(u.httpStatus).startsWith("2") ? "#3ee0a1" : "#f5b53a")}>HTTP {u.httpStatus}</span>}
                                      {u.mimeType && <span className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")}>{u.mimeType}</span>}
                                      {u.server && <span className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")}>server: {u.server}</span>}
                                      {u.language && <span style={{ color: "#aaa3c8" }}>lang {u.language}</span>}
                                    </>
                                  ), "page")}
                                  {prim && u.tech?.length > 0 && kvRow("Tech stack", u.tech.map((t) => (
                                    <span key={t.app} className="rounded px-1.5 py-0.5" style={pill("#e86aa6")} title={t.cats.join(", ")}>{t.app}</span>
                                  )), "tech")}
                                  {certIssuer && kvRow("Certificate", (
                                    <>
                                      <span className="rounded px-1.5 py-0.5" style={pill(freshCert ? "#ff9f43" : "#c8c2e0")}
                                        title="A very fresh certificate on a brand-like or newly registered domain is a phishing indicator">
                                        {certIssuer}
                                      </span>
                                      {certFrom && <span style={{ color: "#bcb5d8" }}>issued {fmtDate(certFrom)}{certAge != null ? ` (${smartAge(certAge)} ago)` : ""}</span>}
                                      {certTo && <span style={{ color: "#aaa3c8" }}>· expires {fmtDate(certTo)}</span>}
                                      {prim && u.tlsValidDays != null && <span style={{ color: "#aaa3c8" }}>· {u.tlsValidDays}-day lifetime</span>}
                                      {freshCert && <span className="font-bold" style={{ color: "#ff9f43" }}>· ● issued &lt;30 days ago</span>}
                                    </>
                                  ), "cert")}
                                  {sans.length > 0 && kvRow("Cert covers", (
                                    <>
                                      {sans.slice(0, 6).map((n) => <span key={n} className="rounded px-1.5 py-0.5" style={{ ...pill("#c8c2e0"), fontFamily: "monospace" }}>{n}</span>)}
                                      {sans.length > 6 && <span style={{ color: "#aaa3c8" }}>+{sans.length - 6} more</span>}
                                    </>
                                  ), "san")}
                                  {prim && u.redirectChain?.length > 1 && kvRow("Redirects", (
                                    <span className="break-all text-[12px]" style={{ fontFamily: "monospace", color: "#f5b53a" }}>{u.redirectChain.map((x) => defang(x)).join("  →  ")}</span>
                                  ), "redir")}
                                  {prim && (u.engineVerdict || u.communityVotes) && kvRow("Scan verdicts", (
                                    <>
                                      {u.engineVerdict && <span className="rounded px-1.5 py-0.5" style={pill(u.engineVerdict.malicious > 0 ? "#f2545b" : "#3ee0a1")}>urlscan engines: {u.engineVerdict.malicious}/{u.engineVerdict.total} malicious</span>}
                                      {u.communityVotes && <span className="rounded px-1.5 py-0.5" style={pill(u.communityVotes.malicious > u.communityVotes.benign ? "#f2545b" : "#c8c2e0")}>community: {u.communityVotes.malicious} malicious / {u.communityVotes.benign} benign</span>}
                                    </>
                                  ), "verd")}
                                  {prim && (u.ptr || u.scanStats || (u.umbrellaRank != null && u.umbrellaRank > 100000)) && kvRow("Observed", (
                                    <>
                                      {u.ptr && <span style={{ color: "#bcb5d8" }}>rDNS <span style={{ fontFamily: "monospace" }}>{u.ptr}</span></span>}
                                      {u.scanStats && <span style={{ color: "#aaa3c8" }}>· {u.scanStats.requests ?? "?"} requests · {u.scanStats.uniqIPs ?? "?"} IPs · {u.scanStats.uniqCountries ?? "?"} countries</span>}
                                      {u.umbrellaRank != null && u.umbrellaRank > 100000 && <span className="rounded px-1.5 py-0.5" style={pill("#c8c2e0")} title="Cisco Umbrella 1M popularity rank — lower is more popular">Umbrella #{u.umbrellaRank.toLocaleString()}</span>}
                                    </>
                                  ), "obs")}
                                </div>
                              ), "HTTP · tech stack · certificate · redirects");
                            })()}

                            {/* ── MAIL & DNS RECORDS (VirusTotal last_dns_records — MX/TXT only; A and NS are
                                already covered by passive DNS pivots and the Registration section) ── */}
                            {!isCondensed && cat === "DOMAIN" && d.virustotal?.dns && (d.virustotal.dns.mx.length > 0 || d.virustotal.dns.txt.length > 0 || d.virustotal.dns.aCount > 0) && (() => {
                              const dn = d.virustotal.dns;
                              const spf = dn.txt.find((t) => /^v=spf1/i.test(t));
                              const other = dn.txt.filter((t) => t !== spf);
                              return secRow("Mail & DNS Records", (
                                <div className="w-full rounded-md p-2" style={accent("#c8c2e0")}>
                                  {kvRow("Mail (MX)", dn.mx.length
                                    ? dn.mx.map((m) => <span key={m.host} className="rounded px-1.5 py-0.5" style={{ ...pill("#c8c2e0"), fontFamily: "monospace" }}>{m.priority != null ? `${m.priority} ` : ""}{m.host}</span>)
                                    : <span style={{ color: "#bcb5d8" }}>No MX records — this domain is not set up to receive mail</span>, "mx")}
                                  {kvRow("SPF", spf
                                    ? <span className="text-[12px] break-all" style={{ fontFamily: "monospace", color: "#ddd7f1" }}>{spf}</span>
                                    : <span style={{ color: "#bcb5d8" }}>No SPF record</span>, "spf")}
                                  {other.length > 0 && kvRow("Other TXT", <span className="text-[12px]" style={{ color: "#bcb5d8" }}>{other.length} record{other.length !== 1 ? "s" : ""}: {other.slice(0, 3).map((t) => t.slice(0, 48)).join(" · ")}{other.length > 3 ? " …" : ""}</span>, "txt")}
                                </div>
                              ), "MX · SPF · TXT (VirusTotal)");
                            })()}

                            {/* ── TIMELINE ── */}
                            {/* Tri.age (submitted/completed) and VT (first/last submission)
                                feed straight into the same consolidated First/Last Seen chip
                                below via allFirsts/allLasts — no separate per-engine chip. */}
                            {!isCondensed && (hasTimeline || hasApexObs || (hasDomainReg && d.domainReg.state !== "deleted")) && secRow("Timeline", (
                              <>
                                  {hasTimeline && (
                                    <span className="rounded-full px-2 py-0.5" style={{ color: "#c8c2e0", backgroundColor: "rgba(150,140,180,0.08)", border: "1px solid rgba(150,140,180,0.25)" }}>
                                      {d._timeline.firstFmt ? ` First Seen: ${d._timeline.firstFmt}` : ""}{d._timeline.lastFmt ? ` · Last Seen: ${d._timeline.lastFmt}` : ""}
                                    </span>
                                  )}
                                  {hasDomainReg && d.domainReg.state !== "deleted" && (() => {
                                    const dr = d.domainReg;
                                    const sd = d.urlscan;
                                    const isUnregistered = dr?.state === "unregistered";
                                    const iocHost = arr[i].replace(/^https?:\/\//i, "").split("/")[0];
                                    const isActualSubdomain = registrableDomain(iocHost) !== iocHost.toLowerCase();
                                    // Newly Created (<90d / 3mo) is a real hunting signal — most
                                    // legitimate domains aren't fresh. Young (90-180d / 3-6mo) is
                                    // a softer heads-up, worth noting but not alarming.
                                    const isNewDomain = dr?.state === "active" && dr?.ageDays != null && dr.ageDays < 90;
                                    const isYoungDomain = dr?.state === "active" && dr?.ageDays != null && dr.ageDays >= 90 && dr.ageDays < 180;
                                    const isNewSubdomain = isActualSubdomain && sd?.subdomainAgeDays != null && sd.subdomainAgeDays < 30 && dr?.ageDays > 120;
                                    // A subdomain cannot be older than its registrable domain's
                                    // registration. urlscan's observational age is unreliable for
                                    // cloud/wildcard hosts (AWS, Atlassian PaaS) and sometimes
                                    // exceeds the domain age — suppress it when that happens.
                                    const subExceedsDomain = sd?.subdomainAgeDays != null && dr?.ageDays != null && sd.subdomainAgeDays > dr.ageDays;
                                    const showSubdomainLine = sd?.subdomainAgeDays != null && isActualSubdomain && !subExceedsDomain;
                                    const isAlert = isNewDomain || isNewSubdomain;
                                    return (
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: isAlert ? "#ff9f43" : isYoungDomain ? "#f5b53a" : isUnregistered ? "#bcb5d8" : "#c8c2e0",
                                        backgroundColor: isAlert ? "rgba(255,159,67,0.10)" : isYoungDomain ? "rgba(245,181,58,0.10)" : "rgba(150,140,180,0.08)",
                                        border: `1px solid ${isAlert ? "rgba(255,159,67,0.3)" : isYoungDomain ? "rgba(245,181,58,0.35)" : "rgba(150,140,180,0.25)"}`,
                                      }}>
                                        {dr?.state === "active" && dr.ageDays != null ? ` Domain: ${smartAge(dr.ageDays)} old (Reg. ${fmtDate(dr.date)})` : ""}{isUnregistered ? " ○ Domain Not Registered" : ""}{showSubdomainLine ? ` · Subdomain: ${smartAge(sd.subdomainAgeDays)} old (Active Since ${fmtDate(sd.subdomainCreated)})` : ""}{dr?.status ? ` · Status: ${dr.status}` : ""}
                                        {isNewDomain && <span style={{ color: "#ff9f43", fontWeight: 700 }}>{" · "}● Newly Created Domain</span>}
                                        {isYoungDomain && <span style={{ color: "#f5b53a", fontWeight: 700 }}>{" · "}● Young Domain</span>}
                                        {isNewSubdomain && <span style={{ color: "#ff9f43", fontWeight: 700 }}>{" · "}● Newly Created Subdomain</span>}
                                      </span>
                                    );
                                  })()}
                                  {hasApexObs && (() => {
                                    const sd = d.urlscan;
                                    const iocHost = arr[i].replace(/^https?:\/\//i, "").split("/")[0];
                                    const isActualSubdomain = registrableDomain(iocHost) !== iocHost.toLowerCase();
                                    const showSub = sd?.subdomainAgeDays != null && isActualSubdomain && (sd.apexAgeDays == null || sd.subdomainAgeDays <= sd.apexAgeDays);
                                    const isNewApex = sd.apexAgeDays < 90;
                                    const isYoungApex = sd.apexAgeDays >= 90 && sd.apexAgeDays < 180;
                                    return (
                                      <span className="rounded-full px-2 py-0.5" style={{
                                        color: isNewApex ? "#ff9f43" : isYoungApex ? "#f5b53a" : "#bcb5d8",
                                        backgroundColor: isNewApex ? "rgba(255,159,67,0.10)" : isYoungApex ? "rgba(245,181,58,0.10)" : "rgba(150,140,180,0.05)",
                                        border: `1px dashed ${isNewApex ? "rgba(255,159,67,0.35)" : isYoungApex ? "rgba(245,181,58,0.35)" : "rgba(150,140,180,0.3)"}`,
                                      }} title="Observational — urlscan first-sighting, not registry data">
                                        Domain: ~{smartAge(sd.apexAgeDays)} old (First Observed {fmtDate(sd.apexFirstSeen)}){showSub ? ` · Subdomain: ${smartAge(sd.subdomainAgeDays)} old (Active Since ${fmtDate(sd.subdomainCreated)})` : ""}
                                        {isNewApex && <span style={{ color: "#ff9f43", fontWeight: 700 }}>{" · "}● Newly Created Domain</span>}
                                        {isYoungApex && <span style={{ color: "#f5b53a", fontWeight: 700 }}>{" · "}● Young Domain</span>}
                                      </span>
                                    );
                                  })()}
                              </>
                            ))}

                            {/* ── REGISTRATION (RDAP / WhoisJSON contacts, registrar, nameservers) ── */}
                            {!isCondensed && isDomUrl && !isIpAsDomain && d.domainContacts && secRow("Registration", (() => {
                              const dc = d.domainContacts;
                              const open = !!regOpen[eKey];
                              const ROLE_META = {
                                registrant: { label: "Registrant", icon: "", color: "#cdb8ff" },
                                admin:      { label: "Admin",      icon: "", color: "#b9a5ff" },
                                tech:       { label: "Technical",  icon: "", color: "#e86aa6" },
                                billing:    { label: "Billing",    icon: "", color: "#c8c2e0" },
                                abuse:      { label: "Abuse",      icon: "", color: "#ff7a59" },
                              };
                              const order = ["registrant", "admin", "tech", "billing", "abuse"];
                              const people = order.flatMap((r) => dc.contacts.filter((c) => c.role === r));
                              const registrant = dc.contacts.find((c) => c.role === "registrant");
                              const abuse = dc.contacts.find((c) => c.role === "abuse");
                              const regLabel = registrant ? (registrant.org || registrant.name) : "";
                              const chip = (color) => ({ color, backgroundColor: `${color}14`, border: `1px solid ${color}40` });
                              const domainForReport = dc.domain || arr[i];
                              const buildAbuseReport = () => {
                                const lines = [];
                                if (abuse?.email) lines.push(`To: ${abuse.email}`);
                                lines.push(`Subject: Abuse report - malicious domain ${domainForReport}`, "");
                                lines.push(`Hello${dc.registrar?.name ? ` ${dc.registrar.name}` : ""} Abuse Team,`, "");
                                lines.push(`We are reporting the domain ${domainForReport} for suspected malicious activity and request that you investigate and suspend it if confirmed.`, "");
                                lines.push("Details:", `- Domain: ${domainForReport}`);
                                if (d.domainReg?.date) lines.push(`- Registered: ${d.domainReg.date}`);
                                if (dc.registrar?.name) lines.push(`- Registrar: ${dc.registrar.name}${dc.registrar.ianaId ? ` (IANA ID ${dc.registrar.ianaId})` : ""}`);
                                if (d._verdict && d._verdict !== "Unknown") lines.push(`- Assessment: ${d._verdict}`);
                                if (dc.nameservers.length) lines.push(`- Nameservers: ${dc.nameservers.join(", ")}`);
                                if (abuse?.phone) lines.push(`- Registrar abuse phone: ${abuse.phone}`);
                                lines.push("", "Thank you.");
                                return lines.join("\n");
                              };
                              const row = (icon, val, k, mono) => val ? (
                                <button key={k} onClick={() => copyText(val, `${eKey}::reg::${k}`)} title="Click to copy"
                                  className="flex items-start gap-1.5 text-left w-full rounded px-1 py-0.5"
                                  style={{ background: "none", border: "none", cursor: "pointer", color: copied === `${eKey}::reg::${k}` ? "#3ee0a1" : "#ddd7f1" }}>
                                  <span className="shrink-0 inline-flex items-center" style={{ width: 14, height: 15, color: "#bcb5d8" }}>{icon}</span>
                                  <span className="min-w-0 break-words" style={{ fontFamily: mono ? "monospace" : "inherit", wordBreak: "break-word" }}>
                                    {copied === `${eKey}::reg::${k}` ? "Copied!" : val}
                                  </span>
                                </button>
                              ) : null;
                              return (
                                <div className="w-full">
                                  <div className="flex flex-wrap items-center gap-1">
                                    <button onClick={() => setRegOpen((s) => ({ ...s, [eKey]: !s[eKey] }))}
                                      className="rounded-full px-2 py-0.5 flex items-center gap-1"
                                      style={{ ...chip("#e86aa6"), cursor: "pointer" }} title="Registration details">
                                      <FileText size={11} />
                                      <span>{dc.registrar?.name ? `Registrar: ${dc.registrar.name}` : "Registration details"}</span>
                                      <ChevronDown size={11} style={{ transform: open ? "rotate(180deg)" : "rotate(0deg)", transition: "transform 0.15s" }} />
                                    </button>
                                    {regLabel && <span className="rounded-full px-2 py-0.5" style={chip("#cdb8ff")}>Registrant: {regLabel}</span>}
                                    {dc.proxy && <span className="rounded-full px-2 py-0.5" style={chip("#f5b53a")} title="Registrant details are hidden by a privacy/proxy service">Privacy-protected · {dc.proxy}</span>}
                                    {!dc.proxy && dc.redacted && !regLabel && <span className="rounded-full px-2 py-0.5" style={chip("#bcb5d8")} title="Registrant details are redacted by the registry/registrar">Redacted</span>}
                                    {abuse?.email && <span className="rounded-full px-2 py-0.5" style={chip("#ff7a59")}>{abuse.email}</span>}
                                  </div>
                                  {open && (
                                    <div className="mt-1.5 rounded-lg p-2" style={{ background: "rgba(232,106,166,0.04)", border: "1px solid rgba(232,106,166,0.2)" }}>
                                      <div className="grid gap-2" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))" }}>
                                        {dc.registrar && (dc.registrar.name || dc.registrar.ianaId) && (
                                          <div className="rounded-md p-2" style={{ background: "rgba(0,0,0,0.25)", borderLeft: "3px solid #e86aa6" }}>
                                            <div className="text-[11px] uppercase tracking-widest font-black mb-1" style={{ color: "#e86aa6" }}>Registrar</div>
                                            {row(<Building2 size={11} />, dc.registrar.name, "registrar-name")}
                                            {row(<HashIcon size={11} />, dc.registrar.ianaId ? `IANA ID ${dc.registrar.ianaId}` : "", "registrar-iana", true)}
                                          </div>
                                        )}
                                        {people.map((c, ci) => {
                                          const m = ROLE_META[c.role] || { label: c.role, icon: "", color: "#c8c2e0" };
                                          return (
                                            <div key={`${c.role}-${ci}`} className="rounded-md p-2" style={{ background: "rgba(0,0,0,0.25)", borderLeft: `3px solid ${m.color}` }}>
                                              <div className="text-[11px] uppercase tracking-widest font-black mb-1" style={{ color: m.color }}>{m.label}</div>
                                              {row(<UserIcon size={11} />, c.name, `${c.role}${ci}-name`)}
                                              {row(<Building2 size={11} />, c.org, `${c.role}${ci}-org`)}
                                              {row(<MapPin size={11} />, c.address, `${c.role}${ci}-adr`)}
                                              {row(<PhoneIcon size={11} />, c.phone, `${c.role}${ci}-tel`, true)}
                                              {row(<MailIcon size={11} />, c.email, `${c.role}${ci}-mail`, true)}
                                              {c.email && c.role !== "abuse" && (
                                                <div className="px-1 pb-0.5">
                                                  {isPivotAdded("EMAIL", c.email)
                                                    ? <><span className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: 11 }}>Added to EMAIL</span><button onClick={() => removePivotIOC("EMAIL", c.email)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: 11, lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button></>
                                                    : <button onClick={() => addPivotIOC("EMAIL", c.email, `${m.label} contact of ${domainForReport}`)} className="rounded px-1.5 py-0.5 font-bold"
                                                        style={{ color: "#160b02", backgroundColor: "#f0abfc", fontSize: 11, cursor: "pointer", border: "none" }}
                                                        title="Pivot: hunt for other domains registered with this contact">+ Add as IOC</button>}
                                                </div>
                                              )}
                                            </div>
                                          );
                                        })}
                                      </div>
                                      {(dc.nameservers.length > 0 || dc.dnssec !== null) && (
                                        <div className="flex flex-wrap items-center gap-1 mt-2">
                                          <span className="text-[11px] uppercase tracking-widest font-black" style={{ color: "#bcb5d8" }}>Nameservers</span>
                                          {dc.nameservers.map((ns) => {
                                            const info = nsPivotInfo(ns, domainForReport, new Set((displayData?.DOMAIN || []).map((x) => registrableDomain(String(x).toLowerCase()))));
                                            return (
                                              <span key={ns} className="inline-flex items-center gap-1">
                                                <button onClick={() => copyText(ns, `${eKey}::reg::ns-${ns}`)} title="Click to copy"
                                                  className="rounded-full px-2 py-0.5" style={{ ...chip(info.pivot ? "#d6c8ff" : "#c8c2e0"), cursor: "pointer", fontFamily: "monospace" }}>
                                                  {copied === `${eKey}::reg::ns-${ns}` ? "Copied!" : ns}
                                                </button>
                                                {info.provider && (
                                                  <span className="text-[11px]" style={{ color: "#a29bc2" }} title="Shared DNS infrastructure — it doesn't identify who operates the domain, so it isn't offered as an IOC or graph pivot">
                                                    shared DNS · {info.provider}
                                                  </span>
                                                )}
                                                {info.pivot && (isPivotAdded("DOMAIN", ns)
                                                  ? <><span className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: 11 }}>Added to DOMAIN</span><button onClick={() => removePivotIOC("DOMAIN", ns)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: 11, lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button></>
                                                  : <button onClick={() => addPivotIOC("DOMAIN", ns, `Nameserver of ${domainForReport}`)} className="rounded px-1.5 py-0.5 font-bold"
                                                      style={{ color: "#160b02", backgroundColor: "#d6c8ff", fontSize: 11, cursor: "pointer", border: "none" }}
                                                      title={info.vanity ? "Nameserver on the domain's own infrastructure — a strong pivot" : "Not a known shared DNS provider — domains sharing it are likely related"}>
                                                      + Add as IOC{info.vanity ? " · vanity NS" : ""}
                                                    </button>)}
                                              </span>
                                            );
                                          })}
                                          {dc.dnssec !== null && (
                                            <span className="rounded-full px-2 py-0.5" style={chip(dc.dnssec ? "#3ee0a1" : "#bcb5d8")}>
                                              {dc.dnssec ? "DNSSEC signed" : "DNSSEC unsigned"}
                                            </span>
                                          )}
                                        </div>
                                      )}
                                      <div className="flex flex-wrap items-center gap-2 mt-2">
                                        <button onClick={() => copyText(buildAbuseReport(), `${eKey}::reg::abuse-report`)}
                                          className="rounded-lg px-2.5 py-1 font-semibold flex items-center gap-1"
                                          style={{ color: "#ff7a59", border: "1px solid rgba(255,122,89,0.45)", backgroundColor: "rgba(255,122,89,0.10)", cursor: "pointer" }}
                                          title="Copies a ready-to-send takedown request addressed to the registrar abuse contact">
                                          <Copy size={11} /> {copied === `${eKey}::reg::abuse-report` ? "Copied!" : "Copy abuse report"}
                                        </button>
                                        <span style={{ color: "#a29bc2" }}>
                                          via {dc.source === "whoisjson" ? "WhoisJSON" : dc.source === "whois43" ? "WHOIS" : "RDAP"}{dc.redacted ? " · some fields redacted" : ""}
                                        </span>
                                      </div>
                                    </div>
                                  )}
                                </div>
                              );
                            })(), "Registrar · registrant · abuse · nameservers")}

                            {/* ── PIVOTS (skip for hashes) ── */}
                            {!isCondensed && !isHash && (hasUrlscan || !!d.otxPDNS) && (() => {
                              const existingUrls = new Set((displayData?.URL || []).map((u) => u.toLowerCase().replace(/\/+$/, "")));
                              const fileUrls = new Set((d.urlscan?.files || []).map((f) => f.url?.toLowerCase().replace(/\/+$/, "")).filter(Boolean));
                              const iocNorm = arr[i].toLowerCase().replace(/\/+$/, "").replace(/^https?:\/\//i, "");
                              const seenNorm = new Set();
                              const existingDomains = new Set((displayData?.DOMAIN || []).map((x) => x.toLowerCase()));
                              const existingIPs = new Set([...(displayData?.IPV4 || []), ...(displayData?.IPV6 || [])].map((x) => x.toLowerCase()));
                              const newUrls = (d.urlscan?.scannedUrls || []).filter((su) => {
                                const u = typeof su === "string" ? su : su.url;
                                const stripped = u.replace(/^https?:\/\//i, "").replace(/\/+$/, "").toLowerCase();
                                if (seenNorm.has(stripped)) return false;
                                seenNorm.add(stripped);
                                if (stripped === iocNorm || stripped === iocNorm + "/") return false;
                                const iocNoWww = iocNorm.replace(/^www\./i, "");
                                const strippedNoWww = stripped.replace(/^www\./i, "");
                                if (strippedNoWww === iocNoWww || strippedNoWww === iocNoWww + "/") return false;
                                // Domain-only (no path) → check DOMAIN card too
                                const isDomainOnly = !stripped.includes("/");
                                const wasPivotAdded = isPivotAdded(isDomainOnly ? "DOMAIN" : "URL", stripped);
                                if (!wasPivotAdded && (existingUrls.has(stripped) || (isDomainOnly && existingDomains.has(stripped)))) return false;
                                if (fileUrls.has(u.toLowerCase().replace(/\/+$/, ""))) return false;
                                if (dismissedPivots.has(`url::${stripped}::${arr[i]}`)) return false;
                                return true;
                              });
                              const hasFiles = d.urlscan?.files && d.urlscan.files.filter((f) => !dismissedPivots.has(`file::${f.sha256 || f.filename}::${arr[i]}`)).length > 0;
                              // Passive DNS pivots — filter out anything already in cards
                              const pdnsRecords = (d.otxPDNS?.records || []).filter((r) => {
                                const target = cat === "DOMAIN" ? r.address : r.hostname;
                                if (!target) return false;
                                const t = target.toLowerCase();
                                if (t === iocNorm) return false;
                                if (dismissedPivots.has(`pdns::${t}::${arr[i]}`)) return false;
                                // Filter out ones already in cards (unless previously added as pivot)
                                if (cat === "DOMAIN") {
                                  if (!isPivotAdded(ipCat(t), t) && existingIPs.has(t)) return false;
                                } else {
                                  if (!isPivotAdded("DOMAIN", t) && existingDomains.has(t)) return false;
                                }
                                return true;
                              });
                              const hasContacted = (d.urlscan?.contactedIPs || []).length > 0 || (d.urlscan?.contactedDomains || []).length > 0;
                              if (!newUrls.length && !hasFiles && !pdnsRecords.length && !hasContacted) return null;
                              // Concise by default: each pivot group shows its latest 4 (passive DNS is already
                              // ordered current-first, newest-last-seen-first); the rest sit behind one button.
                              const PIVOT_CAP = 4;
                              const visibleFiles = (d.urlscan?.files || []).filter((f) => !dismissedPivots.has(`file::${f.sha256 || f.filename}::${arr[i]}`));
                              const pivotCap = (key, list) => (pivotsExpanded[`${eKey}::${key}`] ? list : list.slice(0, PIVOT_CAP));
                              const pivotMore = (key, list) => {
                                if (list.length <= PIVOT_CAP) return null;
                                const open = !!pivotsExpanded[`${eKey}::${key}`];
                                return (
                                  <button key={`more-${key}`} onClick={() => setPivotsExpanded((p) => ({ ...p, [`${eKey}::${key}`]: !p[`${eKey}::${key}`] }))}
                                    className="self-start text-[11px] rounded px-2 py-0.5 font-bold my-0.5"
                                    style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.1)", border: "1px solid rgba(185,165,255,0.3)", cursor: "pointer" }}>
                                    {open ? "Show fewer pivots" : `Show Additional Pivots (+${list.length - PIVOT_CAP})`}
                                  </button>
                                );
                              };
                              return secRow("Pivots", (
                                  <div className="flex flex-col gap-0.5 w-full">
                                    {pivotCap("urls", newUrls).map((su, ui) => {
                                      const u = typeof su === "string" ? su : su.url;
                                      const shot = typeof su === "string" ? null : su.screenshot;
                                      const uNorm = u.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
                                      const targetCat = uNorm.includes("/") ? "URL" : "DOMAIN";
                                      const added = isPivotAdded(targetCat, uNorm);
                                      return (
                                        <span key={`u${ui}`} className="rounded-full px-2 py-0.5 flex items-center gap-1.5" style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.06)", border: "1px solid rgba(185,165,255,0.2)" }}>
                                          <span className="break-all flex-1">{u}</span>
                                          {shot && (
                                          <span className="relative inline-block shrink-0">
                                            <a href={shot} target="_blank" rel="noreferrer noopener"
                                              className="peer text-[11px] px-1 py-0.5 rounded inline-block"
                                              style={{ color: "#cdb8ff", border: "1px solid rgba(205,184,255,0.3)", backgroundColor: "rgba(205,184,255,0.08)", textDecoration: "none" }}><Monitor size={11} style={{ display: "inline-block", verticalAlign: "-2px" }} /></a>
                                            <span className="hidden peer-hover:block fixed z-[9999] rounded-lg shadow-2xl pointer-events-none"
                                              style={{ border: "2px solid rgba(205,184,255,0.5)", backgroundColor: "#0f0d19", padding: "4px", width: "400px", maxWidth: "90vw", left: "50%", top: "50%", transform: "translate(-50%, -50%)" }}>
                                              <img src={shot} alt="Screenshot" loading="lazy"
                                                style={{ width: "100%", borderRadius: "6px", display: "block" }}
                                                onError={(e) => { e.target.parentElement.style.display = "none"; }} />
                                              <p className="text-[11px] text-center mt-1" style={{ color: "#a29bc2" }}>{uNorm}</p>
                                            </span>
                                          </span>
                                          )}
                                          {added ? (
                                            <>
                                              <span className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: "9px", lineHeight: 1 }}>Added to {targetCat}</span>
                                              <button onClick={() => removePivotIOC(targetCat, uNorm)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button>
                                            </>
                                          ) : (
                                            <button onClick={() => addPivotIOC(targetCat, uNorm, `Urlscan scan of ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#b9a5ff", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ Add as IOC</button>
                                          )}
                                          <button onClick={() => dismissPivot(`url::${uNorm}::${arr[i]}`)} className="rounded p-0.5 shrink-0" style={{ color: "#a29bc2", cursor: "pointer", border: "none", background: "none" }}><X size={10} /></button>
                                        </span>
                                      );
                                    })}
                                    {pivotMore("urls", newUrls)}
                                    {pivotCap("files", visibleFiles).map((f, fi) => {
                                      const hashAdded = f.sha256 && isPivotAdded("SHA256", f.sha256);
                                      const fileAdded = f.filename && isPivotAdded("FILE_NAME", f.filename);
                                      const urlAdded = f.url && isPivotAdded("URL", f.url.replace(/^https?:\/\//i, "").replace(/\/+$/, ""));
                                      return (
                                        <span key={`f${fi}`} className="rounded-full px-2 py-0.5 flex items-center gap-1.5 flex-wrap" style={{ color: "#c8c2e0", backgroundColor: "rgba(150,140,180,0.06)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                          <span className="break-all flex-1">
                                            {f.filename ? <span style={{ color: "#f5b53a" }}>{f.filename}</span> : null}
                                            {f.url ? <>{f.filename ? " · " : ""}<span style={{ color: "#b9a5ff" }}>{f.url}</span></> : null}
                                            {f.sha256 ? <>{(f.filename || f.url) ? " · " : ""}<span style={{ color: "#f2545b" }}>{f.sha256.slice(0, 16)}…</span></> : null}
                                            {f.size ? ` · ${Math.round(f.size / 1024)}KB` : ""}
                                          </span>
                                          <span className="flex gap-1 shrink-0 flex-wrap">
                                            {f.sha256 && (hashAdded
                                              ? <button onClick={() => removePivotIOC("SHA256", f.sha256)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove Hash</button>
                                              : <button onClick={() => addPivotIOC("SHA256", f.sha256, `${f.filename || "File"} on ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#f2545b", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ Hash</button>
                                            )}
                                            {f.filename && (fileAdded
                                              ? <button onClick={() => removePivotIOC("FILE_NAME", f.filename)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove File</button>
                                              : <button onClick={() => addPivotIOC("FILE_NAME", f.filename, `File on ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#f5b53a", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ File</button>
                                            )}
                                            {f.url && (urlAdded
                                              ? <button onClick={() => removePivotIOC("URL", f.url.replace(/^https?:\/\//i, "").replace(/\/+$/, ""))} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove URL</button>
                                              : <button onClick={() => addPivotIOC("URL", f.url.replace(/^https?:\/\//i, "").replace(/\/+$/, ""), `File URL on ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold" style={{ color: "#160b02", backgroundColor: "#b9a5ff", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ URL</button>
                                            )}
                                          </span>
                                          <button onClick={() => dismissPivot(`file::${f.sha256 || f.filename}::${arr[i]}`)} className="rounded p-0.5 shrink-0" style={{ color: "#a29bc2", cursor: "pointer", border: "none", background: "none" }}><X size={10} /></button>
                                        </span>
                                      );
                                    })}
                                    {pivotMore("files", visibleFiles)}
                                    {pdnsRecords.length > 0 && (
                                      <div className="flex items-center gap-1.5 mt-1 mb-0.5">
                                        <span className="text-[11px] uppercase tracking-widest font-bold" style={{ color: "#a29bc2" }}>Passive DNS</span>
                                        <span className="text-[11px]" style={{ color: "#a29bc2" }}>· {d.otxPDNS.unique || pdnsRecords.length} unique {cat === "DOMAIN" ? "IPs" : "hosts"} from {d.otxPDNS.total} observations{d.otxPDNS.currentCount != null ? ` · ${d.otxPDNS.currentCount} current` : ""}</span>
                                        <button onClick={() => setPdnsExpanded((p) => ({ ...p, [eKey]: !p[eKey] }))}
                                          className="text-[11px] rounded px-1.5 py-0.5 font-bold ml-1"
                                          style={{ color: "#b9a5ff", backgroundColor: "rgba(185,165,255,0.1)", border: "1px solid rgba(185,165,255,0.3)", cursor: "pointer" }}>
                                          {pdnsExpanded[eKey] ? "Grouped view" : "Show all records"}
                                        </button>
                                      </div>
                                    )}
                                    {pivotCap("pdns", pdnsRecords).map((r, pi) => {
                                      // For DOMAIN queries, pivot the IP addresses. For IP queries, pivot the hostnames.
                                      const target = cat === "DOMAIN" ? r.address : r.hostname;
                                      const targetCat = cat === "DOMAIN" ? ipCat(r.address) : "DOMAIN";
                                      const added = isPivotAdded(targetCat, target);
                                      const rowKey = `${eKey}::${String(target).toLowerCase()}`;
                                      const multiObs = (r.obs || 1) > 1;
                                      const rowOpen = pdnsExpanded[eKey] || pdnsRowOpen[rowKey];
                                      return (
                                        <div key={`pd${pi}`}>
                                        <span className="rounded-full px-2 py-0.5 flex items-center gap-1.5" style={{ color: "#c8c2e0", backgroundColor: "rgba(150,140,180,0.05)", border: "1px solid rgba(150,140,180,0.2)" }}>
                                          <span className="flex-1 min-w-0 flex flex-wrap items-center gap-1.5">
                                            <span style={{ color: "#b9a5ff", fontWeight: 600 }}>{target}</span>
                                            {(() => {
                                              const shot = enrichCache[`${targetCat}::${target}`]?.data?.urlscan?.screenshot
                                                || enrichCache[`DOMAIN::${target}`]?.data?.urlscan?.screenshot
                                                || enrichCache[`URL::${target}`]?.data?.urlscan?.screenshot;
                                              if (!shot) return null;
                                              return (
                                                <span className="relative group/shot inline-flex">
                                                  <span className="text-[11px] rounded px-1 cursor-help" style={{ color: "#fca50a", backgroundColor: "rgba(252,165,10,0.1)", border: "1px solid rgba(252,165,10,0.3)" }}><ImageIcon size={11} style={{ display: "inline-block", verticalAlign: "-2px" }} /></span>
                                                  <img src={shot} alt="preview" loading="lazy"
                                                    className="hidden group-hover/shot:block absolute z-40 rounded-lg"
                                                    style={{ bottom: "120%", left: 0, width: 240, border: "1px solid rgba(252,165,10,0.4)", boxShadow: "0 0 24px rgba(0,0,0,0.6)" }} />
                                                </span>
                                              );
                                            })()}
                                            {r.recordType && <span className="text-[11px] px-1 rounded" style={{ color: "#c8c2e0", backgroundColor: "rgba(150,140,180,0.12)" }}>{r.recordType}</span>}
                                            {(r.sources || ["OTX"]).map((src) => (
                                              <span key={src} className="text-[11px] px-1 rounded" style={{ color: "#bcb5d8", backgroundColor: "rgba(145,136,170,0.1)", border: "1px solid rgba(145,136,170,0.2)" }}>{src}</span>
                                            ))}
                                            {r.vtMalicious > 0 && (
                                              <span className="text-[11px] px-1 rounded font-bold" title="VirusTotal engines flagging this hostname"
                                                style={{ color: "#fca50a", backgroundColor: "rgba(252,165,10,0.1)", border: "1px solid rgba(252,165,10,0.3)" }}>VT {r.vtMalicious} det</span>
                                            )}
                                            <span className="text-[11px] px-1 rounded font-bold" style={{
                                              color: r.current ? "#3ee0a1" : "#bcb5d8",
                                              backgroundColor: r.current ? "rgba(62,224,161,0.12)" : "rgba(145,136,170,0.1)",
                                              border: `1px solid ${r.current ? "rgba(62,224,161,0.3)" : "rgba(145,136,170,0.25)"}`,
                                            }}>{r.current ? "CURRENT" : "HISTORICAL"}</span>
                                            <span className="text-[12px]" style={{ color: "#a29bc2" }}>{fmtDate(r.first)} → {fmtDate(r.last)}</span>
                                            {multiObs && (
                                              <button onClick={() => setPdnsRowOpen((p) => ({ ...p, [rowKey]: !p[rowKey] }))}
                                                className="text-[11px] px-1 rounded font-bold"
                                                style={{ color: "#cdb8ff", backgroundColor: "rgba(205,184,255,0.12)", border: "1px solid rgba(205,184,255,0.3)", cursor: "pointer" }}
                                                title="Show individual observation windows">
                                                {r.obs} obs {rowOpen ? "▾" : "▸"}
                                              </button>
                                            )}
                                            {r.asn && cat === "DOMAIN" && <span className="text-[12px]" style={{ color: "#bcb5d8" }}>· {r.asn}</span>}
                                            {r.country && cat === "DOMAIN" && <span className="text-[12px]" style={{ color: "#bcb5d8" }}>· {r.country}</span>}
                                          </span>
                                          {added ? (
                                            <>
                                              <span className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: "9px", lineHeight: 1 }}>Added</span>
                                              <button onClick={() => removePivotIOC(targetCat, target)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button>
                                            </>
                                          ) : (
                                            <button onClick={() => addPivotIOC(targetCat, target, `Passive DNS of ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#b9a5ff", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ Add as IOC</button>
                                          )}
                                          <button onClick={() => dismissPivot(`pdns::${target.toLowerCase()}::${arr[i]}`)} className="rounded p-0.5 shrink-0" style={{ color: "#a29bc2", cursor: "pointer", border: "none", background: "none" }}><X size={10} /></button>
                                        </span>
                                        {multiObs && rowOpen && (r.windows || []).length > 0 && (
                                          <div className="ml-4 mt-0.5 mb-1 flex flex-col gap-0.5">
                                            {r.windows.map((w, wi) => (
                                              <span key={wi} className="text-[11px]" style={{ color: "#a29bc2" }}>
                                                ↳ {fmtDate(w.first)} → {fmtDate(w.last)}
                                              </span>
                                            ))}
                                          </div>
                                        )}
                                        </div>
                                      );
                                    })}
                                    {pivotMore("pdns", pdnsRecords)}
                                    {/* Contacted infrastructure from urlscan result detail */}
                                    {(() => {
                                      const cIPs = (d.urlscan?.contactedIPs || []).filter((ip) => {
                                        const n = ip.toLowerCase();
                                        if (n === iocNorm) return false;
                                        if (dismissedPivots.has(`contact::${n}::${arr[i]}`)) return false;
                                        if (!isPivotAdded(ipCat(n), n) && existingIPs.has(n)) return false;
                                        return true;
                                      });
                                      const cDoms = (d.urlscan?.contactedDomains || []).filter((dom) => {
                                        const n = dom.toLowerCase();
                                        if (n === iocNorm) return false;
                                        if (dismissedPivots.has(`contact::${n}::${arr[i]}`)) return false;
                                        if (!isPivotAdded("DOMAIN", n) && existingDomains.has(n)) return false;
                                        return true;
                                      });
                                      if (!cIPs.length && !cDoms.length) return null;
                                      const rows = [...cIPs.map((v) => ({ v, cat: ipCat(v) })), ...cDoms.map((v) => ({ v, cat: "DOMAIN" }))];
                                      return (
                                        <>
                                          <div className="flex items-center gap-1.5 mt-1 mb-0.5">
                                            <span className="text-[11px] uppercase tracking-widest font-bold" style={{ color: "#a29bc2" }}>Contacted Infrastructure</span>
                                            <span className="text-[11px]" style={{ color: "#a29bc2" }}>· hosts this page communicated with (CDN/analytics filtered)</span>
                                          </div>
                                          {pivotCap("contacted", rows).map((row, ci) => {
                                            const added = isPivotAdded(row.cat, row.v);
                                            return (
                                              <span key={`c${ci}`} className="rounded-full px-2 py-0.5 flex items-center gap-1.5" style={{ color: "#f08a4b", backgroundColor: "rgba(240,138,75,0.06)", border: "1px solid rgba(240,138,75,0.25)" }}>
                                                <span className="flex-1 min-w-0 flex flex-wrap items-center gap-1.5">
                                                  <span style={{ color: "#f08a4b", fontWeight: 600 }}>{row.v}</span>
                                                  <span className="text-[11px] px-1 rounded" style={{ color: "#c8c2e0", backgroundColor: "rgba(150,140,180,0.12)" }}>{row.cat}</span>
                                                  {(() => {
                                                    const shot = enrichCache[`${row.cat}::${row.v}`]?.data?.urlscan?.screenshot
                                                      || enrichCache[`DOMAIN::${row.v}`]?.data?.urlscan?.screenshot
                                                      || enrichCache[`URL::${row.v}`]?.data?.urlscan?.screenshot;
                                                    if (!shot) return null;
                                                    return (
                                                      <span className="relative group/shot2 inline-flex">
                                                        <span className="text-[11px] rounded px-1 cursor-help" style={{ color: "#fca50a", backgroundColor: "rgba(252,165,10,0.1)", border: "1px solid rgba(252,165,10,0.3)" }}><ImageIcon size={11} style={{ display: "inline-block", verticalAlign: "-2px" }} /></span>
                                                        <img src={shot} alt="preview" loading="lazy"
                                                          className="hidden group-hover/shot2:block absolute z-40 rounded-lg"
                                                          style={{ bottom: "120%", left: 0, width: 240, border: "1px solid rgba(252,165,10,0.4)", boxShadow: "0 0 24px rgba(0,0,0,0.6)" }} />
                                                      </span>
                                                    );
                                                  })()}
                                                </span>
                                                {added ? (
                                                  <>
                                                    <span className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#3ee0a1", fontSize: "9px", lineHeight: 1 }}>Added</span>
                                                    <button onClick={() => removePivotIOC(row.cat, row.v)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#ff7a70", backgroundColor: "rgba(255,122,112,0.15)", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "1px solid rgba(255,122,112,0.3)" }}>Remove</button>
                                                  </>
                                                ) : (
                                                  <button onClick={() => addPivotIOC(row.cat, row.v, `Contacted by ${arr[i]}`)} className="rounded px-1.5 py-0.5 font-bold shrink-0" style={{ color: "#160b02", backgroundColor: "#f08a4b", fontSize: "9px", lineHeight: 1, cursor: "pointer", border: "none" }}>+ Add as IOC</button>
                                                )}
                                                <button onClick={() => dismissPivot(`contact::${row.v.toLowerCase()}::${arr[i]}`)} className="rounded p-0.5 shrink-0" style={{ color: "#a29bc2", cursor: "pointer", border: "none", background: "none" }}><X size={10} /></button>
                                              </span>
                                            );
                                          })}
                                          {pivotMore("contacted", rows)}
                                        </>
                                      );
                                    })()}
                                  </div>
                              ));
                            })()}
                          </div>
                          );
                        })()}
                        {enr && !enr.loading && !enr.data && enr.error && (
                          <p className="ml-4 mb-1 text-[10px] font-bold" style={{ color: "#6a6385" }}>○ Unknown - Check VirusTotal.</p>
                        )}
                      </div>
                    );
                  })}
                </div>

                {isReg && visibleRegDetails.length > 0 && (
                  <div className="px-3 py-2 flex flex-wrap items-center gap-1.5" style={{ borderTop: `1px solid ${c}22`, backgroundColor: `${c}08` }}>
                    <span className="text-[10px] uppercase tracking-wider flex items-center gap-1 mr-1" style={{ color: "#8b84a6" }}>
                      <Crosshair size={11} /> Hunt
                    </span>
                    <CopyBtn label="Defender KQL" copied={copied === "reg-kql"} onClick={() => copyText(buildKQL(visibleRegDetails), "reg-kql")} color={c} />
                    <CopyBtn label="CrowdStrike CQL" copied={copied === "reg-cql"} onClick={() => copyText(buildCQL(visibleRegDetails), "reg-cql")} color={c} />
                    <CopyBtn label="Splunk SPL" copied={copied === "reg-spl"} onClick={() => copyText(buildSPL(visibleRegDetails), "reg-spl")} color={c} />
                    <CopyBtn label="QRadar AQL" copied={copied === "reg-aql"} onClick={() => copyText(buildAQL(visibleRegDetails), "reg-aql")} color={c} />
                  </div>
                )}

                {!isReg && HUNT_CATS.has(cat) && (
                  <div className="px-3 py-2 flex flex-wrap items-center gap-1.5" style={{ borderTop: `1px solid ${c}22`, backgroundColor: `${c}08` }}>
                    <span className="text-[10px] uppercase tracking-wider flex items-center gap-1 mr-1" style={{ color: "#8b84a6" }}>
                      <Crosshair size={11} /> Hunt
                    </span>
                    {huntKQL(cat, arr) && <CopyBtn label="Defender KQL" copied={copied === `${cat}-hunt-kql`} onClick={() => copyText(huntKQL(cat, arr), `${cat}-hunt-kql`)} color={c} />}
                    {huntCQL(cat, arr) && <CopyBtn label="CrowdStrike CQL" copied={copied === `${cat}-hunt-cql`} onClick={() => copyText(huntCQL(cat, arr), `${cat}-hunt-cql`)} color={c} />}
                    {huntSPL(cat, arr) && <CopyBtn label="Splunk SPL" copied={copied === `${cat}-hunt-spl`} onClick={() => copyText(huntSPL(cat, arr), `${cat}-hunt-spl`)} color={c} />}
                    {huntAQL(cat, arr) && <CopyBtn label="QRadar AQL" copied={copied === `${cat}-hunt-aql`} onClick={() => copyText(huntAQL(cat, arr), `${cat}-hunt-aql`)} color={c} />}
                    {huntSigma(cat, arr, sourceUrl) && <CopyBtn label="Sigma Rule" copied={copied === `${cat}-hunt-sigma`} onClick={() => copyText(huntSigma(cat, arr, sourceUrl), `${cat}-hunt-sigma`)} color={c} />}
                  </div>
                )}

                <div className="px-3 py-2.5 flex flex-wrap items-center gap-1.5" style={{ borderTop: `1px solid ${c}22` }}>
                  <span className="text-[10px] uppercase tracking-wider flex items-center gap-1 mr-1" style={{ color: "#8b84a6" }}>
                    <Copy size={11} /> Copy
                  </span>
                  <CopyBtn label="Lines" copied={copied === `${cat}-lines`} onClick={() => copyText(fmt.lines, `${cat}-lines`)} color={c} />
                  <CopyBtn label="Comma" copied={copied === `${cat}-comma`} onClick={() => copyText(fmt.comma, `${cat}-comma`)} color={c} />
                  <CopyBtn label="Pipe |" copied={copied === `${cat}-pipe`} onClick={() => copyText(fmt.pipe, `${cat}-pipe`)} color={c} />
                  <CopyBtn label={`Quoted "`} copied={copied === `${cat}-quoted`} onClick={() => copyText(fmt.quoted, `${cat}-quoted`)} color={c} />
                </div>
                <div className="px-3 pb-3 flex gap-1.5">
                  <ExpBtn label="CSV" onClick={() => exportTypeCSV(cat, arr)} color={c} />
                  <ExpBtn label="XLSX" onClick={() => exportTypeXLSX(cat, arr)} color={c} />
                </div>
              </div>
            );
          })}
        </div>
          </div>
        </div>
        )}

        {references.length > 0 && (
          <div className="rounded-xl overflow-hidden mt-4" style={{ backgroundColor: "rgba(15,13,25,0.72)", border: "1px solid rgba(132,116,190,0.12)", backdropFilter: "blur(6px)" }}>
            <div className="flex items-center justify-between px-4 py-2.5" style={{ borderBottom: "1px solid rgba(132,116,190,0.1)", backgroundColor: "rgba(132,116,190,0.04)" }}>
              <div className="flex items-center gap-2">
                <FileText size={14} style={{ color: "#6a6385" }} />
                <span className="text-xs font-bold uppercase tracking-widest" style={{ color: "#8b84a6" }}>References</span>
              </div>
              <span className="text-xs rounded-full px-2 py-0.5" style={{ color: "#6a6385", border: "1px solid rgba(132,116,190,0.2)" }}>{references.length}</span>
            </div>
            <div className="px-4 py-2 overflow-y-auto" style={{ maxHeight: 200 }}>
              {references.map((ref, i) => (
                <div key={i} className="flex items-center gap-2 py-0.5">
                  <span className="text-xs" style={{ color: "#5d738255", userSelect: "none" }}>›</span>
                  <a href={ref.includes("://") ? ref : "https://" + ref} target="_blank" rel="noreferrer noopener"
                    className="text-xs break-all hover:underline" style={{ color: "#6a6385" }}>
                    {ref}
                  </a>
                </div>
              ))}
            </div>
            <div className="px-3 py-2" style={{ borderTop: "1px solid rgba(132,116,190,0.08)" }}>
              <CopyBtn label="Copy All" copied={copied === "refs-all"} onClick={() => copyText(references.join("\n"), "refs-all")} color="#6a6385" />
            </div>
          </div>
        )}

        <p className="text-center mt-8" style={{ color: "#2a3a42", fontSize: "10px", letterSpacing: "1.5px" }}>
          IOC EXTRACTION · THREAT HUNTING ARTIFACTS · HUNTING QUERY GENERATION
        </p>
      </div>
    </div>
  );
}

// ============================================================
//  ThreatGraph — force-directed infrastructure graph on Canvas.
//  Nodes: IOCs + derived infrastructure (serving IPs, passive-DNS
//  IPs, hosted file hashes). Edges: real hunting relationships.
//  Verdict-driven glow, particle-flow edges, hover spotlight,
//  drag, zoom, entrance animation.
// ============================================================
// Error boundary so a graph render error can never black-screen the whole app.
class GraphErrorBoundary extends Component {
  constructor(props) { super(props); this.state = { failed: false }; }
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(err) { console.warn("ThreatGraph error (contained):", err?.message || err); }
  render() {
    if (this.state.failed) {
      return (
        <div className="rounded-xl p-6 text-center" style={{ background: "rgba(15,13,25,0.72)", border: "1px solid rgba(242,84,91,0.3)" }}>
          <p className="text-sm" style={{ color: "#ff9aa0" }}>The graph hit a rendering issue and was paused to protect the page.</p>
          <button onClick={() => this.setState({ failed: false })}
            className="mt-3 rounded-lg px-3 py-1.5 text-xs font-semibold"
            style={{ color: "#160b02", background: "#fca50a", border: "none", cursor: "pointer" }}>
            Reload graph
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

// Human-readable label + swatch color per edge relationship kind — the single
// source of truth for the legend, hover tooltips, and the connected-node panel,
// so all three always agree on what a given line color means.
const EDGE_KIND_META = {
  serves: { label: "Serving IP", color: "#fca50a" },
  resolved: { label: "Resolved (passive DNS)", color: "#e86aa6" },
  resolved_hist: { label: "Resolved (historical passive DNS)", color: "#b77a99" },
  hosts: { label: "Hosts file", color: "#e86aa6" },
  scanned: { label: "Scanned URL", color: "#b9a5ff" },
  contacted: { label: "Contacted", color: "#f08a4b" },
  loads: { label: "Loads resource", color: "#9ad0ff" },
  c2: { label: "C2 communication", color: "#ff9f43" },
  downloaded_from: { label: "Downloaded from", color: "#f6a5d8" },
  hosted_on: { label: "Hosted on", color: "#fca50a" },
  related: { label: "Related sample", color: "#c18cff" },
  dropped: { label: "Execution parent", color: "#cdb8ff" },
  asn: { label: "Shared ASN infrastructure", color: "#b9a5ff" },
  subdomain: { label: "Subdomain", color: "#b9a5ff" },
  nameserver: { label: "Custom nameserver", color: "#d6c8ff" },
  registrant: { label: "Registrant contact", color: "#f0abfc" },
};

// Major CDN/cloud ASNs where "these two IOCs share an ASN" carries no real
// forensic signal — a huge fraction of the internet sits behind Cloudflare,
// AWS, Google, Azure, Akamai, or Fastly, so co-location there is noise, not
// a pivot. Excluded from the shared-ASN grouping edge entirely. Not
// exhaustive — covers the handful that account for most false positives.
const SHARED_INFRA_ASNS = new Set([
  "13335",                    // Cloudflare
  "16509", "14618", "8987",   // Amazon / AWS
  "15169", "396982",          // Google
  "8075", "8068",             // Microsoft / Azure
  "20940", "16625", "34164", "35994", // Akamai
  "54113",                    // Fastly
]);
const SHARED_INFRA_NAME_RE = /cloudflare|amazon|\baws\b|google|microsoft|azure|akamai|fastly/i;
const isSharedInfraAsn = (asnRaw, orgRaw) => {
  const num = asnRaw ? String(asnRaw).match(/\d+/)?.[0] : null;
  if (num && SHARED_INFRA_ASNS.has(num)) return true;
  if (orgRaw && SHARED_INFRA_NAME_RE.test(String(orgRaw))) return true;
  if (asnRaw && SHARED_INFRA_NAME_RE.test(String(asnRaw))) return true;
  return false;
};

// Graph model: primary IOC nodes + every derived pivot node/edge the enrichment
// reveals, with bridge detection (a node reached by 2+ primary IOCs). Pure function —
// used by the on-screen ThreatGraph AND the report's Shared-Pivot graph so the two
// can never disagree about what is shared.
// OSINT consensus for a graph node: how many sources flagged it, out of the
// sources that actually had an opinion on it. VirusTotal is ONE source (its
// ~90 engines are mostly file AV that never score IPs/domains, so their raw
// ratio understates network indicators). A source that has never seen the
// indicator is left out rather than counted as "clean". Flags come from the
// same per-engine rules that decide the verdict, so the two never disagree.
const graphDetectionOf = (d, cat) => {
  if (!d) return null;
  const isHash = ["MD5", "SHA1", "SHA256", "SHA512"].includes(cat);
  const st = d.virustotal?.detectionStats;
  const vtTotal = st ? (st.malicious || 0) + (st.suspicious || 0) + (st.harmless || 0) + (st.undetected || 0) : 0;
  const hadOpinion = {
    "VirusTotal": vtTotal > 0,
    "ThreatFox": !!d.threatfox,
    "URLhaus": !!d.urlhaus,
    "MalwareBazaar": !!d.malwarebazaar,
    "Kaspersky": d.kaspersky?.zone === "red" || d.kaspersky?.zone === "yellow" || (isHash && d.kaspersky?.zone === "green"),
    "OTX": (d.otx?.pulses || 0) > 0 || !!d.otx?.validation || d.otx?.whitelisted === true,
    "AbuseIPDB": (d.abuseipdb?.reports || 0) > 0 || (d.abuseipdb?.score || 0) > 0 || !!d.abuseipdb?.isWhitelisted,
    "SANS ISC": !!d.sansIsc,
    "Tri.age": !!d.triage,
    "Hybrid Analysis": !!d.hybridAnalysis,
    "urlscan.io": !!d.urlscan?.isPrimaryTarget,
    "PhishTank": !!d.phishtank,
    "CIRCL": !!d.circl,
    "CrowdStrike Falcon ML": !!d.crowdstrike,
    "Validin": !!d.validin,
    "Spamhaus DROP": !!d.spamhaus,
  };
  const responded = new Set(Object.keys(hadOpinion).filter((k) => hadOpinion[k]));
  const flagged = new Set();
  deriveVerdictSignals(d, cat).forEach((x) => {
    if (!(x.engine in hadOpinion)) return; // context signals (Registry, EPSS…) aren't sources
    responded.add(x.engine);
    if (x.polarity !== "clean") flagged.add(x.engine);
  });
  if (!responded.size) return null;
  const vt = vtTotal > 0 ? `${(st.malicious || 0) + (st.suspicious || 0)}/${vtTotal}` : null;
  const label = (e) => (e === "VirusTotal" && vt ? `VirusTotal (${vt})` : e);
  return {
    f: flagged.size, t: responded.size,
    flagged: [...flagged].map(label),
    clean: [...responded].filter((e) => !flagged.has(e)).map(label),
  };
};

const buildGraphModel = (iocData, enrichCache) => {
  if (!iocData) return { nodes: [], edges: [], stats: { nodes: 0, edges: 0, derived: 0 } };
  const nodes = new Map(); // id -> node
  const edges = [];
  const norm = (v) => String(v).toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");

  const verdictOf = (cat, val) => enrichCache[`${cat}::${val}`]?.data?._verdict || null;
  const addNode = (id, label, cat, derived, verdict) => {
    const key = norm(id);
    if (nodes.has(key)) {
      // Upgrade a derived node to a real one if it also appears as an IOC
      if (!derived) { const n = nodes.get(key); n.derived = false; if (verdict) n.verdict = verdict; }
      return nodes.get(key);
    }
    const n = {
      id: key, label: label || id, cat, derived: !!derived,
      verdict: verdict || null,
      x: (Math.random() - 0.5) * 200, y: (Math.random() - 0.5) * 200,
      vx: 0, vy: 0,
      r: derived ? 7 : 11,
    };
    nodes.set(key, n);
    return n;
  };
  const addEdge = (aId, bId, kind, color) => {
    const a = norm(aId), b = norm(bId);
    if (a === b || !nodes.has(a) || !nodes.has(b)) return;
    edges.push({ a, b, kind, color: color || "rgba(132,116,190,0.35)" });
  };

  // Categories that don't represent network/file infrastructure and add no
  // value as graph nodes (MITRE techniques, CVEs, YARA rules, etc.).
  const GRAPH_SKIP_CATS = new Set(["MITRE_ATTACK", "CVE", "YARA"]);

  // 1. Primary IOC nodes
  Object.entries(iocData).forEach(([cat, arr]) => {
    if (!Array.isArray(arr)) return;
    if (GRAPH_SKIP_CATS.has(cat)) return;
    arr.forEach((val) => {
      const n = addNode(val, val, cat, false, verdictOf(cat, val));
      const det = graphDetectionOf(enrichCache[`${cat}::${val}`]?.data, cat);
      if (det) n.det = det;
    });
  });

  // 2. Derived nodes + edges from enrichment
  Object.entries(iocData).forEach(([cat, arr]) => {
    if (GRAPH_SKIP_CATS.has(cat)) return;
    if (!Array.isArray(arr)) return;
    arr.forEach((val) => {
      const d = enrichCache[`${cat}::${val}`]?.data;
      if (!d) return;
      const srcId = norm(val);

      // Serving IP (strong: same box)
      if (d.urlscan?.servingIP && norm(d.urlscan.servingIP) !== srcId) {
        const ipNode = addNode(d.urlscan.servingIP, d.urlscan.servingIP, ipCat(d.urlscan.servingIP), true, null);
        if (d.urlscan.servingASNName) ipNode.asn = d.urlscan.servingASNName;
        addEdge(val, d.urlscan.servingIP, "serves", "rgba(252,165,10,0.5)");
      }

      // Passive DNS (OTX + VirusTotal). Current resolutions draw as normal
      // "resolved" edges. For IPs, the most recent historical hostnames are drawn
      // too, as faint "resolved_hist" edges that never count toward shared pivots:
      // an IP reassigned on shared hosting must not falsely bridge two indicators.
      // Domain -> historical IP stays card-only (same false-bridge risk, more noise).
      let histShown = 0;
      (d.otxPDNS?.records || []).forEach((r) => {
        if (!r.current && (cat === "DOMAIN" || histShown >= 12)) return;
        const target = cat === "DOMAIN" ? r.address : r.hostname;
        if (!target) return;
        const tcat = cat === "DOMAIN" ? ipCat(target) : "DOMAIN";
        addNode(target, target, tcat, true, null);
        if (r.current) addEdge(val, target, "resolved", "rgba(232,106,166,0.4)");
        else { histShown += 1; addEdge(val, target, "resolved_hist", "rgba(232,106,166,0.18)"); }
      });

      // Hosted files (strong: same payload)
      (d.urlscan?.files || []).forEach((f) => {
        if (f.sha256) {
          addNode(f.sha256, f.filename ? `${f.filename}` : f.sha256.slice(0, 12) + "…", "SHA256", true, null);
          addEdge(val, f.sha256, "hosts", "rgba(232,106,166,0.45)");
        }
      });

      // Scanned URLs on this host
      (d.urlscan?.scannedUrls || []).forEach((su) => {
        const u = typeof su === "string" ? su : su.url;
        if (!u) return;
        const un = norm(u);
        if (un === srcId) return;
        const ucat = un.includes("/") ? "URL" : "DOMAIN";
        addNode(u, u, ucat, true, null);
        addEdge(val, u, "scanned", "rgba(185,165,255,0.3)");
      });

      // Contacted IPs (urlscan result detail — infra the page talked to)
      (d.urlscan?.contactedIPs || []).forEach((ip) => {
        if (norm(ip) === srcId) return;
        const n = addNode(ip, ip, ipCat(ip), true, null);
        if (n) n.contacted = true;
        addEdge(val, ip, "contacted", "rgba(240,138,75,0.4)");
      });

      // Contacted domains (CDN/analytics already filtered upstream)
      (d.urlscan?.contactedDomains || []).forEach((dom) => {
        if (norm(dom) === srcId) return;
        const n = addNode(dom, dom, "DOMAIN", true, null);
        if (n) n.contacted = true;
        addEdge(val, dom, "contacted", "rgba(240,138,75,0.4)");
      });

      // Loaded-resource hashes (scripts/payloads pulled during the scan)
      (d.urlscan?.resourceHashes || []).forEach((h) => {
        if (!h || typeof h !== "string" || h.length < 32) return;
        addNode(h, h.slice(0, 12) + "…", "SHA256", true, null);
        addEdge(val, h, "loads", "rgba(154,208,255,0.35)");
      });

      // Tri.age C2 URLs — extracted from behavioral analysis of this hash.
      // These are the command-and-control endpoints the malware phoned home to.
      // High-value derived nodes: domain:evil.com, ip:1.2.3.4, or bare URLs.
      (d.triage?.c2Urls || []).forEach((c2) => {
        if (!c2) return;
        const raw = String(c2);
        if (raw.startsWith("domain:")) {
          const dom = raw.slice(7).toLowerCase();
          if (!dom) return;
          const n = addNode(dom, dom, "DOMAIN", true, "Malicious");
          if (n) n.c2 = true;
          addEdge(val, dom, "c2", "rgba(255,159,67,0.65)");
        } else if (raw.startsWith("ip:")) {
          const ip = raw.slice(3);
          if (!ip) return;
          const n = addNode(ip, ip, ipCat(ip), true, "Malicious");
          if (n) n.c2 = true;
          addEdge(val, ip, "c2", "rgba(255,159,67,0.65)");
        } else {
          // Bare URL
          try {
            const u = new URL(raw.includes("://") ? raw : "https://" + raw);
            const n = addNode(raw, u.hostname, "URL", true, "Malicious");
            if (n) n.c2 = true;
            addEdge(val, raw, "c2", "rgba(255,159,67,0.65)");
          } catch { /* skip malformed */ }
        }
      });

      // Hybrid Analysis behavioral pivots — sandbox-observed infrastructure.
      // submit_context is high-value: the URL the sample was downloaded from
      // (creates the download-chain: URL → SHA256, and if the URL's IP is
      // already an IOC, the shared-pivot logic auto-bridges IP → URL → SHA256).
      // hosts / domains / compromised_hosts = contacted infra during detonation.
      (d.hybridAnalysis?.submitContext || []).forEach((sc) => {
        if (!sc || typeof sc !== "string") return;
        try {
          const u = new URL(sc.includes("://") ? sc : "http://" + sc);
          const host = u.hostname;
          // URL node (SHA256 → URL — the URL that dropped/served this sample)
          addNode(sc, sc, "URL", true, "Malicious");
          addEdge(val, sc, "downloaded_from", "rgba(246,165,216,0.55)");
          // Auto-derive host node (URL → IP/DOMAIN) so it can bridge with other IOCs.
          // Classify by whether hostname is IPv4 or a domain.
          const isIP = isIPv4(host) || host.includes(":");
          const hostCat = isIP ? ipCat(host) : "DOMAIN";
          if (norm(host) !== norm(sc)) {
            addNode(host, host, hostCat, true, null);
            addEdge(sc, host, "hosted_on", "rgba(252,165,10,0.4)");
          }
        } catch { /* skip malformed */ }
      });
      // HA contacted hosts (IPs the sample talked to during detonation)
      (d.hybridAnalysis?.hosts || []).forEach((ip) => {
        if (!ip || typeof ip !== "string") return;
        if (norm(ip) === srcId) return;
        const n = addNode(ip, ip, ipCat(ip), true, null);
        if (n) n.contacted = true;
        addEdge(val, ip, "contacted", "rgba(240,138,75,0.4)");
      });
      // HA contacted domains (domains resolved during detonation)
      (d.hybridAnalysis?.domains || []).forEach((dom) => {
        if (!dom || typeof dom !== "string") return;
        if (norm(dom) === srcId) return;
        const n = addNode(dom, dom, "DOMAIN", true, null);
        if (n) n.contacted = true;
        addEdge(val, dom, "contacted", "rgba(240,138,75,0.4)");
      });
      // HA compromised hosts — C2/attacker-controlled infra confirmed by HA
      (d.hybridAnalysis?.compromised || []).forEach((host) => {
        if (!host || typeof host !== "string") return;
        if (norm(host) === srcId) return;
        const isIP = isIPv4(host) || host.includes(":");
        const hcat = isIP ? ipCat(host) : "DOMAIN";
        const n = addNode(host, host, hcat, true, "Malicious");
        if (n) n.c2 = true;
        addEdge(val, host, "c2", "rgba(255,159,67,0.65)");
      });
      // HA related SHA256s from imp_hash/ssdeep/authentihash/domain/ip pivots
      // — samples that share code lineage or infrastructure with this IOC.
      (d.hybridAnalysis?.relatedSHA256s || []).forEach((rh) => {
        if (!rh || typeof rh !== "string") return;
        if (norm(rh) === srcId) return;
        addNode(rh, rh.slice(0, 12) + "…", "SHA256", true, null);
        addEdge(val, rh, "related", "rgba(193,140,255,0.35)");
      });
      // VirusTotal execution parents — files that, when run, produced/dropped
      // this sample. Directional lineage edge (parent → child), distinct from
      // the network-contact edges above.
      (d.virustotal?.executionParents || []).forEach((sha) => {
        if (!sha || typeof sha !== "string") return;
        if (norm(sha) === srcId) return;
        addNode(sha, sha.slice(0, 12) + "…", "SHA256", true, null);
        addEdge(sha, val, "dropped", "rgba(205,184,255,0.45)");
      });
      // VirusTotal contacted domains/IPs — sandbox-observed infrastructure.
      (d.virustotal?.contactedDomains || []).forEach((dom) => {
        if (!dom || typeof dom !== "string") return;
        if (norm(dom) === srcId) return;
        const n = addNode(dom, dom, "DOMAIN", true, null);
        if (n) n.contacted = true;
        addEdge(val, dom, "contacted", "rgba(240,138,75,0.4)");
      });
      (d.virustotal?.contactedIPs || []).forEach((ip) => {
        if (!ip || typeof ip !== "string") return;
        if (norm(ip) === srcId) return;
        const n = addNode(ip, ip, ipCat(ip), true, null);
        if (n) n.contacted = true;
        addEdge(val, ip, "contacted", "rgba(240,138,75,0.4)");
      });
      // VirusTotal Domain lookups — files served BY this domain (hosts, same
      // direction as urlscan's served-files edge above) vs files that merely
      // talked TO this domain over the network (contacted, file→domain since
      // the file is the one initiating contact) — distinct relationships.
      // linkedFiles carries the real filename + detection score for these hashes, so the
      // node reads "invoice.exe" (and is coloured by verdict) instead of a bare 12-char prefix.
      const vtLinked = [...(d.virustotal?.linkedFiles?.communicating?.items || []), ...(d.virustotal?.linkedFiles?.downloaded?.items || [])];
      const vtNode = (sha) => {
        const f = vtLinked.find((x) => x.sha256 === String(sha).toLowerCase());
        return { label: f?.name || sha.slice(0, 12) + "…", verdict: f && f.malicious >= 5 ? "Malicious" : null };
      };
      (d.virustotal?.downloadedFiles || []).forEach((sha) => {
        if (!sha || typeof sha !== "string") return;
        if (norm(sha) === srcId) return;
        const vn = vtNode(sha);
        addNode(sha, vn.label, "SHA256", true, vn.verdict);
        addEdge(val, sha, "hosts", "rgba(232,106,166,0.45)");
      });
      (d.virustotal?.communicatingFiles || []).forEach((sha) => {
        if (!sha || typeof sha !== "string") return;
        if (norm(sha) === srcId) return;
        const vn = vtNode(sha);
        addNode(sha, vn.label, "SHA256", true, vn.verdict);
        addEdge(sha, val, "contacted", "rgba(240,138,75,0.4)");
      });
      (d.virustotal?.subdomains || []).forEach((sub) => {
        if (!sub || typeof sub !== "string") return;
        if (norm(sub) === srcId) return;
        addNode(sub, sub, "DOMAIN", true, null);
        addEdge(val, sub, "subdomain", "rgba(185,165,255,0.35)");
      });
      // Registration pivots are NEVER auto-added as graph nodes — the analyst decides, via the
      // "+ Add as IOC" button in the Registration section. Once a custom nameserver or a registrant
      // email IS an IOC (so its node exists), link it to the domain it belongs to. addEdge()
      // ignores edges to nodes that aren't in the graph, so nothing appears until the analyst adds it.
      const dcn = d.domainContacts;
      if (dcn && (cat === "DOMAIN" || cat === "URL")) {
        const regDom = dcn.domain || registrableDomain(String(val).replace(/^https?:\/\//i, "").split("/")[0]);
        const iocDoms = new Set((iocData.DOMAIN || []).map((x) => registrableDomain(String(x).toLowerCase())));
        (dcn.nameservers || []).forEach((ns) => {
          const h = cleanNs(ns);
          if (!h || norm(h) === srcId) return;
          if (!nsPivotInfo(h, regDom, iocDoms).pivot) return;
          addEdge(val, h, "nameserver", "rgba(214,200,255,0.55)");
        });
        (dcn.contacts || []).forEach((c) => {
          if (!c || c.role === "abuse" || !c.email) return;
          addEdge(val, String(c.email).toLowerCase(), "registrant", "rgba(240,171,252,0.55)");
        });
      }
    });
  });

  // 3. Shared-ASN grouping edges (faint — infrastructure signal). Skips
  // major CDN/cloud ASNs (see SHARED_INFRA_ASNS) — co-location there is
  // never a meaningful pivot, only smaller/specific hosting ASNs are.
  const asnGroups = {};
  nodes.forEach((n) => {
    const d = enrichCache[`${n.cat}::${n.id}`]?.data;
    const asn = d?.whoisASN?.asn || d?.urlscan?.servingASN || n.asn;
    const org = d?.whoisASN?.asnOrg || d?.urlscan?.servingASNName || n.asn;
    if (asn && !isSharedInfraAsn(asn, org)) { (asnGroups[asn] = asnGroups[asn] || []).push(n.id); }
  });
  Object.values(asnGroups).forEach((ids) => {
    if (ids.length < 2 || ids.length > 8) return; // skip singletons and huge shared hosts
    for (let i = 0; i < ids.length - 1; i++) addEdge(ids[i], ids[i + 1], "asn", "rgba(185,165,255,0.18)");
  });

  const nodeArr = Array.from(nodes.values());

  // Mark "bridge" nodes: infrastructure shared between 2+ distinct primary
  // IOCs (e.g. an IP that both abc.com and xyz.com resolve to). These are the
  // most valuable pivots in a graph, so we flag them for standout coloring.
  const primaryNeighbors = {}; // nodeId -> Set of primary IOC ids connected to it
  const primaryIds = new Set(nodeArr.filter((n) => !n.derived).map((n) => n.id));
  edges.forEach((e) => {
    if (e.kind === "asn" || e.kind === "resolved_hist") return; // ASN grouping / historical pDNS don't count as pivots
    const aPrim = primaryIds.has(e.a), bPrim = primaryIds.has(e.b);
    if (aPrim && !bPrim) { (primaryNeighbors[e.b] = primaryNeighbors[e.b] || new Set()).add(e.a); }
    if (bPrim && !aPrim) { (primaryNeighbors[e.a] = primaryNeighbors[e.a] || new Set()).add(e.b); }
    // primary-to-primary direct link also makes both bridges
    if (aPrim && bPrim) {
      (primaryNeighbors[e.a] = primaryNeighbors[e.a] || new Set()).add(e.b);
      (primaryNeighbors[e.b] = primaryNeighbors[e.b] || new Set()).add(e.a);
    }
  });
  nodeArr.forEach((n) => {
    n.bridge = (primaryNeighbors[n.id]?.size || 0) >= 2;
  });
  // Flag edges touching a bridge node so they can be drawn to stand out.
  edges.forEach((e) => {
    const aB = nodeArr.find((n) => n.id === e.a)?.bridge;
    const bB = nodeArr.find((n) => n.id === e.b)?.bridge;
    e.toBridge = !!(aB || bB) && e.kind !== "asn" && e.kind !== "resolved_hist";
  });

  const bridgeCount = nodeArr.filter((n) => n.bridge).length;
  // Orphans: nodes with no real (non-asn) connections — islands.
  const connected = new Set();
  edges.forEach((e) => { if (e.kind !== "asn") { connected.add(e.a); connected.add(e.b); } });
  nodeArr.forEach((n) => { n.orphan = !connected.has(n.id); });

  // Degree (real, non-asn connections) — hub infrastructure should read as
  // more important at a glance, before a single edge is traced by eye.
  const degreeMap = {};
  edges.forEach((e) => {
    if (e.kind === "asn") return;
    degreeMap[e.a] = (degreeMap[e.a] || 0) + 1;
    degreeMap[e.b] = (degreeMap[e.b] || 0) + 1;
  });
  nodeArr.forEach((n) => {
    n.degree = degreeMap[n.id] || 0;
    n.r = (n.derived ? 7 : 11) + Math.min(n.degree * 0.6, 6); // capped bonus, hubs still read but never dominate
  });

  // Execution-chain (dropper → payload) and C2 links — the two most
  // narratively significant relationship kinds, called out explicitly for
  // the auto-summary headline and the kill-chain edge styling.
  const dropperEdges = edges.filter((e) => e.kind === "dropped");
  const c2Edges = edges.filter((e) => e.kind === "c2");
  const nodeById = new Map(nodeArr.map((n) => [n.id, n]));

  // Which relationship kinds actually appear in this graph — drives the
  // legend, so it only ever lists kinds a user can actually see right now.
  const edgeKindsPresent = [...new Set(edges.filter((e) => e.kind !== "asn").map((e) => e.kind))];

  // Per-type counts for the slicer (only categories actually present).
  const typeCountMap = {};
  nodeArr.forEach((n) => { typeCountMap[n.cat] = (typeCountMap[n.cat] || 0) + 1; });
  const typeCounts = Object.entries(typeCountMap).sort((a, b) => b[1] - a[1]);
  return {
    nodes: nodeArr, edges, typeCounts, edgeKindsPresent,
    dropperChains: dropperEdges.map((e) => ({ parent: nodeById.get(e.a)?.label || e.a, child: nodeById.get(e.b)?.label || e.b })),
    c2Links: c2Edges.map((e) => ({ from: nodeById.get(e.a)?.label || e.a, to: nodeById.get(e.b)?.label || e.b })),
    stats: { nodes: nodeArr.length, edges: edges.length, derived: nodeArr.filter((n) => n.derived).length, bridges: bridgeCount, orphans: nodeArr.filter((n) => n.orphan).length },
  };
};

function ThreatGraph({ iocData, enrichCache, colorFor, enrichIOC, copyText, addPivotIOC, isPivotAdded, removeIoc, anyEnriched, hashCollapseAnims = [] }) {
  const canvasRef = useRef(null);
  const wrapRef = useRef(null);
  const stateRef = useRef({ nodes: [], edges: [], t: 0 });
  const camRef = useRef({ x: 0, y: 0, zoom: 1, dragNode: null, panning: false, lastX: 0, lastY: 0, hover: null });
  const [dims, setDims] = useState({ w: 900, h: 600 });
  const [hoverInfo, setHoverInfo] = useState(null);
  const [hoverEdgeInfo, setHoverEdgeInfo] = useState(null);
  const [selected, setSelected] = useState(null);       // node for the floating action panel
  const [fullscreen, setFullscreen] = useState(false);
  const [hiddenCats, setHiddenCats] = useState({});     // { CAT: true } to hide a type
  const [hiddenVerdicts, setHiddenVerdicts] = useState({}); // { Malicious: true } to hide
  const [hideDerived, setHideDerived] = useState(false);
  const [hideOrphans, setHideOrphans] = useState(false);
  const [isolateMalicious, setIsolateMalicious] = useState(false);
  const [isolateSharedPivots, setIsolateSharedPivots] = useState(false);
  const [showSearch, setShowSearch] = useState(false);
  const [showLegend, setShowLegend] = useState(false);
  // Height of the auto-narrated headline strip, so the overlays pinned to the
  // top of the graph sit below it instead of covering it.
  const [headH, setHeadH] = useState(0);
  const [headEl, setHeadEl] = useState(null);
  useEffect(() => {
    if (!headEl) { setHeadH(0); return; }
    const ro = new ResizeObserver(() => setHeadH(headEl.offsetHeight));
    ro.observe(headEl);
    return () => ro.disconnect();
  }, [headEl]);
  const [searchQuery, setSearchQuery] = useState("");
  const [nodeActionState, setNodeActionState] = useState({}); // { nodeId: "enriching"|"added" }
  const [copiedNodeId, setCopiedNodeId] = useState(null);
  const [hiddenNodes, setHiddenNodes] = useState(new Set()); // manually hidden from graph
  const [searchMatches, setSearchMatches] = useState([]);
  const [searchMatchIdx, setSearchMatchIdx] = useState(0);

  // ---- Build the graph model from IOCs + enrichment ----
  const model = useMemo(() => buildGraphModel(iocData, enrichCache), [iocData, enrichCache]);

  // Seed physics state when model changes. Preserve positions of nodes that
  // already exist (incremental layout) so the graph doesn't re-explode on every
  // enrichment; only brand-new nodes spawn fresh near their parent.
  const prevPosRef = useRef(new Map()); // id -> {x,y,vx,vy}
  const animsRef = useRef([]); // always-fresh ref to hashCollapseAnims
  animsRef.current = hashCollapseAnims;
  useEffect(() => {
    const prev = prevPosRef.current;
    const edgesByNode = {};
    model.edges.forEach((e) => {
      if (e.kind === "asn") return;
      (edgesByNode[e.a] = edgesByNode[e.a] || []).push(e.b);
      (edgesByNode[e.b] = edgesByNode[e.b] || []).push(e.a);
    });
    let newCount = 0;
    model.nodes.forEach((n) => {
      const p = prev.get(n.id);
      if (p) {
        // Existing node — keep its settled position and velocity.
        n.x = p.x; n.y = p.y; n.vx = p.vx * 0.3; n.vy = p.vy * 0.3;
        n._ox = p.ox; n._oy = p.oy;
        n.isNew = false;
      } else {
        // New node — spawn near a connected parent that already has a position,
        // so it visibly "flies out" from where it belongs rather than the center.
        const parents = (edgesByNode[n.id] || []).map((pid) => prev.get(pid)).filter(Boolean);
        if (parents.length) {
          const par = parents[0];
          const ang = Math.random() * Math.PI * 2;
          n.x = par.x + Math.cos(ang) * 30; n.y = par.y + Math.sin(ang) * 30;
        } else {
          // Unconnected new node — spawn out toward the periphery so it drifts
          // away rather than crowding the center.
          const ang = Math.random() * Math.PI * 2;
          const R = 360 + Math.random() * 160;
          n.x = Math.cos(ang) * R; n.y = Math.sin(ang) * R;
        }
        n.vx = 0; n.vy = 0; n.isNew = true; n.spawnT = 0;
        newCount++;
      }
    });
    stateRef.current.nodes = model.nodes;
    stateRef.current.edges = model.edges;
    // Only fully re-heat the sim on the very first layout; subsequent enrichments
    // keep it "warm" (low energy) so settled clusters stay calm while new nodes weave in.
    const firstLayout = prev.size === 0;
    stateRef.current.t = firstLayout ? 0 : 480; // 480 = past the hot phase, gentle settle
    stateRef.current.warmKick = newCount > 0 ? 240 : 0; // 4s of extra energy for new nodes

    // Re-point selection/hover to the fresh node object, or clear if it's gone.
    // (A stale `selected` referencing a removed node is what black-screened the app.)
    setSelected((sel) => (sel ? (model.nodes.find((n) => n.id === sel.id) || null) : null));

    if (firstLayout) { camRef.current.x = 0; camRef.current.y = 0; camRef.current.zoom = 1; }
  }, [model]);

  // Keep the position cache updated each frame via a light effect that snapshots
  // on unmount of each model; simpler: snapshot inside the render loop (below).

  // Node visibility per slicer filters. Stored in a ref the render loop reads,
  // plus a state bump to trigger redraws when toggles change.
  const visibleRef = useRef(new Set());
  const [visTick, setVisTick] = useState(0);
  useEffect(() => {
    const malSet = new Set();
    if (isolateMalicious) {
      model.nodes.forEach((n) => { if (n.verdict === "Malicious") malSet.add(n.id); });
      model.edges.forEach((e) => {
        if (malSet.has(e.a)) malSet.add(e.b);
        if (malSet.has(e.b)) malSet.add(e.a);
      });
    }
    // Shared-pivot isolation: keep only bridge nodes + their direct neighbors.
    const pivotSet = new Set();
    if (isolateSharedPivots) {
      model.nodes.forEach((n) => { if (n.bridge) pivotSet.add(n.id); });
      model.edges.forEach((e) => {
        if (e.kind === "asn") return;
        if (pivotSet.has(e.a)) pivotSet.add(e.b);
        if (pivotSet.has(e.b)) pivotSet.add(e.a);
      });
    }

    // Cascade-hide: when a node is manually hidden, also hide derived nodes
    // that only connect to it (orphaned by the hide). Shared nodes stay visible.
    const cascadeHidden = new Set(hiddenNodes);
    if (hiddenNodes.size > 0) {
      model.nodes.forEach((n) => {
        if (!n.derived || cascadeHidden.has(n.id)) return;
        const neighbors = model.edges.filter(e => e.kind !== "asn" && (e.a === n.id || e.b === n.id))
          .map(e => e.a === n.id ? e.b : e.a);
        const allHidden = neighbors.length > 0 && neighbors.every(nb => cascadeHidden.has(nb));
        if (allHidden) cascadeHidden.add(n.id);
      });
    }

    const vis = new Set();
    model.nodes.forEach((n) => {
      if (cascadeHidden.has(n.id)) return;
      if (hiddenCats[n.cat]) return;
      if (n.verdict && hiddenVerdicts[n.verdict]) return;
      if (hideDerived && n.derived) return;
      if (hideOrphans && n.orphan) return;
      if (isolateMalicious && !malSet.has(n.id)) return;
      if (isolateSharedPivots && !pivotSet.has(n.id)) return;
      vis.add(n.id);
    });
    visibleRef.current = vis;
    setVisTick((t) => t + 1);
  }, [model, hiddenCats, hiddenVerdicts, hideDerived, hideOrphans, isolateMalicious, isolateSharedPivots, hiddenNodes]);

  // Resize observer
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      const r = el.getBoundingClientRect();
      if (fullscreen) {
        setDims({ w: window.innerWidth, h: window.innerHeight });
      } else {
        // Teaser height before any enrichment (just a taste of the constellation);
        // blooms to full height once enrichment data exists.
        const fullH = Math.max(370, Math.min(634, r.width * 0.545)); // 12% less than original
        const h = anyEnriched ? fullH : 168; // teaser also 12% less (190 * 0.88)
        setDims({ w: Math.max(320, r.width), h });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [fullscreen, anyEnriched]);

  // Non-passive wheel listener — React's onWheel is passive and can't preventDefault,
  // so the page scrolls while zooming. Attach natively to trap it inside the canvas.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const CORE_MAX_W = 1280; // matches the app's max-w-7xl content width
    const onWheelNative = (e) => {
      if (!fullscreen) {
        const rect = canvas.getBoundingClientRect();
        const margin = Math.max(0, (rect.width - CORE_MAX_W) / 2);
        const localX = e.clientX - rect.left;
        if (localX < margin || localX > rect.width - margin) return; // edge strip: let the page scroll
      }
      e.preventDefault();
      e.stopPropagation();
      const cam = camRef.current;
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      cam.zoom = Math.max(0.3, Math.min(3.5, cam.zoom * factor));
    };
    canvas.addEventListener("wheel", onWheelNative, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheelNative);
  }, [fullscreen]);

  // Touch: pinch-to-zoom and one-finger pan (mobile). Native non-passive so the
  // page doesn't scroll/zoom while interacting with the graph.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    let lastDist = null;
    let lastTouchX = null, lastTouchY = null;
    const dist = (t) => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
    const onTouchStart = (e) => {
      if (e.touches.length === 2) { lastDist = dist(e.touches); e.preventDefault(); }
      else if (e.touches.length === 1) { lastTouchX = e.touches[0].clientX; lastTouchY = e.touches[0].clientY; }
    };
    const onTouchMove = (e) => {
      const cam = camRef.current;
      if (e.touches.length === 2) {
        e.preventDefault();
        const d = dist(e.touches);
        if (lastDist != null) {
          const factor = d / lastDist;
          cam.zoom = Math.max(0.3, Math.min(3.5, cam.zoom * factor));
        }
        lastDist = d;
      } else if (e.touches.length === 1 && lastTouchX != null) {
        e.preventDefault();
        const dx = e.touches[0].clientX - lastTouchX, dy = e.touches[0].clientY - lastTouchY;
        cam.x += dx / cam.zoom; cam.y += dy / cam.zoom;
        lastTouchX = e.touches[0].clientX; lastTouchY = e.touches[0].clientY;
      }
    };
    const onTouchEnd = (e) => { if (e.touches.length < 2) lastDist = null; if (e.touches.length === 0) { lastTouchX = null; lastTouchY = null; } };
    canvas.addEventListener("touchstart", onTouchStart, { passive: false });
    canvas.addEventListener("touchmove", onTouchMove, { passive: false });
    canvas.addEventListener("touchend", onTouchEnd, { passive: false });
    return () => {
      canvas.removeEventListener("touchstart", onTouchStart);
      canvas.removeEventListener("touchmove", onTouchMove);
      canvas.removeEventListener("touchend", onTouchEnd);
    };
  }, []);

  // Fullscreen: resize canvas to viewport, lock body scroll, ESC to exit.
  // Capture scroll position before locking so we can restore it on exit —
  // position:fixed + overflow:hidden otherwise jumps the page to the top.
  useEffect(() => {
    if (fullscreen) {
      const savedScrollY = window.scrollY || window.pageYOffset || 0;
      setDims({ w: window.innerWidth, h: window.innerHeight });
      const prevOverflow = document.body.style.overflow;
      document.body.style.overflow = "hidden";
      const onKey = (e) => { if (e.key === "Escape") setFullscreen(false); };
      const onResize = () => setDims({ w: window.innerWidth, h: window.innerHeight });
      window.addEventListener("keydown", onKey);
      window.addEventListener("resize", onResize);
      return () => {
        document.body.style.overflow = prevOverflow;
        window.removeEventListener("keydown", onKey);
        window.removeEventListener("resize", onResize);
        // Restore scroll to where the user was before entering fullscreen.
        window.scrollTo(0, savedScrollY);
      };
    }
  }, [fullscreen]);

  // ---- Physics + render loop ----
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: true });
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = dims.w * dpr;
    canvas.height = dims.h * dpr;
    // Keep canvas on GPU compositing layer to prevent texture eviction
    // when user scrolls away — the main cause of black patches on scroll-back.
    canvas.style.willChange = "transform";
    ctx.scale(dpr, dpr);
    let raf;
    // Force a redraw when the page becomes visible again after being
    // backgrounded/scrolled off — prevents stale GPU texture showing as black.
    const onVisible = () => {
      if (document.visibilityState === "visible") {
        cancelAnimationFrame(raf);
        raf = requestAnimationFrame(step);
      }
    };
    document.addEventListener("visibilitychange", onVisible);

    const catColor = (n) => colorFor(n.cat);
    const verdictColor = (v) => v === "Malicious" ? "#f2545b" : v === "Suspicious" ? "#f5b53a" : v === "Whitelisted" ? "#3ee0a1" : null;

    const reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const hexA = (h, al) => { const v = parseInt(String(h || "").replace("#", "").slice(0, 6), 16); return isNaN(v) ? `rgba(185,165,255,${al})` : `rgba(${(v >> 16) & 255},${(v >> 8) & 255},${v & 255},${al})`; };
    const step = () => {
      const S = stateRef.current;
      const cam = camRef.current;
      S.t += 1;
      // Wall-clock seconds for decorative motion (orbit, sonar, flow dots), so the
      // speed is identical on 60 Hz and 120/144 Hz screens. Physics stays per-frame.
      const clock = performance.now() / 1000;
      const N = S.nodes, E = S.edges;
      const cx = dims.w / 2, cy = dims.h / 2;

      // Force simulation. Runs hot on first layout, then stays "warm" — a low
      // baseline of motion so new nodes can weave in without re-exploding the
      // settled graph. warmKick gives brief extra energy right after new nodes arrive.
      if (S.warmKick > 0) S.warmKick -= 1;
      // Physics always runs at some level — never fully stops. This gives:
      // - Pre-enrichment: gentle random drift so the constellation feels alive.
      // - Post-enrichment: slow ambient motion even after nodes settle, for a
      //   cool living-graph feel. Settled nodes use very heavy damping (0.97)
      //   so they barely move, but they're always gently breathing.
      const hot = S.t < 600 || cam.dragNode || S.warmKick > 0;
      // Repulsion runs only during hot phase — it's the main energy injector.
      // In idle mode, settled nodes stay put via heavy damping + tiny drift only.
      if (hot) {
        // Repulsion
        for (let i = 0; i < N.length; i++) {
          const a = N[i];
          for (let j = i + 1; j < N.length; j++) {
            const b = N[j];
            let dx = a.x - b.x, dy = a.y - b.y;
            let dist2 = dx * dx + dy * dy || 0.01;
            const dist = Math.sqrt(dist2);
            const force = 2600 / dist2;
            const fx = (dx / dist) * force, fy = (dy / dist) * force;
            a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
          }
        }
        // Spring along edges — during hot phase for all nodes; in idle, still
        // run for new nodes so they travel all the way to their parent position
        // rather than freezing partway (the "stops before reaching parent" bug).
        if (hot) {
          for (const e of E) {
            const a = N.find((n) => n.id === e.a), b = N.find((n) => n.id === e.b);
            if (!a || !b) continue;
            const dx = b.x - a.x, dy = b.y - a.y;
            const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
            const target = e.kind === "asn" ? 160 : 95;
            const k = (dist - target) * 0.012;
            const fx = (dx / dist) * k, fy = (dy / dist) * k;
            a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
          }
        } else {
          // Idle: only run springs involving at least one new node
          for (const e of E) {
            const a = N.find((n) => n.id === e.a), b = N.find((n) => n.id === e.b);
            if (!a || !b || (!a.isNew && !b.isNew)) continue;
            const dx = b.x - a.x, dy = b.y - a.y;
            const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
            const target = e.kind === "asn" ? 160 : 95;
            const k = (dist - target) * 0.010; // slightly gentler in idle
            const fx = (dx / dist) * k, fy = (dy / dist) * k;
            a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
          }
        }
        // Centering + integrate.
        for (const n of N) {
          if (hot) {
            n.vx += (0 - n.x) * 0.0016;
            n.vy += (0 - n.y) * 0.0016;
          }
          if (cam.dragNode === n) { n.vx = 0; n.vy = 0; continue; }
          // Idle drift: only in settled state, very subtle. Pre-enrichment (no edges)
          // gets more drift so the floating constellation looks alive.
          // Post-enrichment: barely perceptible gentle breathing.
          const noEdges = E.length === 0;
          const settled = S.t > 600 && S.warmKick === 0 && !cam.dragNode;
          if (settled) {
            // Pre-enrichment: larger wander so constellation looks alive.
            // Post-enrichment: nearly imperceptible breathing (cap keeps it calm).
            const driftAmp = noEdges ? 0.05 : 0.0006;
            n.vx += (Math.random() - 0.5) * driftAmp;
            n.vy += (Math.random() - 0.5) * driftAmp;
          }
          // Damping: new nodes ease in; hot phase settles firmly; idle is very
          // heavy so settled nodes barely breathe. Also hard-clamp velocity when
          // first entering idle so hot-phase residual doesn't keep nodes dancing.
          const damp = n.isNew ? 0.88 : (hot ? 0.82 : 0.96);
          n.vx *= damp; n.vy *= damp;
          // In idle with edges (enriched graph), hard-cap velocity so residual
          // hot-phase momentum can't cause "constant dancing". Pre-enrichment
          // (no edges) gets no cap so nodes can wander visibly.
          if (!hot && E.length > 0) {
            const maxIdleV = 0.02;
            const speed = Math.sqrt(n.vx * n.vx + n.vy * n.vy);
            if (speed > maxIdleV) { const s = maxIdleV / speed; n.vx *= s; n.vy *= s; }
          }
          n.vx *= damp; n.vy *= damp;
          n.x += n.vx; n.y += n.vy;
          if (n.isNew) {
            n.spawnT = (n.spawnT || 0) + 1;
            if (n.spawnT > 240) n.isNew = false; // graduate after ~4s, matching warmKick
          }
        }
      }
      // Keep the constellation centred. Idle drift (strong before enrichment, while
      // the teaser floats for a minute or two) is a random walk, and the centering
      // spring only runs in the hot phase, so a small graph could wander into a
      // corner and stay there. Easing every node by the centroid offset translates
      // the whole graph without changing its shape; user panning lives in `cam`,
      // so this never fights it. Paused while a node is being dragged.
      if (!cam.dragNode && N.length) {
        let sx = 0, sy = 0;
        for (const n of N) { sx += n.x; sy += n.y; }
        const mx = sx / N.length, my = sy / N.length;
        if (Math.abs(mx) > 0.5 || Math.abs(my) > 0.5) {
          for (const n of N) { n.x -= mx * 0.04; n.y -= my * 0.04; }
        }
      }
      // Ambient orbit — physics freezes once the layout settles, so every node
      // also traces a slow, smooth loop around its resting point. Derived /
      // contacted satellites swing wider than primaries, so the small nodes keep
      // gently circling their parent instead of locking in place.
      if (!reduceMotion) {
        const tt = clock;
        for (const n of N) {
          if (n._ph == null) {
            let h = 0; for (let i = 0; i < n.id.length; i++) h = (h * 31 + n.id.charCodeAt(i)) >>> 0;
            n._ph = (h % 628) / 100; n._sp = 0.75 + (h % 41) / 80; n._dir = h % 2 ? 1 : -1;
          }
          const A = (n.derived || n.contacted ? 6 : 2.4) * Math.min(1, S.t / 240);
          const ox = Math.cos(tt * 0.45 * n._sp * n._dir + n._ph) * A;
          const oy = Math.sin(tt * 0.45 * n._sp * n._dir + n._ph) * A * 0.75;
          if (cam.dragNode !== n) { n.x += ox - (n._ox || 0); n.y += oy - (n._oy || 0); }
          n._ox = ox; n._oy = oy;
        }
      }
      // Snapshot positions so the next model rebuild can preserve them.
      { const snap = prevPosRef.current; snap.clear(); for (const n of N) snap.set(n.id, { x: n.x, y: n.y, vx: n.vx, vy: n.vy, ox: n._ox, oy: n._oy }); }

      // ---- Draw ----
      ctx.clearRect(0, 0, dims.w, dims.h);
      // Background vignette
      const bg = ctx.createRadialGradient(cx, cy, 40, cx, cy, Math.max(dims.w, dims.h) * 0.7);
      bg.addColorStop(0, "rgba(11,9,20,0)");
      bg.addColorStop(1, "rgba(4,3,8,0.5)");
      ctx.fillStyle = bg; ctx.fillRect(0, 0, dims.w, dims.h);
      // Scope graticule — a faint dot grid that pans and scales with the camera,
      // so dragging the view reads as moving across a signal plane.
      {
        const step = 34 * cam.zoom;
        if (step > 9) {
          const ox = ((cx + cam.x * cam.zoom) % step + step) % step;
          const oy = ((cy + cam.y * cam.zoom) % step + step) % step;
          ctx.fillStyle = "rgba(150,134,210,0.24)";
          for (let gx = ox; gx < dims.w; gx += step) {
            for (let gy = oy; gy < dims.h; gy += step) ctx.fillRect(gx - 0.75, gy - 0.75, 1.5, 1.5);
          }
        }
      }

      const toScreen = (n) => ({ x: cx + (n.x + cam.x) * cam.zoom, y: cy + (n.y + cam.y) * cam.zoom });
      const hoverId = cam.hover;
      const neighbors = new Set();
      if (hoverId) {
        for (const e of E) { if (e.a === hoverId) neighbors.add(e.b); if (e.b === hoverId) neighbors.add(e.a); }
      }

      // Edges (with flow particles)
      const vis = visibleRef.current;
      const anyFilter = vis && vis.size !== N.length;
      const isVis = (id) => !anyFilter || vis.has(id);
      for (const e of E) {
        if (anyFilter && (!vis.has(e.a) || !vis.has(e.b))) continue;
        const a = N.find((n) => n.id === e.a), b = N.find((n) => n.id === e.b);
        if (!a || !b) continue;
        const pa = toScreen(a), pb = toScreen(b);
        const dim = hoverId && !(e.a === hoverId || e.b === hoverId);
        // Bridge edges (touching shared-infrastructure pivot nodes) stand out in gold.
        const edgeColor = e.toBridge ? "rgba(252,211,107,0.75)" : e.color;
        const isDropped = e.kind === "dropped";
        const isHotC2 = e.kind === "c2" && (a.verdict === "Malicious" || b.verdict === "Malicious");
        ctx.strokeStyle = dim ? "rgba(132,116,190,0.06)" : edgeColor;
        ctx.lineWidth = e.kind === "asn" ? 0.6 : (e.toBridge ? 1.8 : (isDropped || isHotC2 ? 2.2 : 1.1));
        ctx.beginPath(); ctx.moveTo(pa.x, pa.y); ctx.lineTo(pb.x, pb.y); ctx.stroke();
        // Directional arrowhead for execution-parent (dropper) edges — this is
        // the one relationship where direction is the whole point (parent
        // produced child), so it's worth showing explicitly, not just by color.
        if (isDropped && !dim) {
          const angle = Math.atan2(pb.y - pa.y, pb.x - pa.x);
          const tipOffset = (b.r || 8) * cam.zoom + 3;
          const tipX = pb.x - Math.cos(angle) * tipOffset, tipY = pb.y - Math.sin(angle) * tipOffset;
          const size = 6;
          ctx.fillStyle = edgeColor;
          ctx.beginPath();
          ctx.moveTo(tipX, tipY);
          ctx.lineTo(tipX - size * Math.cos(angle - Math.PI / 6), tipY - size * Math.sin(angle - Math.PI / 6));
          ctx.lineTo(tipX - size * Math.cos(angle + Math.PI / 6), tipY - size * Math.sin(angle + Math.PI / 6));
          ctx.closePath();
          ctx.fill();
        }
        // Flow particle
        if (!dim && e.kind !== "asn") {
          const prog = ((clock * 0.18) + (e.a.charCodeAt(0) % 10) * 0.1) % 1;
          const px = pa.x + (pb.x - pa.x) * prog, py = pa.y + (pb.y - pa.y) * prog;
          ctx.fillStyle = e.toBridge ? "rgba(252,211,107,0.95)" : e.color.replace(/[\d.]+\)$/, "0.9)");
          ctx.beginPath(); ctx.arc(px, py, e.toBridge ? 2.4 : 1.8, 0, Math.PI * 2); ctx.fill();
        }
      }

      // Nodes
      for (const n of N) {
        if (anyFilter && !vis.has(n.id)) continue;
        const p = toScreen(n);
        const base = catColor(n);
        const vc = verdictColor(n.verdict);
        const isHover = hoverId === n.id;
        const isNeighbor = neighbors.has(n.id);
        const dim = hoverId && !isHover && !isNeighbor;
        // New nodes ease up from 0 → full size for a graceful "pop in".
        const spawnScale = n.isNew ? Math.min(1, 0.3 + (n.spawnT || 0) / 90 * 0.7) : 1;
        const R = n.r * cam.zoom * (isHover ? 1.4 : 1) * spawnScale;

        // ── Radar Blip + Detection Arc ──
        // Dark lens, type-coloured ring, verdict pip in the centre. Red appears
        // only for Malicious: the pip and a slow sonar pulse. The outer arc is
        // the detection share (VirusTotal flagged/total, else our engines).
        const BRIDGE_GOLD = "#fcd36b";
        const preGraph = E.length === 0; // no relationships yet → dim to background texture
        if (!dim && !preGraph && n.verdict === "Malicious" && !reduceMotion) {
          for (let k = 0; k < 2; k++) {
            const f = (clock * 0.45 + k * 0.5 + (n._ph || 0) * 0.1) % 1;
            ctx.strokeStyle = `rgba(242,84,91,${(0.5 * (1 - f)).toFixed(3)})`; ctx.lineWidth = 1.3;
            ctx.beginPath(); ctx.arc(p.x, p.y, R + 7 * cam.zoom + f * R * 2.4, 0, Math.PI * 2); ctx.stroke();
          }
        }
        if (!dim && n.bridge) {
          const gR = R * (2.6 + 0.3 * Math.sin(clock * 4.2));
          const g = ctx.createRadialGradient(p.x, p.y, R * 0.6, p.x, p.y, gR);
          g.addColorStop(0, BRIDGE_GOLD + "66"); g.addColorStop(1, BRIDGE_GOLD + "00");
          ctx.fillStyle = g; ctx.beginPath(); ctx.arc(p.x, p.y, gR, 0, Math.PI * 2); ctx.fill();
        }
        ctx.globalAlpha = dim ? 0.25 : (preGraph ? 0.4 : 1);
        ctx.fillStyle = "#0e0b1a"; ctx.beginPath(); ctx.arc(p.x, p.y, R, 0, Math.PI * 2); ctx.fill();
        const lens = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, R);
        lens.addColorStop(0, hexA(base, 0)); lens.addColorStop(1, hexA(base, isHover ? 0.34 : 0.22));
        ctx.fillStyle = lens; ctx.beginPath(); ctx.arc(p.x, p.y, R, 0, Math.PI * 2); ctx.fill();
        // Ring: bridge = solid gold; contacted = orange dashed; derived = dashed type colour; primary = solid type colour.
        if (n.bridge) { ctx.lineWidth = 2.5; ctx.strokeStyle = BRIDGE_GOLD; }
        else if (n.contacted) { ctx.lineWidth = 1.4; ctx.strokeStyle = "rgba(240,138,75,0.85)"; ctx.setLineDash([3, 2]); }
        else if (n.derived) { ctx.lineWidth = 1.2; ctx.strokeStyle = hexA(base, 0.75); ctx.setLineDash([2.5, 2]); }
        else { ctx.lineWidth = isHover ? 2.6 : 2; ctx.strokeStyle = base; }
        ctx.beginPath(); ctx.arc(p.x, p.y, R, 0, Math.PI * 2); ctx.stroke(); ctx.setLineDash([]);
        // Verdict pip
        const pr = Math.max(2.2, R * 0.36);
        if (vc) { ctx.shadowColor = vc; ctx.shadowBlur = 10; }
        ctx.fillStyle = vc || "#6a6385";
        ctx.beginPath(); ctx.arc(p.x, p.y, pr, 0, Math.PI * 2); ctx.fill(); ctx.shadowBlur = 0;
        // Detection arc + percentage tag at its tip
        let tagLow = false;
        if (n.det && !preGraph) {
          const rr = R + Math.max(3, 4.5 * cam.zoom);
          ctx.lineWidth = 2; ctx.strokeStyle = "rgba(132,116,190,0.22)";
          ctx.beginPath(); ctx.arc(p.x, p.y, rr, 0, Math.PI * 2); ctx.stroke();
          const ratio = n.det.f / n.det.t;
          const clean = ratio === 0 && n.verdict === "Whitelisted";
          if (ratio === 0 && !clean && (cam.zoom > 0.6 || isHover)) {
            // Checked by sources, none flagged it: muted count at the top of the empty track.
            const txt = `0/${n.det.t}`;
            ctx.font = '500 9px "JetBrains Mono", ui-monospace, monospace';
            ctx.textAlign = "center"; ctx.textBaseline = "middle";
            const tw = ctx.measureText(txt).width + 8, tx = p.x, ty = p.y - rr - 9;
            ctx.fillStyle = "rgba(11,9,20,0.92)"; ctx.beginPath();
            if (ctx.roundRect) ctx.roundRect(tx - tw / 2, ty - 7, tw, 14, 7); else ctx.rect(tx - tw / 2, ty - 7, tw, 14);
            ctx.fill(); ctx.strokeStyle = "rgba(132,116,190,0.35)"; ctx.lineWidth = 1; ctx.stroke();
            ctx.fillStyle = "#8b84a6"; ctx.fillText(txt, tx, ty + 0.5); ctx.textBaseline = "alphabetic";
          }
          if (ratio > 0 || clean) {
            const arcCol = clean ? "#3ee0a1" : (vc || "#8b84a6");
            const endA = -Math.PI / 2 + (clean ? 1 : Math.max(ratio, 0.03)) * Math.PI * 2;
            ctx.lineWidth = 2.4; ctx.lineCap = "round"; ctx.strokeStyle = arcCol;
            if (n.verdict === "Malicious") { ctx.shadowColor = arcCol; ctx.shadowBlur = 6; }
            ctx.beginPath(); ctx.arc(p.x, p.y, rr, -Math.PI / 2, endA); ctx.stroke();
            ctx.shadowBlur = 0; ctx.lineCap = "butt";
            if (!clean && (cam.zoom > 0.6 || isHover)) {
              const tx = p.x + Math.cos(endA) * (rr + 9), ty = p.y + Math.sin(endA) * (rr + 9);
              tagLow = Math.sin(endA) > 0.55;
              const txt = `${n.det.f}/${n.det.t}`;
              ctx.font = '600 9px "JetBrains Mono", ui-monospace, monospace';
              ctx.textAlign = "center"; ctx.textBaseline = "middle";
              const tw = ctx.measureText(txt).width + 8;
              ctx.fillStyle = "rgba(11,9,20,0.92)"; ctx.beginPath();
              if (ctx.roundRect) ctx.roundRect(tx - tw / 2, ty - 7, tw, 14, 7); else ctx.rect(tx - tw / 2, ty - 7, tw, 14);
              ctx.fill(); ctx.strokeStyle = hexA(arcCol, 0.55); ctx.lineWidth = 1; ctx.stroke();
              ctx.fillStyle = arcCol; ctx.fillText(txt, tx, ty + 0.5); ctx.textBaseline = "alphabetic";
            }
          }
        }

        // Label (only when zoomed enough or hovered)
        if (((cam.zoom > 0.6 || isHover)) && !dim) {
          ctx.globalAlpha = isHover ? 1 : 0.85;
          ctx.font = `${isHover ? 500 : 400} ${isHover ? 12 : 10.5}px "JetBrains Mono", ui-monospace, monospace`;
          ctx.textAlign = "center";
          const lbl = n.label.length > 26 ? n.label.slice(0, 24) + "…" : n.label;
          ctx.lineJoin = "round"; ctx.lineWidth = 3.5; ctx.strokeStyle = "rgba(11,9,20,0.9)";
          const ly = p.y + R + (n.det && !preGraph ? 20 : 13) + (tagLow ? 12 : 0);
          ctx.strokeText(lbl, p.x, ly);
          ctx.fillStyle = isHover ? "#fcffa4" : "#cfc9e4";
          ctx.fillText(lbl, p.x, ly);
        }
        ctx.globalAlpha = 1;
      }

      // ── Hash collapse arc animations ──────────────────────────────
      const _anims = animsRef.current;
      if (_anims && _anims.length > 0) {
        const POS = prevPosRef.current; // Map of id -> {x,y,vx,vy}
        for (const anim of _anims) {
          // Look up in prevPosRef first, fall back to live S.nodes for new nodes
          let fromPos = POS.get(anim.fromId);
          let toPos   = POS.get(anim.toId);
          if (!fromPos) fromPos = N.find(n => n.id === anim.fromId);
          if (!toPos)   toPos   = N.find(n => n.id === anim.toId);
          // Debug: log ONCE per animation to see why lookup fails
          if (!anim._debugged) {
            anim._debugged = true;
            console.log("[HashArc] Attempting animation", anim.id);
            console.log("[HashArc] fromId:", anim.fromId, "found:", !!fromPos);
            console.log("[HashArc] toId:", anim.toId, "found:", !!toPos);
            console.log("[HashArc] All node IDs in graph:", N.map(n => n.id).slice(0, 20));
          }
          if (!fromPos || !toPos) continue;
          const elapsed = Date.now() - anim.startTime;
          const DUR = 1400;
          if (elapsed > DUR) continue;
          const t = Math.min(elapsed / DUR, 1);
          // Convert world positions to screen coords (same formula as toScreen())
          const fx = cx + (fromPos.x + cam.x) * cam.zoom;
          const fy = cy + (fromPos.y + cam.y) * cam.zoom;
          const tx = cx + (toPos.x  + cam.x) * cam.zoom;
          const ty = cy + (toPos.y  + cam.y) * cam.zoom;
          const cx1 = (fx + tx) / 2 + (ty - fy) * 0.4;
          const cy1 = (fy + ty) / 2 - (tx - fx) * 0.4;
          if (t < 0.6) {
            const arcT = t / 0.6;
            const pulse = 0.5 + 0.5 * Math.sin(t * Math.PI * 8);
            ctx.save(); ctx.globalAlpha = 0.7 * pulse; ctx.shadowBlur = 24 * pulse;
            ctx.shadowColor = "#fca50a"; ctx.beginPath();
            ctx.arc(fx, fy, 14 * cam.zoom, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(252,165,10,0.25)"; ctx.fill(); ctx.restore();
            const endStep = Math.floor(arcT * 30);
            ctx.save(); ctx.globalAlpha = 0.9; ctx.shadowBlur = 10;
            ctx.shadowColor = "#fca50a"; ctx.strokeStyle = "#fca50a";
            ctx.lineWidth = 2.5; ctx.beginPath();
            for (let s = 0; s <= endStep; s++) {
              const bt = s / 30;
              const bx = (1-bt)*(1-bt)*fx + 2*(1-bt)*bt*cx1 + bt*bt*tx;
              const by = (1-bt)*(1-bt)*fy + 2*(1-bt)*bt*cy1 + bt*bt*ty;
              s === 0 ? ctx.moveTo(bx, by) : ctx.lineTo(bx, by);
            }
            ctx.stroke(); ctx.restore();
          } else {
            const fadeT = (t - 0.6) / 0.4;
            ctx.save(); ctx.globalAlpha = 0.9 * (1 - fadeT); ctx.shadowBlur = 8;
            ctx.shadowColor = "#fca50a"; ctx.strokeStyle = "#fca50a"; ctx.lineWidth = 2;
            ctx.beginPath();
            for (let s = 0; s <= 30; s++) {
              const bt = s / 30;
              const bx = (1-bt)*(1-bt)*fx + 2*(1-bt)*bt*cx1 + bt*bt*tx;
              const by = (1-bt)*(1-bt)*fy + 2*(1-bt)*bt*cy1 + bt*bt*ty;
              s === 0 ? ctx.moveTo(bx, by) : ctx.lineTo(bx, by);
            }
            ctx.stroke(); ctx.restore();
            ctx.save(); ctx.globalAlpha = (1 - fadeT) * 0.6;
            ctx.beginPath(); ctx.arc(fx, fy, 12 * cam.zoom, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(252,165,10,0.3)"; ctx.fill(); ctx.restore();
            const pulse2 = 0.5 + 0.5 * Math.sin(fadeT * Math.PI * 4);
            ctx.save(); ctx.globalAlpha = 0.6 * pulse2 * fadeT; ctx.shadowBlur = 30 * pulse2;
            ctx.shadowColor = "#3ee0a1"; ctx.beginPath();
            ctx.arc(tx, ty, 18 * cam.zoom, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(62,224,161,0.2)"; ctx.fill(); ctx.restore();
          }
        }
      }
      // ── end arc animations ─────────────────────────────────────────

      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => { cancelAnimationFrame(raf); document.removeEventListener("visibilitychange", onVisible); };
  }, [dims, model, colorFor]);

  // ---- Pointer interaction ----
  const pick = (mx, my) => {
    const S = stateRef.current, cam = camRef.current;
    const cx = dims.w / 2, cy = dims.h / 2;
    const vis = visibleRef.current;
    const anyFilter = vis && vis.size !== S.nodes.length;
    for (let i = S.nodes.length - 1; i >= 0; i--) {
      const n = S.nodes[i];
      if (anyFilter && !vis.has(n.id)) continue;
      const px = cx + (n.x + cam.x) * cam.zoom, py = cy + (n.y + cam.y) * cam.zoom;
      const R = n.r * cam.zoom + 4;
      if ((mx - px) ** 2 + (my - py) ** 2 <= R * R) return n;
    }
    return null;
  };
  // Closest edge to the cursor, within a small pixel threshold — only tried
  // when no node was picked, so edge hover never fights node hover for focus.
  const pickEdge = (mx, my) => {
    const S = stateRef.current, cam = camRef.current;
    const cx = dims.w / 2, cy = dims.h / 2;
    const vis = visibleRef.current;
    const anyFilter = vis && vis.size !== S.nodes.length;
    const nodeById = new Map(S.nodes.map((n) => [n.id, n]));
    let best = null, bestDist = 8;
    for (const e of S.edges) {
      if (anyFilter && (!vis.has(e.a) || !vis.has(e.b))) continue;
      const a = nodeById.get(e.a), b = nodeById.get(e.b);
      if (!a || !b) continue;
      const ax = cx + (a.x + cam.x) * cam.zoom, ay = cy + (a.y + cam.y) * cam.zoom;
      const bx = cx + (b.x + cam.x) * cam.zoom, by = cy + (b.y + cam.y) * cam.zoom;
      const dx = bx - ax, dy = by - ay;
      const lenSq = dx * dx + dy * dy;
      let t = lenSq === 0 ? 0 : ((mx - ax) * dx + (my - ay) * dy) / lenSq;
      t = Math.max(0, Math.min(1, t));
      const ex = ax + t * dx, ey = ay + t * dy;
      const dist = Math.hypot(mx - ex, my - ey);
      if (dist < bestDist) { bestDist = dist; best = { edge: e, a, b }; }
    }
    return best;
  };
  const relPos = (e) => {
    const rect = canvasRef.current.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  };
  // Export the current canvas frame as a PNG — analysts routinely need to
  // drop the infra graph straight into a ticket or report.
  const exportGraphImage = () => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const link = document.createElement("a");
    link.download = `threat-graph-${Date.now()}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  };
  const onDown = (e) => {
    const { x, y } = relPos(e);
    const n = pick(x, y);
    const cam = camRef.current;
    cam.downX = x; cam.downY = y; cam.downT = Date.now(); cam.movedFar = false;
    if (n) { cam.dragNode = n; cam.downNode = n; }
    else { cam.panning = true; cam.lastX = x; cam.lastY = y; cam.downNode = null; }
  };
  const onMove = (e) => {
    const { x, y } = relPos(e);
    const cam = camRef.current;
    if (cam.downX != null && ((x - cam.downX) ** 2 + (y - cam.downY) ** 2) > 25) cam.movedFar = true;
    if (cam.dragNode) {
      const cx = dims.w / 2, cy = dims.h / 2;
      cam.dragNode.x = (x - cx) / cam.zoom - cam.x;
      cam.dragNode.y = (y - cy) / cam.zoom - cam.y;
    } else if (cam.panning) {
      cam.x += (x - cam.lastX) / cam.zoom; cam.y += (y - cam.lastY) / cam.zoom;
      cam.lastX = x; cam.lastY = y;
    } else {
      const n = pick(x, y);
      cam.hover = n ? n.id : null;
      if (n) {
        const d = enrichCache[`${n.cat}::${n.id}`]?.data;
        setHoverInfo({ x, y, node: n, verdict: n.verdict, asn: n.asn || d?.whoisASN?.asn || null, country: d?.whoisASN?.country || null });
        setHoverEdgeInfo(null);
      } else {
        setHoverInfo(null);
        const eh = pickEdge(x, y);
        setHoverEdgeInfo(eh ? { x, y, ...eh } : null);
      }
      // Grab cursor over draggable nodes; default elsewhere. Copy is via the
      // action panel (canvas text can't be natively selected).
      canvasRef.current.style.cursor = n ? "grab" : "default";
    }
  };
  const onUp = (e) => {
    const cam = camRef.current;
    // A quick, low-movement press on a node = click → open action panel.
    const clickedNode = cam.downNode; // capture BEFORE we null it below
    const wasClick = clickedNode && !cam.movedFar && (Date.now() - (cam.downT || 0)) < 400;
    if (wasClick) {
      // Close over the captured node, not the mutable ref (which we null out
      // immediately after — the setState updater runs async and would otherwise
      // read cam.downNode as null → "Cannot read properties of null (reading 'id')").
      setSelected((prev) => (prev && prev.id === clickedNode.id ? null : clickedNode));
    }
    cam.dragNode = null; cam.panning = false; cam.downNode = null; cam.downX = null;
    // Close panel ONLY on a deliberate click on the empty canvas background
    // (pointerup with no node hit and no drag). Do NOT close on pointerleave —
    // that fires when the mouse moves toward the panel, which was causing the
    // panel to vanish the moment the cursor left the canvas edge.
    if (!clickedNode && !cam.movedFar && e?.type === "pointerup") setSelected(null);
  };
  // Search: find the first node whose id/label contains the query and ease the
  // camera to center on it, then select it.
  const searchAndFocus = (q, forceIdx) => {
    if (!q || q.trim().length < 2) { setSearchMatches([]); setSearchMatchIdx(0); return; }
    const query = q.trim().toLowerCase();
    const S = stateRef.current, cam = camRef.current;
    const matches = S.nodes.filter((n) =>
      n.id.toLowerCase().includes(query) || String(n.label || "").toLowerCase().includes(query)
    );
    if (!matches.length) { setSearchMatches([]); setSearchMatchIdx(0); return; }
    const idx = forceIdx !== undefined ? forceIdx % matches.length : 0;
    setSearchMatches(matches);
    setSearchMatchIdx(idx);
    const match = matches[idx];
    cam.zoom = Math.max(cam.zoom, 1.4);
    cam.x = -match.x; cam.y = -match.y;
    cam.hover = match.id;
    setSelected(match);
  };

  // Node action handlers for the floating panel.
  const doEnrichNode = (n) => {
    if (!enrichIOC || !n) return;
    setNodeActionState((s) => ({ ...s, [n.id]: "enriching" }));
    try {
      const p = enrichIOC(n.cat, n.id);
      Promise.resolve(p).catch(() => {}).finally(() => {
        setNodeActionState((s) => ({ ...s, [n.id]: undefined }));
      });
    } catch {
      setNodeActionState((s) => ({ ...s, [n.id]: undefined }));
    }
  };
  const doAddIOCNode = (n) => {
    if (!addPivotIOC || !n) return;
    // Map graph node categories to IOC list categories.
    const catMap = { IPV4: "IPV4", IPV6: "IPV6", DOMAIN: "DOMAIN", URL: "URL", SHA256: "SHA256", SHA1: "SHA1", MD5: "MD5", EMAIL: "EMAIL" };
    const cat = catMap[n.cat] || n.cat;
    addPivotIOC(cat, n.id, "graph");
    setNodeActionState((s) => ({ ...s, [n.id]: "added" }));
    setTimeout(() => setNodeActionState((s) => ({ ...s, [n.id]: undefined })), 1500);
  };
  const doCopyNode = (n) => {
    if (copyText) copyText(n.id, `graph-${n.id}`);
    setCopiedNodeId(n.id);
    setTimeout(() => setCopiedNodeId(null), 1400);
  };
  const vtLinkFor = (n) => {
    const v = encodeURIComponent(n.id);
    if (["MD5", "SHA1", "SHA256", "SHA512"].includes(n.cat)) return `https://www.virustotal.com/gui/file/${v}`;
    if (n.cat === "IPV4" || n.cat === "IPV6") return `https://www.virustotal.com/gui/ip-address/${v}`;
    if (n.cat === "URL") return `https://www.virustotal.com/gui/search/${v}`;
    return `https://www.virustotal.com/gui/domain/${v}`;
  };

  if (!iocData || model.nodes.length === 0) {
    return (
      <div className="rounded-xl p-10 text-center" style={{ background: "rgba(15,13,25,0.72)", border: "1px solid rgba(132,116,190,0.16)" }}>
        <p className="text-sm" style={{ color: "#6a6385" }}>No IOCs to graph yet. Extract and enrich indicators to see the infrastructure graph.</p>
      </div>
    );
  }

  const legendItems = [
    ["IPV4", "IP address"], ["DOMAIN", "Domain"], ["URL", "URL"],
    ["SHA256", "File hash"], ["EMAIL", "Email"],
  ];

  // Minimal default state: until relationships exist (edges), hide the stats /
  // legend / slicer so the just-parsed view is calm with a single clear caption.
  const hasGraph = model.stats.edges > 0;

  return (
    <div ref={wrapRef} className={fullscreen ? "overflow-hidden relative" : "rounded-2xl overflow-hidden relative"}
      style={fullscreen
        ? { position: "fixed", inset: 0, zIndex: 9999, background: "radial-gradient(900px 420px at 50% 115%, rgba(224,85,58,0.10), transparent 70%), radial-gradient(900px 500px at 50% -10%, rgba(70,16,107,0.28), transparent 70%), #0b0914" }
        : { background: "radial-gradient(900px 420px at 50% 115%, rgba(224,85,58,0.10), transparent 70%), radial-gradient(900px 500px at 50% -10%, rgba(70,16,107,0.28), transparent 70%), #0b0914", border: "1px solid rgba(132,116,190,0.18)" }}>
      {/* Auto-narrated headline — turns the graph's own bridge/dropper/C2
          detection into one plain-language line instead of requiring a
          manual scan to notice it. Only appears when there's something to say. */}
      {hasGraph && (model.stats.bridges > 0 || model.dropperChains.length > 0 || model.c2Links.length > 0) && (
        <div ref={setHeadEl} className="relative z-10 px-4 py-2.5 text-[12px] leading-relaxed"
          style={{ background: "rgba(15,13,25,0.82)", borderBottom: "1px solid rgba(132,116,190,0.16)", color: "#cfc9e4" }}>
          {model.dropperChains.length > 0 && (
            <span>
              <span style={{ color: "#cdb8ff", fontWeight: 700 }}>{model.dropperChains.length} execution chain{model.dropperChains.length !== 1 ? "s" : ""}</span>
              {model.dropperChains.length === 1
                ? <> — <span className="ie-mono">{model.dropperChains[0].parent}</span> dropped <span className="ie-mono">{model.dropperChains[0].child}</span></>
                : " detected — a parent sample produced a tracked payload"}
            </span>
          )}
          {model.dropperChains.length > 0 && (model.stats.bridges > 0 || model.c2Links.length > 0) && <span style={{ color: "#3c3654" }}> · </span>}
          {model.stats.bridges > 0 && (
            <span><span style={{ color: "#fcd36b", fontWeight: 700 }}>{model.stats.bridges} shared pivot{model.stats.bridges !== 1 ? "s" : ""}</span> link separate indicators through common infrastructure</span>
          )}
          {model.stats.bridges > 0 && model.c2Links.length > 0 && <span style={{ color: "#3c3654" }}> · </span>}
          {model.c2Links.length > 0 && (
            <span><span style={{ color: "#ff9f43", fontWeight: 700 }}>{model.c2Links.length} confirmed C2 link{model.c2Links.length !== 1 ? "s" : ""}</span></span>
          )}
        </div>
      )}
      {!hasGraph && (
        <button onClick={() => setFullscreen((v) => !v)}
          className="absolute z-20 flex items-center gap-1 rounded-md px-2.5 py-1 text-[10px] font-semibold"
          style={{ bottom: 10, right: 10, background: fullscreen ? "linear-gradient(90deg, #e0553a, #fca50a)" : "rgba(15,13,25,0.82)", color: fullscreen ? "#160b02" : "#d6c8ff", border: `1px solid ${fullscreen ? "transparent" : "rgba(185,165,255,0.28)"}`, cursor: "pointer" }}>
          {fullscreen ? <><X size={11} /> Exit</> : <><Share2 size={11} /> Fullscreen</>}
        </button>
      )}
      {/* Slicer chip-bar */}
      {hasGraph && (
      <div className="absolute z-10 rounded-xl overflow-hidden"
        style={{ bottom: 10, left: 10, right: 10, background: "rgba(15,13,25,0.88)", border: "1px solid rgba(132,116,190,0.18)", backdropFilter: "blur(10px)" }}>
        {/* Top row: search + fullscreen */}
        <div className="flex items-center justify-between px-2.5 py-1.5 gap-2" style={{ borderBottom: "1px solid rgba(132,116,190,0.12)" }}>
          {/* Search */}
          <div className="flex items-center gap-1.5 flex-1 min-w-0">
            <button onClick={() => { setShowSearch((v) => !v); if (showSearch) { setSearchQuery(""); setSearchMatches([]); } }}
              className="rounded-full p-1.5 flex items-center justify-center shrink-0"
              title="Search nodes (Enter cycles through matches)"
              style={{ background: showSearch ? "#1d1830" : "transparent", color: showSearch ? "#fcffa4" : "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)", cursor: "pointer" }}>
              <Search size={12} />
            </button>
            {showSearch && (
              <>
                {searchMatches.length > 0 && (
                  <span className="text-[10px] font-bold rounded px-1.5 py-0.5 shrink-0"
                    style={{ color: "#fca50a", background: "rgba(252,165,10,0.12)", border: "1px solid rgba(252,165,10,0.3)", minWidth: 32, textAlign: "center" }}>
                    {searchMatchIdx + 1}/{searchMatches.length}
                  </span>
                )}
                <input autoFocus value={searchQuery}
                  onChange={(e) => { setSearchQuery(e.target.value); setSearchMatchIdx(0); searchAndFocus(e.target.value, 0); }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      if (!searchMatches.length) { searchAndFocus(searchQuery, 0); return; }
                      const nextIdx = (searchMatchIdx + 1) % searchMatches.length;
                      setSearchMatchIdx(nextIdx);
                      searchAndFocus(searchQuery, nextIdx);
                    }
                    if (e.key === "Escape") { setShowSearch(false); setSearchQuery(""); setSearchMatches([]); setSearchMatchIdx(0); }
                  }}
                  placeholder="Search node…"
                  className="rounded-full px-3 py-0.5 text-[11px] outline-none flex-1 min-w-0"
                  style={{ background: "rgba(8,7,14,0.7)", border: "1px solid rgba(132,116,190,0.28)", color: "#efecf8" }} />
              </>
            )}
          </div>
          {/* Export */}
          <button onClick={exportGraphImage}
            className="flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-medium shrink-0"
            title="Export the current graph view as a PNG"
            style={{ background: "transparent", color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)", cursor: "pointer" }}>
            <Download size={11} /> Export
          </button>
          {/* Fullscreen */}
          <button onClick={() => setFullscreen((v) => !v)}
            className="flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-medium shrink-0"
            title={fullscreen ? "Exit fullscreen (Esc)" : "Enter fullscreen"}
            style={{
              background: fullscreen ? "linear-gradient(90deg, #e0553a, #fca50a)" : "transparent",
              color: fullscreen ? "#160b02" : "#d6c8ff",
              border: `1px solid ${fullscreen ? "transparent" : "rgba(185,165,255,0.28)"}`,
              cursor: "pointer",
            }}>
            {fullscreen ? <><X size={11} /> Exit</> : <><Share2 size={11} /> Fullscreen</>}
          </button>
        </div>
        {/* Bottom row: filter chips */}
        <div className="flex flex-wrap items-center gap-1 px-2.5 py-1.5">
        <span className="ie-label text-[9px] uppercase tracking-widest mr-1" style={{ color: "#8b84a6" }}>Filter</span>
        {/* Type toggles */}
        {model.typeCounts && model.typeCounts.map(([cat, count]) => {
          const c = colorFor(cat);
          const on = !hiddenCats[cat];
          return (
            <button key={cat} onClick={() => setHiddenCats((h) => ({ ...h, [cat]: on }))}
              className="rounded-full px-2.5 py-0.5 text-[10px] font-semibold flex items-center gap-1"
              style={{ background: on ? `${c}22` : "rgba(132,116,190,0.06)", color: on ? c : "#6a6385", border: `1px solid ${on ? c + "66" : "rgba(132,116,190,0.2)"}`, cursor: "pointer", opacity: on ? 1 : 0.5 }}>
              <span style={{ width: 6, height: 6, borderRadius: 99, background: on ? c : "#6a6385" }} />
              {cat} {count}
            </button>
          );
        })}
        <span style={{ width: 1, height: 14, background: "rgba(132,116,190,0.25)", margin: "0 2px" }} />
        {/* Verdict filters */}
        {["Malicious", "Suspicious", "Whitelisted"].map((v) => {
          const vcol = v === "Malicious" ? "#f2545b" : v === "Suspicious" ? "#f5b53a" : "#3ee0a1";
          const on = !hiddenVerdicts[v];
          return (
            <button key={v} onClick={() => setHiddenVerdicts((h) => ({ ...h, [v]: on }))}
              className="rounded-full px-2 py-0.5 text-[9px] font-bold"
              style={{ background: on ? `${vcol}22` : "rgba(132,116,190,0.06)", color: on ? vcol : "#6a6385", border: `1px solid ${on ? vcol + "66" : "rgba(132,116,190,0.2)"}`, cursor: "pointer", opacity: on ? 1 : 0.5 }}>
              <span className="inline-block rounded-full mr-1 align-middle" style={{ width: 6, height: 6, background: on ? vcol : "#6a6385" }} />{v}
            </button>
          );
        })}
        <span style={{ width: 1, height: 14, background: "rgba(132,116,190,0.25)", margin: "0 2px" }} />
        {/* Structural toggles */}
        <button onClick={() => setHideDerived((v) => !v)}
          className="rounded-full px-2 py-0.5 text-[9px] font-bold"
          style={{ background: hideDerived ? "rgba(205,184,255,0.25)" : "rgba(132,116,190,0.06)", color: hideDerived ? "#cdb8ff" : "#8b84a6", border: `1px solid ${hideDerived ? "rgba(205,184,255,0.5)" : "rgba(132,116,190,0.2)"}`, cursor: "pointer" }}>
          {hideDerived ? "Derived hidden" : "Hide derived"}
        </button>
        <button onClick={() => setIsolateMalicious((v) => !v)}
          className="rounded-full px-2 py-0.5 text-[9px] font-bold"
          style={{ background: isolateMalicious ? "rgba(242,84,91,0.25)" : "rgba(132,116,190,0.06)", color: isolateMalicious ? "#f2545b" : "#8b84a6", border: `1px solid ${isolateMalicious ? "rgba(242,84,91,0.5)" : "rgba(132,116,190,0.2)"}`, cursor: "pointer" }}>
          {isolateMalicious ? "Malicious only" : "Isolate malicious"}
        </button>
        {model.stats.orphans > 0 && (
          <button onClick={() => setHideOrphans((v) => !v)}
            className="rounded-full px-2 py-0.5 text-[9px] font-bold"
            style={{ background: hideOrphans ? "rgba(132,116,190,0.25)" : "rgba(132,116,190,0.06)", color: hideOrphans ? "#efecf8" : "#8b84a6", border: "1px solid rgba(132,116,190,0.3)", cursor: "pointer" }}>
            {hideOrphans ? `${model.stats.orphans} orphans hidden` : `Hide ${model.stats.orphans} orphans`}
          </button>
        )}
        {/* Shared pivots toggle — only when bridges exist */}
        {model.stats.bridges > 0 && (
          <button onClick={() => setIsolateSharedPivots((v) => !v)}
            className="rounded-full px-2 py-0.5 text-[9px] font-bold"
            style={{ background: isolateSharedPivots ? "rgba(252,211,107,0.3)" : "rgba(132,116,190,0.06)", color: isolateSharedPivots ? "#fcd36b" : "#8b84a6", border: `1px solid ${isolateSharedPivots ? "rgba(252,211,107,0.6)" : "rgba(132,116,190,0.2)"}`, cursor: "pointer" }}>
            Shared pivots {isolateSharedPivots ? "only" : `(${model.stats.bridges})`}
          </button>
        )}
        </div>
      </div>
      )}
      {/* Stats bar — minimal (just node count) before graph forms, full after */}
      <div className="absolute left-3 z-10 flex items-center gap-3 rounded-full px-3.5 py-1.5 text-[11px]"
        style={{ top: 12 + headH, background: "rgba(15,13,25,0.82)", border: "1px solid rgba(132,116,190,0.18)", backdropFilter: "blur(8px)", color: "#8b84a6" }}>
        <span><span style={{ color: "#3ee0a1", fontWeight: 700 }}>{model.stats.nodes}</span> nodes</span>
        {hasGraph && <span><span style={{ color: "#fca50a", fontWeight: 700 }}>{model.stats.edges}</span> links</span>}
        {hasGraph && <span><span style={{ color: "#cdb8ff", fontWeight: 700 }}>{model.stats.derived}</span> derived</span>}
        {hasGraph && model.stats.bridges > 0 && <span><span style={{ color: "#fcd36b", fontWeight: 700 }}>{model.stats.bridges}</span> shared</span>}
      </div>
      {/* Legend — only once relationships exist. Collapsed by default (a lot
          of screen real estate for something most sessions never open) —
          toggle button always visible when there's a legend to show. */}
      {hasGraph && (
      <button onClick={() => setShowLegend((v) => !v)}
        className="absolute right-3 z-10 rounded-full px-3.5 py-1.5 text-[11px] font-medium"
        style={{ top: 12 + headH, background: showLegend ? "#1d1830" : "rgba(15,13,25,0.82)", border: "1px solid rgba(132,116,190,0.18)", backdropFilter: "blur(8px)", color: showLegend ? "#f4f1fb" : "#d6c8ff", cursor: "pointer" }}>
        {showLegend ? "Hide Legend" : "Show Legend"}
      </button>
      )}
      {hasGraph && showLegend && (
      <div className="absolute z-10 flex flex-wrap gap-x-3 gap-y-1.5 rounded-xl px-3.5 py-2 max-w-[60%] justify-end"
        style={{ top: 50 + headH, right: 12, background: "rgba(15,13,25,0.88)", border: "1px solid rgba(132,116,190,0.18)", backdropFilter: "blur(10px)" }}>
        {legendItems.map(([cat, label]) => (
          <span key={cat} className="flex items-center gap-1 text-[10px]" style={{ color: "#b4acd0" }}>
            <span style={{ width: 8, height: 8, borderRadius: 99, background: colorFor(cat), boxShadow: `0 0 6px ${colorFor(cat)}` }} />
            {label}
          </span>
        ))}
        <span className="flex items-center gap-1 text-[10px]" style={{ color: "#b4acd0" }}>
          <span style={{ width: 8, height: 8, borderRadius: 99, border: "1.5px dashed rgba(255,255,255,0.4)" }} /> derived
        </span>
        <span className="flex items-center gap-1 text-[10px]" style={{ color: "rgba(240,138,75,0.9)" }}>
          <span style={{ width: 8, height: 8, borderRadius: 99, border: "1.5px dashed rgba(240,138,75,0.8)" }} /> contacted
        </span>
        <span className="flex items-center gap-1 text-[10px]" style={{ color: "#fcd36b" }}>
          <span style={{ width: 8, height: 8, borderRadius: 99, background: "#fcd36b", boxShadow: "0 0 6px #fcd36b" }} /> shared pivot
        </span>
        {model.edgeKindsPresent.filter((k) => k !== "contacted").map((k) => (
          <span key={k} className="flex items-center gap-1 text-[10px]" style={{ color: "#b4acd0" }} title={`Line color for "${EDGE_KIND_META[k]?.label || k}" connections`}>
            <span style={{ width: 12, height: 2, background: EDGE_KIND_META[k]?.color || "#8b84a6" }} />
            {EDGE_KIND_META[k]?.label || k}
          </span>
        ))}
      </div>
      )}
      {!anyEnriched && (
        <div className="absolute z-10 pointer-events-none"
          style={{ top: "50%", left: "50%", transform: "translate(-50%, -50%)" }}>
          <div className="rounded-xl px-5 py-3 text-center"
            style={{ background: "rgba(15,13,25,0.92)", border: "1px solid rgba(252,165,10,0.3)", boxShadow: "0 0 32px rgba(252,165,10,0.15)", backdropFilter: "blur(8px)" }}>
            <div className="text-sm font-semibold" style={{ color: "#fca50a" }}>Enrich indicators to reveal the infrastructure graph</div>
            <div className="text-[10px] mt-1" style={{ color: "#6a6385" }}>Click Enrich All on any card, or enrich individual IOCs</div>
          </div>
        </div>
      )}

      <canvas ref={canvasRef}
        style={{ width: dims.w, height: dims.h, display: "block", touchAction: "none", transition: "height 0.6s cubic-bezier(0.22,1,0.36,1)" }}
        onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp}
        onPointerLeave={() => { const cam = camRef.current; cam.dragNode = null; cam.panning = false; setHoverInfo(null); setHoverEdgeInfo(null); }}
        onDoubleClick={(e) => { e.preventDefault(); e.stopPropagation(); }}
      />

      {/* Hover card */}
      {hoverInfo && (
        <div className="absolute z-20 pointer-events-none rounded-lg px-3 py-2 text-[11px]"
          style={{
            left: Math.min(hoverInfo.x + 14, dims.w - 220), top: Math.min(hoverInfo.y + 14, dims.h - 90),
            background: "rgba(20,17,34,0.96)", border: "1px solid rgba(132,116,190,0.3)", borderLeft: `2px solid ${colorFor(hoverInfo.node.cat)}`,
            backdropFilter: "blur(8px)", minWidth: 180, maxWidth: 260,
            boxShadow: "0 12px 30px rgba(0,0,0,0.45)",
          }}>
          <div className="ie-mono font-semibold break-all mb-1" style={{ color: colorFor(hoverInfo.node.cat) }}>{hoverInfo.node.label}</div>
          <div style={{ color: "#8b84a6" }}>{hoverInfo.node.cat}{hoverInfo.node.derived ? " · derived" : ""}</div>
          {hoverInfo.verdict && (
            <div style={{ color: hoverInfo.verdict === "Malicious" ? "#f2545b" : hoverInfo.verdict === "Suspicious" ? "#f5b53a" : "#3ee0a1", fontWeight: 700, marginTop: 2 }}>
              {hoverInfo.verdict === "Malicious" ? "●" : hoverInfo.verdict === "Suspicious" ? "●" : "●"} {hoverInfo.verdict}
            </div>
          )}
          {hoverInfo.node.det && (
            <div style={{ color: "#cfc9e4", marginTop: 3 }}>
              <div>
                Sources flagged <span className="ie-mono" style={{ color: "#f4f1fb" }}>{hoverInfo.node.det.f}/{hoverInfo.node.det.t}</span>
              </div>
              {hoverInfo.node.det.flagged.length > 0 && <div style={{ color: "#efecf8" }}>{hoverInfo.node.det.flagged.join(", ")}</div>}
              {hoverInfo.node.det.clean.length > 0 && <div style={{ color: "#8b84a6" }}>No detection: {hoverInfo.node.det.clean.join(", ")}</div>}
            </div>
          )}
          {hoverInfo.asn && <div style={{ color: "#b9a5ff", marginTop: 2 }}>{hoverInfo.asn}</div>}
          {hoverInfo.country && <div style={{ color: "#8b84a6" }}>{hoverInfo.country}</div>}
        </div>
      )}

      {/* Edge hover card — names the relationship a line represents, since
          color alone (the only always-visible signal) isn't self-explanatory. */}
      {hoverEdgeInfo && (() => {
        const meta = EDGE_KIND_META[hoverEdgeInfo.edge.kind];
        const label = meta?.label || hoverEdgeInfo.edge.kind;
        const swatch = meta?.color || "#8b84a6";
        return (
          <div className="absolute z-20 pointer-events-none rounded-lg px-3 py-2 text-[11px]"
            style={{
              left: Math.min(hoverEdgeInfo.x + 14, dims.w - 240), top: Math.min(hoverEdgeInfo.y + 14, dims.h - 70),
              background: "rgba(15,13,25,0.95)", border: `1px solid ${swatch}66`,
              backdropFilter: "blur(8px)", minWidth: 180, maxWidth: 280,
            }}>
            <div className="font-bold mb-1" style={{ color: swatch }}>{label}</div>
            <div className="break-all" style={{ color: "#c8d4da" }}>
              {hoverEdgeInfo.edge.kind === "dropped"
                ? <>{hoverEdgeInfo.a.label} <span style={{ color: "#6a6385" }}>dropped</span> {hoverEdgeInfo.b.label}</>
                : <>{hoverEdgeInfo.a.label} <span style={{ color: "#6a6385" }}>→</span> {hoverEdgeInfo.b.label}</>}
            </div>
          </div>
        );
      })()}

      {/* Node action panel — click a node to open, click canvas to close */}
      {selected && (() => {
        try {
          const st = nodeActionState[selected.id];
          const canEnrich = ["IPV4", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256"].includes(selected.cat);
          const isEnriched = !!enrichCache[`${selected.cat}::${selected.id}`]?.data;
          const enrData = enrichCache[`${selected.cat}::${selected.id}`]?.data;
          const c = colorFor(selected.cat) || "#fca50a";
          const isCopied = copiedNodeId === selected.id;

          // High-level enrichment summary snippets
          const summary = enrData ? [
            enrData._verdict && enrData._verdict !== "Unknown" && { label: "Verdict", value: `${enrData._verdict === "Malicious" ? "●" : enrData._verdict === "Suspicious" ? "●" : "●"} ${enrData._verdict}`, color: enrData._verdict === "Malicious" ? "#f2545b" : enrData._verdict === "Suspicious" ? "#f5b53a" : "#3ee0a1" },
            (enrData.whoisASN?.asnOrg || enrData.whoisASN?.asn) && { label: "ASN", value: enrData.whoisASN.asnOrg || enrData.whoisASN.asn },
            enrData.whoisASN?.country && { label: "Country", value: enrData.whoisASN.country },
            enrData.otx?.pulses && { label: "OTX Pulses", value: enrData.otx.pulses },
            enrData.urlscan?.brands?.length && { label: "Impersonates", value: `${enrData.urlscan.brands[0]}`, color: "#f5b53a" },
            enrData.urlscan?.tlsIssuer && { label: "TLS", value: enrData.urlscan.tlsIssuer.split(" ")[0] },
            enrData.abuseipdb?.score != null && { label: "AbuseIPDB", value: `${enrData.abuseipdb.score}%` },
            enrData.urlscan?.firstSeen && { label: "First Seen", value: fmtDate(enrData.urlscan.firstSeen) },
            enrData.malwarebazaar?.fileName && { label: "File", value: enrData.malwarebazaar.fileName },
            enrData.threatfox?.malwareFamily && { label: "Family", value: enrData.threatfox.malwareFamily },
          ].filter(Boolean) : [];

          return (
            <div className="absolute z-30 rounded-xl p-3"
              style={{ top: 52 + headH, right: 12, width: 270, maxHeight: Math.max(200, dims.h - 150 - headH), overflowY: "auto", background: "rgba(15,13,25,0.96)", border: "1px solid rgba(132,116,190,0.22)", borderTop: `2px solid ${c}`, backdropFilter: "blur(10px)", boxShadow: "0 18px 40px rgba(0,0,0,0.45)" }}>
              <div className="flex items-start justify-between gap-2 mb-2">
                <div className="min-w-0">
                  <div className="ie-mono font-semibold break-all text-[12px]" style={{ color: c }}>{selected.label}</div>
                  <div className="text-[10px]" style={{ color: "#8b84a6" }}>
                    {selected.cat}
                    {selected.derived ? " · derived" : " · primary"}
                    {selected.bridge ? " · shared pivot" : ""}
                    {selected.contacted ? " · contacted" : ""}
                  </div>
                </div>
                <button onClick={() => setSelected(null)} className="shrink-0 rounded p-0.5" style={{ color: "#6a6385", cursor: "pointer", background: "none", border: "none" }}><X size={13} /></button>
              </div>

              {/* Enrichment summary — shows after enrichment */}
              {summary.length > 0 && (
                <div className="mb-2.5 rounded-lg px-2.5 py-2 flex flex-col gap-1"
                  style={{ background: "rgba(255,255,255,0.03)", border: "1px solid rgba(132,116,190,0.15)" }}>
                  {summary.map((s, i) => (
                    <div key={i} className="flex items-center justify-between text-[10px]">
                      <span style={{ color: "#6a6385" }}>{s.label}</span>
                      <span className="font-semibold" style={{ color: s.color || "#d9d3ef" }}>{s.value}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* Connected via — names the relationship(s) that link this node
                  into the graph, since the canvas itself only shows color.
                  Grouped by relationship kind (+ direction for "dropped",
                  since parent vs child matters there) rather than one row per
                  edge — a node with 5 contacted IPs gets one "Contacted via"
                  headline with all 5 listed under it, not the label repeated
                  5 times. Full values shown (no truncation), wrapping as needed. */}
              {(() => {
                const links = model.edges
                  .filter((e) => e.kind !== "asn" && (e.a === selected.id || e.b === selected.id))
                  .map((e) => {
                    const meta = EDGE_KIND_META[e.kind];
                    const otherId = e.a === selected.id ? e.b : e.a;
                    const other = model.nodes.find((n) => n.id === otherId);
                    const isSource = e.kind === "dropped" ? e.a === selected.id : null;
                    return { kind: e.kind, label: meta?.label || e.kind, color: meta?.color || "#8b84a6", other: other?.label || otherId, isSource };
                  });
                if (!links.length) return null;
                const groups = [];
                const byKey = {};
                links.forEach((l) => {
                  const key = l.kind === "dropped" ? `dropped:${l.isSource}` : l.kind;
                  if (!byKey[key]) {
                    byKey[key] = {
                      label: l.kind === "dropped" ? (l.isSource ? "Dropped" : "Dropped by") : `${l.label} via`,
                      color: l.color, items: [],
                    };
                    groups.push(byKey[key]);
                  }
                  byKey[key].items.push(l.other);
                });
                return (
                  <div className="mb-2.5 rounded-lg px-2.5 py-2 flex flex-col gap-2"
                    style={{ background: "rgba(255,255,255,0.03)", border: "1px solid rgba(132,116,190,0.15)" }}>
                    <div className="text-[9px] uppercase tracking-widest font-bold" style={{ color: "#6a6385" }}>Connected via</div>
                    {groups.map((g, i) => (
                      <div key={i} className="flex flex-col gap-1">
                        <div className="flex items-center gap-1.5 text-[10px]">
                          <span style={{ width: 8, height: 2, background: g.color, flexShrink: 0 }} />
                          <span style={{ color: g.color, fontWeight: 700 }}>{g.label}</span>
                          <span style={{ color: "#6a6385" }}>({g.items.length})</span>
                        </div>
                        <div className="flex flex-col gap-0.5" style={{ paddingLeft: 14 }}>
                          {g.items.map((item, j) => (
                            <span key={j} className="text-[10px] break-all" style={{ color: "#d9d3ef" }}>{item}</span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                );
              })()}

              {/* Action buttons */}
              <div className="flex flex-wrap gap-1.5">
                {canEnrich && (
                  isEnriched ? (
                    <span className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold"
                      style={{ color: "#6a6385", background: "rgba(132,116,190,0.08)", border: "1px solid rgba(132,116,190,0.2)" }}>
                      <Check size={11} /> Enriched
                    </span>
                  ) : (
                    <button onClick={(e) => { e.stopPropagation(); const node = selected; doEnrichNode(node); }}
                      disabled={st === "enriching"}
                      className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold"
                      style={{ color: "#160b02", background: "#e86aa6", border: "none", cursor: st === "enriching" ? "wait" : "pointer", opacity: st === "enriching" ? 0.7 : 1 }}>
                      {st === "enriching" ? <Loader2 size={11} className="animate-spin" /> : <Search size={11} />}
                      {st === "enriching" ? "Enriching…" : "Enrich"}
                    </button>
                  )
                )}
                {selected.derived && (() => {
                  const catMap = { IPV4: "IPV4", IPV6: "IPV6", DOMAIN: "DOMAIN", URL: "URL", SHA256: "SHA256", SHA1: "SHA1", MD5: "MD5", EMAIL: "EMAIL" };
                  const mapped = catMap[selected.cat] || selected.cat;
                  const alreadyIn = (isPivotAdded && isPivotAdded(mapped, selected.id))
                    || (iocData?.[mapped] || []).some((v) => String(v).toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "") === selected.id);
                  if (alreadyIn || st === "added") {
                    return (
                      <span className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold"
                        style={{ color: "#160b02", background: "#3ee0a1", border: "1px solid rgba(62,224,161,0.4)" }}>
                        <Check size={11} /> In list
                      </span>
                    );
                  }
                  return (
                    <button onClick={(e) => { e.stopPropagation(); doAddIOCNode(selected); }}
                      className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold"
                      style={{ color: "#3ee0a1", background: "rgba(62,224,161,0.12)", border: "1px solid rgba(62,224,161,0.4)", cursor: "pointer" }}>
                      <Sparkles size={11} /> Add as IOC
                    </button>
                  );
                })()}
                <button onClick={(e) => { e.stopPropagation(); doCopyNode(selected); }}
                  className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold transition-colors"
                  style={{ color: isCopied ? "#160b02" : "#fca50a", background: isCopied ? "#fca50a" : "rgba(252,165,10,0.12)", border: "1px solid rgba(252,165,10,0.4)", cursor: "pointer" }}>
                  {isCopied ? <Check size={11} /> : <Copy size={11} />} {isCopied ? "Copied!" : "Copy"}
                </button>
                <a href={vtLinkFor(selected)} target="_blank" rel="noreferrer noopener"
                  className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold"
                  style={{ color: "#cdb8ff", background: "rgba(205,184,255,0.12)", border: "1px solid rgba(205,184,255,0.4)", textDecoration: "none" }}>
                  VT
                </a>
                {/* Removal buttons */}
                <button onClick={(e) => { e.stopPropagation(); setHiddenNodes((h) => { const n = new Set(h); n.add(selected.id); return n; }); setSelected(null); }}
                  className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold w-full mt-1"
                  title="Hide this node from the graph (IOC remains in your list)"
                  style={{ color: "#d6c8ff", background: "transparent", border: "1px solid rgba(185,165,255,0.28)", cursor: "pointer" }}>
                  <X size={11} /> Hide from graph
                </button>
                {(() => {
                  // "Remove from graph & list" only when this node is in the IOC list
                  const catMap = { IPV4:"IPV4", IPV6:"IPV6", DOMAIN:"DOMAIN", URL:"URL", SHA256:"SHA256", SHA1:"SHA1", MD5:"MD5", EMAIL:"EMAIL" };
                  const mapped = catMap[selected.cat] || selected.cat;
                  const inList = (iocData?.[mapped] || []).some((v) => String(v).toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "") === selected.id)
                    || (isPivotAdded && isPivotAdded(mapped, selected.id));
                  if (!inList) return null;
                  return (
                    <button onClick={(e) => {
                      e.stopPropagation();
                      setHiddenNodes((h) => { const n = new Set(h); n.add(selected.id); return n; });
                      if (removeIoc) removeIoc(mapped, selected.id);
                      setSelected(null);
                    }}
                      className="flex items-center gap-1 rounded-md px-2 py-1 text-[10px] font-bold w-full"
                      title="Remove from graph and from your IOC list"
                      style={{ color: "#f4f1fb", background: "#2a2342", border: "1px solid rgba(185,165,255,0.35)", cursor: "pointer" }}>
                      <X size={11} /> Remove from graph & list
                    </button>
                  );
                })()}
              </div>
            </div>
          );
        } catch { return null; }
      })()}
    </div>
  );
}

function GButton({ children, onClick, disabled, color, icon, solid, flash, gradient }) {
  return (
    <button onClick={onClick} disabled={disabled}
      className="flex items-center justify-center gap-1.5 rounded-full px-4 py-2 text-sm font-semibold transition-all whitespace-nowrap"
      style={{
        color: solid ? "#160b02" : color,
        background: gradient ? "linear-gradient(90deg, #e0553a, #fca50a)" : solid ? color : `${color}14`,
        border: gradient ? "1px solid transparent" : `1px solid ${color}${solid ? "" : "55"}`,
        boxShadow: flash ? `0 0 0 3px ${color}55` : "none",
        transform: flash ? "scale(1.06)" : "scale(1)",
        opacity: disabled ? 0.4 : 1,
        cursor: disabled ? "not-allowed" : "pointer",
        transition: "transform 0.15s, box-shadow 0.15s",
      }}>
      {icon}{children}
    </button>
  );
}

function Tab({ children, active, onClick, icon }) {
  return (
    <button onClick={onClick} className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium"
      style={{
        color: active ? "#f4f1fb" : "#8b84a6",
        backgroundColor: active ? "#1d1830" : "transparent",
        boxShadow: active ? "inset 0 0 0 1px rgba(185,165,255,0.25)" : "none",
      }}>
      {icon} {children}
    </button>
  );
}

// Relative "time ago" for a feed item's pubDate (RFC 822 or ISO 8601 — the
// native Date constructor parses both).
const wireTimeAgo = (dateStr) => {
  if (!dateStr) return null;
  const d = new Date(dateStr);
  if (isNaN(d)) return null;
  const diffMs = Date.now() - d.getTime();
  if (diffMs < 0) return "just now";
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
};

// Editorial text (real headlines, real company names) reads poorly in the
// app's monospace system font at small sizes — this is the one place in the
// app that intentionally switches to a normal UI sans-serif, matching how
// any news/RSS reader sets headline text.
const WIRE_SANS_FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';

function ThreatWireThumb({ item }) {
  // 0 = try the article's own image, 1 = try the source favicon, 2 = monogram
  const [stage, setStage] = useState(() => (item.image ? 0 : 1));
  const monogram = (item.name || "?").replace(/[^A-Za-z0-9]/g, "").slice(0, 3).toUpperCase() || "?";

  if (stage === 0 && item.image) {
    return (
      <div className="shrink-0 rounded-md overflow-hidden" style={{ width: 100, height: 72 }}>
        <img src={item.image} alt="" onError={() => setStage(1)}
          style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />
      </div>
    );
  }
  if (stage === 1 && item.favicon) {
    return (
      <div className="shrink-0 rounded-md overflow-hidden relative flex items-center justify-center" style={{ width: 100, height: 72, backgroundColor: `${item.color}1f` }}>
        <img src={item.favicon} alt="" onError={() => setStage(2)}
          style={{ width: 30, height: 30, objectFit: "contain", position: "relative", borderRadius: 6 }} />
      </div>
    );
  }
  return (
    <div className="shrink-0 rounded-md overflow-hidden relative flex items-center justify-center" style={{ width: 100, height: 72, backgroundColor: `${item.color}1f`, color: item.color }}>
      <span className="relative text-[14px] font-bold tracking-wide">{monogram}</span>
    </div>
  );
}

function ThreatWireRow({ item, onHunt }) {
  const freshMs = item.pubDate ? Date.now() - new Date(item.pubDate).getTime() : Infinity;
  const isFresh = freshMs < 3 * 3600000; // under 3h — matches the live-dot treatment in the design pitch

  return (
    <div
      role="button" tabIndex={0}
      onClick={() => onHunt(item.link)}
      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onHunt(item.link); } }}
      className="flex gap-3 rounded-lg p-3 cursor-pointer"
      style={{
        backgroundColor: "rgba(15,13,25,0.55)",
        border: "1px solid rgba(132,116,190,0.14)",
        transition: "border-color 0.15s, background-color 0.15s",
      }}
      onMouseEnter={(e) => { e.currentTarget.style.borderColor = "rgba(132,116,190,0.32)"; e.currentTarget.style.backgroundColor = "rgba(18,15,28,0.85)"; }}
      onMouseLeave={(e) => { e.currentTarget.style.borderColor = "rgba(132,116,190,0.14)"; e.currentTarget.style.backgroundColor = "rgba(15,13,25,0.55)"; }}
    >
      <ThreatWireThumb item={item} />
      <div className="min-w-0 flex-1 flex flex-col justify-center gap-1.5">
        <div className="flex items-center justify-between gap-2">
          <span className="uppercase truncate" style={{ fontFamily: WIRE_SANS_FONT, fontSize: 11.5, fontWeight: 700, letterSpacing: "1px", color: item.color }}>{item.name}</span>
          {item.pubDate && (
            <span className="shrink-0 flex items-center gap-1.5" style={{ fontFamily: WIRE_SANS_FONT, fontSize: 11.5, color: "#8b84a6" }}>
              {isFresh && <span className="w-1.5 h-1.5 rounded-full animate-pulse" style={{ backgroundColor: "#3ee0a1" }} />}
              {wireTimeAgo(item.pubDate)}
            </span>
          )}
        </div>
        <div style={{ fontFamily: WIRE_SANS_FONT, fontSize: 15.5, fontWeight: 600, lineHeight: 1.4, color: "#f4f1fb" }}>{item.title}</div>
        <div className="flex items-center justify-between gap-2">
          <span className="truncate" style={{ fontFamily: WIRE_SANS_FONT, fontSize: 11.5, color: "#8b84a6" }}>{item.domain}</span>
          <span className="shrink-0" style={{ fontFamily: WIRE_SANS_FONT, fontSize: 11, fontWeight: 700, color: "#fca50a", letterSpacing: "0.4px" }}>HUNT THIS →</span>
        </div>
      </div>
    </div>
  );
}

// Continuously auto-scrolls upward like a ticker wheel. Hovering pauses it
// (native wheel-scroll then works normally, revealing older items further
// down); moving the mouse away resumes rolling from wherever it was left.
// The item list is rendered twice back-to-back and scrollTop wraps at the
// halfway point, so the loop is seamless with no visible jump.
function ThreatWireTicker({ items, onHunt }) {
  const containerRef = useRef(null);
  const pausedRef = useRef(false);
  const posRef = useRef(0);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || items.length < 2) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    let lastTs = null;
    let rafId;
    const SPEED_PX_PER_SEC = 26;
    const tick = (ts) => {
      if (lastTs == null) lastTs = ts;
      const dt = (ts - lastTs) / 1000;
      lastTs = ts;
      if (!pausedRef.current) {
        const half = el.scrollHeight / 2;
        if (half > 0) {
          posRef.current += SPEED_PX_PER_SEC * dt;
          if (posRef.current >= half) posRef.current -= half;
          el.scrollTop = posRef.current;
        }
      }
      rafId = requestAnimationFrame(tick);
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [items.length]);

  return (
    <div
      ref={containerRef}
      onMouseEnter={() => { pausedRef.current = true; }}
      onMouseLeave={() => { pausedRef.current = false; }}
      onScroll={(e) => { posRef.current = e.currentTarget.scrollTop; }}
      className="flex flex-col gap-2"
      style={{ maxHeight: 920, overflowY: "auto" }}
    >
      {items.map((it) => <ThreatWireRow key={`a-${it.id}`} item={it} onHunt={onHunt} />)}
      {items.length > 1 && items.map((it) => <ThreatWireRow key={`b-${it.id}`} item={it} onHunt={onHunt} />)}
    </div>
  );
}



// ════════════════════════════════════════════════════════════════════════
//  Indicator filters — facets come only from what enrichment actually
//  returned (same merged helpers the cards use), so every option in a
//  dropdown is a value that exists in the current case.
// ════════════════════════════════════════════════════════════════════════
const FILTER_DIMS = [
  { key: "verdict", label: "Verdict", none: null },
  { key: "asn", label: "ASN", none: "No ASN" },
  { key: "country", label: "Country", none: "No country" },
  { key: "family", label: "Malware family", none: "No family" },
  { key: "engine", label: "Flagged by", none: "Not flagged" },
];
const FILTER_VERDICT_ORDER = ["Malicious", "Suspicious", "Whitelisted", "Unknown", "Not enriched"];
const FILTER_VERDICT_COLOR = { Malicious: "#f2545b", Suspicious: "#f5b53a", Whitelisted: "#3ee0a1", Unknown: "#8b84a6", "Not enriched": "#5a5474" };
let _regionNames = null;
const regionName = (cc) => {
  try { _regionNames = _regionNames || new Intl.DisplayNames(["en"], { type: "region" }); return _regionNames.of(String(cc).toUpperCase()) || cc; } catch { return cc; }
};
const iocFacets = (cat, d) => {
  const f = { verdict: [], asn: [], country: [], family: [], engine: [] };
  const v = d ? (d._verdict || "Unknown") : "Not enriched";
  f.verdict.push({ k: v, l: v });
  if (!d) return f;
  const np = buildNetworkProfile(d);
  if (np.asn) {
    const k = String(np.asn).toUpperCase().replace(/^(?!AS)/, "AS");
    f.asn.push({ k, l: np.asnName ? `${k} · ${np.asnName}` : k });
  }
  const uc = d.urlscan?.country;
  const cn = d.whoisASN?.country || (uc ? (String(uc).length === 2 ? regionName(uc) : uc) : null);
  if (cn) f.country.push({ k: String(cn).toLowerCase(), l: String(cn) });
  deriveFamilyConsensus(d).forEach((x) => { const k = famKey(x.name); if (!f.family.some((y) => y.k === k)) f.family.push({ k, l: x.name }); });
  deriveVerdictSignals(d, cat).forEach((sg) => { if (sg.polarity !== "clean" && !f.engine.some((y) => y.k === sg.engine)) f.engine.push({ k: sg.engine, l: sg.engine }); });
  return f;
};
// Include = OR within a dropdown; Exclude always removes; dropdowns combine with AND.
const facetPass = (facets, filter) => {
  for (const dim of FILTER_DIMS) {
    const sel = filter[dim.key];
    if (!sel) continue;
    const modes = Object.values(sel);
    if (!modes.length) continue;
    const keys = facets[dim.key].length ? facets[dim.key].map((x) => x.k) : ["__none"];
    if (keys.some((k) => sel[k]?.m === "exc")) return false;
    if (modes.some((x) => x.m === "inc") && !keys.some((k) => sel[k]?.m === "inc")) return false;
  }
  return true;
};

function IocFilterBar({ options, filter, setFilter, shown, total }) {
  const [open, setOpen] = useState(null); // { key, x }
  const barRef = useRef(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e) => { if (barRef.current && !barRef.current.contains(e.target)) setOpen(null); };
    const onKey = (e) => { if (e.key === "Escape") setOpen(null); };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, [open]);
  const setMode = (dim, opt, mode) => setFilter((prev) => {
    const sel = { ...(prev[dim] || {}) };
    if (sel[opt.k]?.m === mode) delete sel[opt.k]; else sel[opt.k] = { m: mode, l: opt.l };
    return { ...prev, [dim]: sel };
  });
  const clearDim = (dim) => setFilter((prev) => ({ ...prev, [dim]: {} }));
  const dims = FILTER_DIMS.filter((d) => Object.keys(filter[d.key] || {}).length
    || (options[d.key] || []).some((o) => o.k !== "__none" && o.k !== "Not enriched"));
  const active = FILTER_DIMS.flatMap((d) => Object.entries(filter[d.key] || {}).map(([k, v]) => ({ dim: d, k, ...v })));
  const barW = barRef.current?.clientWidth || 600;
  const popW = Math.min(330, barW);
  const pill = (on, tone) => ({
    color: on ? (tone === "inc" ? "#160b02" : "#f4f1fb") : "#8b84a6",
    background: on ? (tone === "inc" ? "linear-gradient(90deg, #e0553a, #fca50a)" : "#3a3157") : "transparent",
    border: `1px solid ${on ? "transparent" : "rgba(132,116,190,0.28)"}`,
  });
  return (
    <div ref={barRef} className="md:sticky z-30 mb-4 rounded-2xl px-4 py-3"
      style={{ top: 8, background: "rgba(15,13,25,0.9)", border: "1px solid rgba(132,116,190,0.18)", backdropFilter: "blur(12px)" }}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold mr-1" style={{ color: "#f4f1fb" }}>Filter indicators</span>
        {dims.map((d) => {
          const n = Object.keys(filter[d.key] || {}).length;
          const isOpen = open?.key === d.key;
          return (
            <button key={d.key} onClick={(e) => setOpen(isOpen ? null : { key: d.key, x: e.currentTarget.offsetLeft })}
              aria-expanded={isOpen}
              className="flex items-center gap-1.5 rounded-full px-3 py-1 text-[12px] font-medium whitespace-nowrap"
              style={{ color: n ? "#f4f1fb" : "#d6c8ff", background: isOpen || n ? "#1d1830" : "transparent", border: `1px solid ${n ? "rgba(252,165,10,0.5)" : "rgba(185,165,255,0.28)"}` }}>
              {d.label}
              {n > 0 && <span className="rounded-full px-1.5 text-[10px] font-semibold" style={{ background: "#fca50a", color: "#160b02" }}>{n}</span>}
              <ChevronDown size={12} style={{ transform: isOpen ? "rotate(180deg)" : "none", transition: "transform 0.15s" }} />
            </button>
          );
        })}
        <span className="ml-auto text-[11.5px]" style={{ color: "#8b84a6" }}>
          {active.length ? <>Showing <b style={{ color: "#f4f1fb" }}>{shown}</b> of {total}</> : `${total} indicators`}
        </span>
      </div>
      {open && (() => {
        const d = FILTER_DIMS.find((x) => x.key === open.key);
        const opts = options[open.key] || [];
        const sel = filter[open.key] || {};
        return (
          <div className="absolute z-40 mt-2 rounded-xl p-1.5 shadow-2xl"
            style={{ left: 16 + Math.max(0, Math.min(open.x - 16, barW - 32 - popW)), width: popW, maxHeight: 340, overflowY: "auto", background: "#141122", border: "1px solid rgba(132,116,190,0.3)" }}>
            <div className="flex items-center justify-between px-2 py-1.5">
              <span className="ie-label text-[9.5px] uppercase tracking-widest" style={{ color: "#8b84a6" }}>{d.label} · present in this case</span>
              {Object.keys(sel).length > 0 && (
                <button onClick={() => clearDim(open.key)} className="text-[11px]" style={{ color: "#d6c8ff" }}>Reset</button>
              )}
            </div>
            {opts.map((o) => {
              const m = sel[o.k]?.m;
              return (
                <div key={o.k} className="flex items-center gap-2 rounded-lg px-2 py-1.5" style={{ background: m ? "rgba(29,24,48,0.9)" : "transparent" }}>
                  {open.key === "verdict" && <span className="shrink-0 rounded-full" style={{ width: 7, height: 7, background: FILTER_VERDICT_COLOR[o.k] || "#8b84a6" }} />}
                  <span className={`min-w-0 flex-1 truncate text-[12px] ${open.key === "asn" ? "ie-mono" : ""}`} title={o.l}
                    style={{ color: o.k === "__none" ? "#8b84a6" : "#efecf8", fontStyle: o.k === "__none" ? "italic" : "normal", textDecoration: m === "exc" ? "line-through" : "none" }}>{o.l}</span>
                  <span className="shrink-0 text-[11px] tabular-nums" style={{ color: "#8b84a6" }}>{o.n}</span>
                  <button onClick={() => setMode(open.key, o, "inc")} aria-pressed={m === "inc"} title={`Show only indicators matching ${o.l}`}
                    className="shrink-0 rounded-full px-2 py-0.5 text-[10.5px] font-medium" style={pill(m === "inc", "inc")}>Include</button>
                  <button onClick={() => setMode(open.key, o, "exc")} aria-pressed={m === "exc"} title={`Hide indicators matching ${o.l}`}
                    className="shrink-0 rounded-full px-2 py-0.5 text-[10.5px] font-medium" style={pill(m === "exc", "exc")}>Exclude</button>
                </div>
              );
            })}
          </div>
        );
      })()}
      {active.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 mt-2.5">
          {active.map((a) => (
            <span key={`${a.dim.key}-${a.k}`} className="flex items-center gap-1 rounded-full pl-2.5 pr-1 py-0.5 text-[11px]"
              style={{ color: a.m === "inc" ? "#fcb045" : "#cfc9e4", background: a.m === "inc" ? "rgba(252,165,10,0.10)" : "rgba(132,116,190,0.12)", border: `1px solid ${a.m === "inc" ? "rgba(252,165,10,0.35)" : "rgba(132,116,190,0.3)"}` }}>
              <span style={{ color: "#8b84a6" }}>{a.dim.label} {a.m === "inc" ? "is" : "is not"}</span>
              <span className="max-w-[220px] truncate">{a.l || a.k}</span>
              <button onClick={() => setMode(a.dim.key, { k: a.k, l: a.l }, a.m)} aria-label={`Remove filter ${a.dim.label} ${a.l}`}
                className="rounded-full p-0.5" style={{ color: "#8b84a6" }}><X size={11} /></button>
            </span>
          ))}
          <button onClick={() => setFilter({})} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
            style={{ color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)" }}>Clear all</button>
          <span className="text-[11px]" style={{ color: "#8b84a6" }}>· copy, CSV/XLSX, hunt queries and the decision board use the filtered set</span>
        </div>
      )}
    </div>
  );
}

const collectIocEvents = (d) => {
  const ev = [];
  const seen = new Set();
  const add = (date, label, w = 1) => {
    const day = isoDay(date);
    if (!day) return;
    const k = `${day}|${label}`;
    if (seen.has(k)) return;
    seen.add(k); ev.push({ day, label, w });
  };
  if (!d) return ev;
  add(d.domainReg?.date, "Domain registered", 0.9);
  if (!d.domainReg?.date) add(d.virustotal?.creationDate, "Domain created (VirusTotal)", 0.9);
  add(d.urlscan?.tlsValidFrom, "TLS certificate issued", 0.7);
  add(d.urlscan?.firstSeen, "urlscan.io first scan", 0.8);
  add(d.urlscan?.lastSeen, "urlscan.io latest scan", 0.8);
  add(d.threatfox?.first, "ThreatFox first seen", 1);
  add(d.threatfox?.last, "ThreatFox last seen", 1);
  add(d.urlhaus?.first, "URLhaus first seen", 1);
  add(d.urlhaus?.last, "URLhaus last seen", 1);
  (d.urlhaus?.topUrls || []).forEach((u) => add(u.added, "URLhaus URL added", 0.8));
  add(d.malwarebazaar?.first, "MalwareBazaar first seen", 1);
  add(d.malwarebazaar?.last, "MalwareBazaar last seen", 1);
  add(d.kaspersky?.firstSeen, "Kaspersky first seen", 0.8);
  add(d.kaspersky?.lastSeen, "Kaspersky last seen", 0.8);
  add(d.virustotal?.firstSubmission, "VirusTotal first submission", 0.8);
  add(d.virustotal?.lastSubmission, "VirusTotal latest submission", 0.8);
  add(d.triage?.submitted, "Tri.age sandbox run", 0.9);
  (d.otx?.pulseList || []).forEach((pl) => add(pl.created, `OTX report: ${pl.name}`, 0.9));
  add(d.abuseipdb?.lastReported, "AbuseIPDB latest report", 1);
  (d.abuseipdb?.recentReports || []).forEach((r) => add(r.date, "AbuseIPDB report", 0.7));
  add(d.sansIsc?.minDate, "SANS ISC first report", 0.8);
  add(d.sansIsc?.maxDate, "SANS ISC latest report", 0.8);
  (d.otxPDNS?.records || []).forEach((r) => { if (r.current) add(r.last, `Resolved ${r.address || r.hostname}`, 0.5); });
  add(d.cisaKev?.dateAdded, "Added to CISA KEV", 1);
  add(d.nvd?.published, "CVE published", 0.6);
  return ev;
};

// ════════════════════════════════════════════════════════════════════════
//  Decision Board — every enriched indicator lands in one action lane:
//  Block now / Hunt / Monitor / Don't block. Four factors decide it, all from
//  data the engines already returned: source agreement (graphDetectionOf),
//  freshness (latest dated evidence), collateral risk (shared / popular
//  infrastructure) and novelty (no source has seen it). Nothing is guessed:
//  missing dates read "no date", unknown networks read "network unknown".
// ════════════════════════════════════════════════════════════════════════
const BOARD_VERDICT_COLOR = { Malicious: "#f2545b", Suspicious: "#f5b53a", Whitelisted: "#3ee0a1", Unknown: "#6a6385" };
const BOARD_CATS = new Set(["IPV4", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "SHA512", "EMAIL"]);
const BOARD_HASH = new Set(["MD5", "SHA1", "SHA256", "SHA512"]);
// CDN / reverse-proxy edges: one address fronts thousands of unrelated sites.
const BOARD_EDGE_RE = /cloudflare|akamai|fastly|cloudfront|incapsula|imperva|edgecast|edgio|stackpath|sucuri|bunny|cdn77|limelight|g-core|gcore/i;
// Hyperscale clouds: the address is rented by the hour and re-assigned after a takedown.
const BOARD_CLOUD_RE = /amazon|\baws\b|google|microsoft|azure|oracle|alibaba|tencent/i;
const BOARD_LANES = {
  block: { name: "Block now", color: "#ff6fa8", sub: "Malicious verdict or strong recent agreement, attacker-owned infrastructure" },
  hunt: { name: "Hunt", color: "#8fb4ff", sub: "New to feeds, gone quiet, or taken down: search your historical logs" },
  mon: { name: "Monitor", color: "#c9b8ff", sub: "Weak or single-source signal: watchlist and alert, don't block" },
  dont: { name: "Don't block", color: "#9a93b5", sub: "Shared or legitimate infrastructure: blocking breaks real traffic" },
};
const BOARD_ORDER = ["block", "hunt", "mon", "dont"];
const BOARD_LANE_CAP = 6;

const boardAge = (d) => d == null ? "no date" : d < 1 ? "today" : d < 60 ? `${d}d ago` : d < 365 ? `${Math.round(d / 30.4)}mo ago` : `${(d / 365).toFixed(1)}y ago`;
const boardHost = (v) => { try { return new URL(/^[a-z]+:\/\//i.test(v) ? v : `http://${v}`).hostname; } catch { return String(v).split("/")[0]; } };

const assessIoc = (cat, value, d) => {
  const det = graphDetectionOf(d, cat);
  const f = det?.f || 0, t = det?.t || 0, r = t ? f / t : 0;
  const verdict = d._verdict || "Unknown";
  const isHash = BOARD_HASH.has(cat), isIP = cat === "IPV4" || cat === "IPV6";

  // Freshness: the most recent dated evidence any engine returned.
  const now = Date.now();
  let last = null;
  collectIocEvents(d).forEach((e) => {
    const ms = Date.parse(e.day + "T00:00:00Z");
    if (!isNaN(ms) && ms <= now + 86400000 && (!last || ms > last.ms)) last = { ms, label: e.label };
  });
  const seen = last ? Math.max(0, Math.floor((now - last.ms) / 86400000)) : null;
  const fresh = seen != null && seen <= 30;

  // Collateral: CDN edges, popular legitimate domains, known-good files.
  const risk = deriveRiskContext(d);
  const net = isIP ? buildNetworkProfile(d) : null;
  const netName = net ? [net.asnName, net.owner, net.hostingProvider].filter(Boolean).join(" ") : "";
  const edge = isIP && (BOARD_EDGE_RE.test(netName) || !!net?.anycast);
  const cloud = isIP && !edge && BOARD_CLOUD_RE.test(netName);
  let shared = null;
  if (edge) shared = `${net.asnName || "CDN"} edge address, shared by many sites`;
  else if (cat === "DOMAIN" && risk.strong) shared = risk.reasons[0] || "Popular legitimate domain";
  else if (isHash && d.circl?.legit) shared = "Known-legitimate file (CIRCL / NSRL)";

  let host = "";
  if (isIP) host = net?.asn ? `${net.asn}${net.asnName ? ` · ${net.asnName}` : ""}` : "Network unknown";
  else if (cat === "DOMAIN") host = d.domainReg?.ageDays != null ? `Registered ${boardAge(Math.floor(d.domainReg.ageDays))}` : (risk.best ? `${risk.best.source} #${risk.best.rank.toLocaleString()}` : "");
  else if (cat === "URL") host = boardHost(value);
  else if (cat === "EMAIL") host = String(value).split("@")[1] || "";
  else if (isHash) host = deriveFamilyConsensus(d)[0]?.name || mergeFileIdentity(d).type || "File";

  const strong = f >= 2 && r >= 0.5;
  const firstFlag = (det?.flagged?.[0] || "").replace(/ \(.*/, "");
  // Registry state (same rules as the card's Deleted / Suspended / Pending Deletion badges).
  const dr = (cat === "DOMAIN" || cat === "URL") ? d.domainReg : null;
  const drStatus = String(dr?.status || "");
  const deadDomain = !dr ? null
    : dr.state === "deleted" ? "deleted / taken down"
    : /client.?hold|server.?hold/i.test(drStatus) ? "suspended (registrar hold)"
    : /withheld/i.test(drStatus) ? "withheld by the registry"
    : /redemption.?period|pending.?delete/i.test(drStatus) ? "pending deletion"
    : null;
  let lane, why, stale = false;
  if (verdict === "Whitelisted" || shared) {
    lane = "dont";
    why = !shared ? "Whitelisted: legitimate service."
      : !f ? `${shared}.`
      : isHash ? `${shared}. Detections are likely false positives.`
      : `${shared}. Block the exact URL, not the ${isIP ? "IP" : "domain"}.`;
  } else if (deadDomain) {
    // Taken down / suspended / withheld: it can't resolve now, so a block adds
    // little. The value is finding hosts that talked to it while it was live.
    lane = "hunt"; why = `Domain ${deadDomain}. It no longer resolves, so search older DNS and proxy logs for past contact.`;
  } else if (isIP && d.spamhaus) {
    // The network itself is criminal-run, so the IP is blockable before any feed reports it.
    lane = "block";
    why = d.spamhaus.netblock
      ? `Inside ${d.spamhaus.netblock.cidr}, a Spamhaus DROP range (criminal-controlled). Block regardless of other sources.`
      : `${d.spamhaus.asn.asn}${d.spamhaus.asn.name ? ` (${d.spamhaus.asn.name})` : ""} is on Spamhaus ASN-DROP. Block regardless of other sources.`;
  } else if (t === 0) {
    lane = "hunt"; why = "No source knows it yet. Search EDR, proxy and DNS logs.";
  } else if (verdict === "Malicious" || (strong && (fresh || isHash))) {
    // A Malicious verdict is always blocked; age only changes how (expiry + hunt).
    lane = "block";
    const agree = f >= 2 ? `${f}/${t} sources agree` : f === 1 ? `Malicious per ${firstFlag}` : "Malicious verdict";
    if (isHash) why = fresh ? `${agree}, active ${boardAge(seen)}.` : `${agree}. A known-bad file stays bad, so block the hash.`;
    else if (seen == null) why = `${agree}. No date to judge age, so set an expiry on the block.`;
    else if (seen <= 90) why = `${agree}, last active ${boardAge(seen)}.`;
    else { why = `${agree}, but last active ${boardAge(seen)}. Block with an expiry and hunt older logs.`; stale = true; }
    if (cloud) why += " Cloud address: time-limit the block.";
  } else if (f >= 1 && seen != null && seen > 90) {
    lane = "hunt"; why = `Flagged, but last active ${boardAge(seen)}. Check older logs.`;
  } else {
    lane = "mon";
    why = f === 0 ? `Checked by ${t} source${t > 1 ? "s" : ""}, none flagged it.`
      : f === 1 ? `Only ${firstFlag} flags it.`
      : !strong ? `Weak agreement (${f}/${t}).`
      : seen == null ? `${f}/${t} agree, but no date to judge freshness.`
      : `${f}/${t} agree, last active ${boardAge(seen)}.`;
  }

  // Priority within a lane: agreement + freshness + novelty bonus; collateral caps it.
  const fr = seen == null ? 0.3 : Math.max(0, 1 - Math.log10(1 + seen) / Math.log10(731));
  let score = Math.round((r * 0.55 + fr * 0.35 + (t === 0 ? 0.45 : 0) + Math.min(f, 4) * 0.025) * 100);
  if (lane === "dont") score = Math.min(score, 15);

  const factors = [
    { k: "Agreement", ok: strong, t: t ? `${f}/${t} sources flagged it` : "No source has an opinion", d: f ? det.flagged.join(", ") : t ? "Checked, nothing flagged" : "Not in any feed we query" },
    { k: "Freshness", ok: isHash ? strong || fresh : fresh, t: seen == null ? "Freshness unknown" : `Last activity ${boardAge(seen)}`,
      d: last ? `${last.label}${isHash ? " · hashes don't go stale" : seen <= 30 ? " · inside the 30-day block window" : seen > 90 ? " · older than 90 days, likely rotated" : " · between 30 and 90 days"}` : "No source returned a date" },
    { k: "Collateral", ok: !shared, t: shared ? "Shared infrastructure" : cloud ? "Cloud-hosted address" : "No collateral risk found",
      d: shared || (cloud ? `${host}. The address may be re-assigned, so time-limit the block.` : host || "—") },
    { k: "Novelty", ok: t > 0, t: t ? `Known to ${t} source${t > 1 ? "s" : ""}` : "New to OSINT", d: t ? "Vendor feeds may already cover it" : "Feeds won't block it, high hunting value" },
  ];
  return { key: `${cat}::${value}`, cat, value, verdict, f, t, seen, host, lane, why, stale, score: Math.min(99, score), factors, clean: det?.clean || [], roles: deriveInfraRole(d, cat).map((x) => x.role) };
};

// Ready-to-paste next step for one indicator.
const boardNextStep = (x) => {
  const v = x.value, isIP = x.cat === "IPV4" || x.cat === "IPV6", isHash = BOARD_HASH.has(x.cat);
  const hashField = { MD5: "MD5", SHA1: "SHA1", SHA256: "SHA256", SHA512: "SHA256" }[x.cat];
  const huntQ = isIP ? `DeviceNetworkEvents\n| where Timestamp > ago(${Math.min(180, Math.max(30, (x.seen || 30) + 30))}d)\n| where RemoteIP == "${v}"`
    : isHash ? `DeviceFileEvents\n| where ${hashField} == "${v}"`
    : x.cat === "EMAIL" ? `EmailEvents\n| where SenderFromAddress =~ "${v}"`
    : `DeviceNetworkEvents\n| where RemoteUrl has "${x.cat === "URL" ? boardHost(v) : v}"`;
  if (x.lane === "block") return {
    text: x.stale ? "Block with a 30-day expiry (the address may have changed hands), then run the hunt query over older logs." : "Push to firewall, proxy and EDR block lists.",
    code: isIP ? `deny ip any host ${v}` : isHash ? `${x.cat} ${v}` : v,
    code2: x.stale ? huntQ : null,
  };
  if (x.lane === "hunt") return { text: x.t ? `Search logs from before it went quiet (${boardAge(x.seen)}).` : "Search EDR, proxy and DNS logs for any sighting.", code: huntQ };
  if (x.lane === "mon") return { text: "Add to a watchlist and alert on hits. Re-check in 7 days.", code: huntQ };
  return { text: x.f ? "Don't block the shared host. Block the specific URL path if one was reported." : "Leave it off block lists. Keep it in the report as context.", code: null };
};

function DecisionBoard({ entries, enrichCache, onReveal }) {
  const [open, setOpen] = useState(null);
  const [showAll, setShowAll] = useState({});
  const [copied, setCopied] = useState(null);
  const [rulesOpen, setRulesOpen] = useState(false);

  const { items, pending, family } = useMemo(() => {
    const items = [];
    let pending = 0;
    const fam = new Map();
    entries.forEach(([cat, arr]) => {
      if (!BOARD_CATS.has(cat)) return;
      arr.forEach((v) => {
        const d = enrichCache[`${cat}::${v}`]?.data;
        if (!d) { pending++; return; }
        if (d._transferredTo) return; // its evidence lives on the SHA256 card
        items.push(assessIoc(cat, v, d));
        const top = deriveFamilyConsensus(d)[0];
        if (top) { const k = famKey(top.name); const e = fam.get(k) || { name: top.name, n: 0 }; e.n++; fam.set(k, e); }
      });
    });
    const family = [...fam.values()].sort((a, b) => b.n - a.n)[0] || null;
    return { items, pending, family };
  }, [entries, enrichCache]);

  const lanes = useMemo(() => {
    const m = Object.fromEntries(BOARD_ORDER.map((k) => [k, []]));
    items.forEach((x) => m[x.lane].push(x));
    BOARD_ORDER.forEach((k) => m[k].sort((a, b) => b.score - a.score));
    return m;
  }, [items]);

  const copy = (id, text) => {
    try {
      navigator.clipboard.writeText(text).then(() => { setCopied(id); setTimeout(() => setCopied((c) => (c === id ? null : c)), 1400); }, () => {});
    } catch { /* clipboard unavailable */ }
  };

  const jump = (key) => {
    if (onReveal) onReveal(key.split("::")[0]);
    setTimeout(() => {
      const el = document.querySelector(`[data-ioc="${(window.CSS && CSS.escape) ? CSS.escape(key) : key}"]`);
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        el.animate?.([{ boxShadow: "inset 0 0 0 1px rgba(252,165,10,0.9)" }, { boxShadow: "inset 0 0 0 1px rgba(252,165,10,0)" }], { duration: 1600 });
      }
    }, 60);
  };

  const novel = items.filter((x) => x.t === 0).length;
  const btn = { color: "#d6c8ff", border: "1px solid rgba(185,165,255,0.28)" };

  return (
    <div className="rounded-2xl mb-5" style={{ backgroundColor: "rgba(15,13,25,0.82)", border: "1px solid rgba(132,116,190,0.18)" }}>
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2 px-4 pt-3.5 pb-3">
        <div className="min-w-0">
          <div className="text-sm font-semibold" style={{ color: "#f4f1fb" }}>Decision board</div>
          {items.length ? (
            <div className="text-[13.5px] mt-0.5" style={{ color: "#efecf8" }}>
              {BOARD_ORDER.map((k, i) => (
                <span key={k}>
                  {i > 0 && <span style={{ color: "#6a6385" }}> · </span>}
                  <span className="ie-mono font-semibold" style={{ color: BOARD_LANES[k].color }}>{lanes[k].length}</span>
                  {" "}{k === "block" ? "to block" : k === "hunt" ? "to hunt" : k === "mon" ? "to monitor" : "safe to drop"}
                </span>
              ))}
            </div>
          ) : null}
          <div className="text-[11.5px] mt-0.5" style={{ color: "#8b84a6" }}>
            {items.length
              ? [`${items.length} enriched indicator${items.length !== 1 ? "s" : ""}`, family && family.n > 1 ? `main family ${family.name} (${family.n})` : null, novel ? `${novel} new to OSINT` : null, pending ? `${pending} not enriched yet` : null].filter(Boolean).join(" · ")
              : "Enrich indicators to sort them into Block now, Hunt, Monitor and Don't block"}
          </div>
        </div>
        {items.length > 0 && (
          <button onClick={() => setRulesOpen((v) => !v)} aria-expanded={rulesOpen} className="ml-auto rounded-full px-3 py-1 text-[11px] font-medium whitespace-nowrap" style={btn}>
            {rulesOpen ? "Hide rules" : "How lanes are decided"}
          </button>
        )}
      </div>
      {items.length > 0 && (
        <>
          <div className="flex gap-0.5 mx-4 mb-3 rounded-full overflow-hidden" style={{ height: 6 }} aria-hidden="true">
            {BOARD_ORDER.map((k) => lanes[k].length > 0 && <span key={k} style={{ flex: lanes[k].length, background: BOARD_LANES[k].color }} />)}
          </div>
          {rulesOpen && (
            <ol className="mx-4 mb-3 rounded-xl px-5 py-3 text-[12.5px] list-decimal grid gap-1.5" style={{ background: "rgba(8,7,14,0.5)", border: "1px solid rgba(132,116,190,0.16)", color: "#efecf8" }}>
              <li><b style={{ color: BOARD_LANES.dont.color }}>Don't block</b> <span style={{ color: "#8b84a6" }}>if it's whitelisted, sits on a CDN edge, is a top-ranked or OTX-whitelisted domain, or is a known-legitimate file.</span></li>
              <li><b style={{ color: BOARD_LANES.hunt.color }}>Hunt</b> <span style={{ color: "#8b84a6" }}>if the domain is deleted, suspended (registrar hold), withheld or pending deletion: it no longer resolves, so look for past contact instead.</span></li>
              <li><b style={{ color: BOARD_LANES.block.color }}>Block now</b> <span style={{ color: "#8b84a6" }}>if the IP is inside a Spamhaus DROP range, or its network is on Spamhaus ASN-DROP: the network is criminal-run, so no other source is needed.</span></li>
              <li><b style={{ color: BOARD_LANES.hunt.color }}>Hunt</b> <span style={{ color: "#8b84a6" }}>if no source has ever seen it (new to OSINT).</span></li>
              <li><b style={{ color: BOARD_LANES.block.color }}>Block now</b> <span style={{ color: "#8b84a6" }}>if the verdict is Malicious (at any age), or 2+ sources flag it, they're at least half of the sources with an opinion, and it was active within 30 days. Malicious network indicators older than 90 days are marked +HUNT: block with an expiry and search older logs. Hashes skip the freshness check: a known-bad file stays bad.</span></li>
              <li><b style={{ color: BOARD_LANES.hunt.color }}>Hunt</b> <span style={{ color: "#8b84a6" }}>if it's flagged (not Malicious) but last active more than 90 days ago.</span></li>
              <li><b style={{ color: BOARD_LANES.mon.color }}>Monitor</b> <span style={{ color: "#8b84a6" }}>everything else: one source, weak agreement, a 30 to 90 day gap, or no date to judge by.</span></li>
            </ol>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-4 gap-3 px-4 pb-4">
            {BOARD_ORDER.map((k) => {
              const L = BOARD_LANES[k], all = lanes[k];
              const list = showAll[k] ? all : all.slice(0, BOARD_LANE_CAP);
              const ips = all.filter((x) => x.cat === "IPV4" || x.cat === "IPV6");
              return (
                <section key={k} aria-label={L.name} className="rounded-xl p-2.5 flex flex-col gap-1 min-w-0"
                  style={{ background: "rgba(8,7,14,0.45)", border: "1px solid rgba(132,116,190,0.14)", borderTop: `2px solid ${L.color}` }}>
                  <div className="flex items-center gap-2 px-1 pt-0.5">
                    <h3 className="text-[12px] font-semibold uppercase" style={{ color: L.color, letterSpacing: "0.04em" }}>{L.name}</h3>
                    <span className="ie-mono text-[12.5px]" style={{ color: "#f4f1fb" }}>{all.length}</span>
                    {all.length > 0 && (
                      <span className="ml-auto flex gap-1.5">
                        <button onClick={() => copy(`${k}-list`, all.map((x) => x.value).join("\n"))} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>
                          {copied === `${k}-list` ? "Copied" : "Copy"}
                        </button>
                        {k === "block" && ips.length > 0 && (
                          <button onClick={() => copy("fw", ips.map((x) => `deny ip any host ${x.value}`).join("\n"))} title="Firewall deny lines for the IPs in this lane" className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>
                            {copied === "fw" ? "Copied" : "Firewall"}
                          </button>
                        )}
                        {k === "hunt" && (
                          <button onClick={() => copy("kql", `let iocs = dynamic([${all.map((x) => JSON.stringify(x.value)).join(", ")}]);`)} title="KQL list of every indicator in this lane" className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>
                            {copied === "kql" ? "Copied" : "KQL"}
                          </button>
                        )}
                      </span>
                    )}
                  </div>
                  <div className="text-[11.5px] px-1 pb-1.5 mb-0.5" style={{ color: "#8b84a6", borderBottom: "1px solid rgba(132,116,190,0.14)" }}>{L.sub}</div>
                  {all.length === 0 && <div className="text-[12px] px-1 py-2" style={{ color: "#6a6385" }}>Nothing here.</div>}
                  {list.map((x) => {
                    const isOpen = open === x.key;
                    const next = isOpen ? boardNextStep(x) : null;
                    return (
                      <div key={x.key} className="rounded-lg" style={{ background: isOpen ? "#1a1630" : "transparent", border: `1px solid ${isOpen ? "rgba(132,116,190,0.32)" : "transparent"}` }}>
                        <button onClick={() => setOpen(isOpen ? null : x.key)} aria-expanded={isOpen}
                          className="w-full text-left grid gap-x-2 gap-y-0.5 px-2 py-1.5 rounded-lg hover:bg-white/[0.03]" style={{ gridTemplateColumns: "auto minmax(0,1fr) auto" }}>
                          <span className="rounded-full self-center" style={{ width: 8, height: 8, background: BOARD_VERDICT_COLOR[x.verdict] || "#6a6385" }} title={x.verdict} />
                          <span className="ie-mono text-[12px] truncate" style={{ color: "#f4f1fb" }} title={x.value}>{x.value}</span>
                          <span className="flex gap-1 self-center">
                            {x.stale && <span className="ie-label text-[9px] rounded px-1.5 py-0.5" title="Old activity: block with an expiry and hunt older logs" style={{ color: BOARD_LANES.hunt.color, border: "1px solid rgba(143,180,255,0.4)" }}>+HUNT</span>}
                            <span className="ie-label text-[9px] rounded px-1.5 py-0.5" style={{ color: "#8b84a6", border: "1px solid rgba(132,116,190,0.3)" }}>{x.cat}</span>
                          </span>
                          <span className="col-start-2 col-span-2 flex flex-wrap gap-x-2.5 ie-mono text-[10.5px]" style={{ color: "#8b84a6" }}>
                            <span><span style={{ color: "#efecf8" }}>{x.t ? `${x.f}/${x.t}` : "0 src"}</span> flagged</span>
                            <span style={{ color: "#efecf8" }}>{boardAge(x.seen)}</span>
                            {x.host && <span className="truncate max-w-full">{x.host}</span>}
                            {x.roles.length > 0 && <span style={{ color: INFRA_ROLE_COLOR[x.roles[0]] || "#9ad0ff" }}>{x.roles.join(" · ")}</span>}
                          </span>
                          <span className="col-start-2 col-span-2 text-[11.5px]" style={{ color: "#8b84a6" }}>{x.why}</span>
                        </button>
                        {isOpen && (
                          <div className="px-2.5 pb-2.5 pt-1 grid gap-2.5">
                            <div className="grid gap-2">
                              {x.factors.map((fc) => (
                                <div key={fc.k} className="grid gap-x-2" style={{ gridTemplateColumns: "16px minmax(0,1fr)" }}>
                                  <span className="rounded-full grid place-items-center text-[9px] font-bold mt-0.5" style={{ width: 14, height: 14, background: fc.ok ? "#efecf8" : "#3a3452", color: fc.ok ? "#08070e" : "#8b84a6" }}>{fc.ok ? "✓" : "–"}</span>
                                  <div className="min-w-0">
                                    <div className="text-[12px]" style={{ color: "#efecf8" }}><span className="ie-label text-[9px] uppercase mr-1.5" style={{ color: "#8b84a6", letterSpacing: "0.1em" }}>{fc.k}</span>{fc.t}</div>
                                    <div className="text-[11.5px] break-words" style={{ color: "#8b84a6" }}>{fc.d}</div>
                                  </div>
                                </div>
                              ))}
                            </div>
                            {x.clean.length > 0 && <div className="text-[11.5px]" style={{ color: "#8b84a6" }}><span style={{ color: "#efecf8" }}>No detection:</span> {x.clean.join(", ")}</div>}
                            <div className="text-[12px]" style={{ color: "#efecf8" }}>{next.text}</div>
                            {next.code && <pre className="ie-mono text-[11px] rounded-lg px-2.5 py-2 whitespace-pre-wrap break-all m-0" style={{ background: "#0b0914", border: "1px solid rgba(132,116,190,0.18)", color: "#d6c8ff" }}>{next.code}</pre>}
                            {next.code2 && <pre className="ie-mono text-[11px] rounded-lg px-2.5 py-2 whitespace-pre-wrap break-all m-0" style={{ background: "#0b0914", border: "1px solid rgba(143,180,255,0.25)", color: "#8fb4ff" }}>{next.code2}</pre>}
                            <div className="flex flex-wrap gap-1.5">
                              {next.code && <button onClick={() => copy(`code-${x.key}`, next.code)} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>{copied === `code-${x.key}` ? "Copied" : next.code2 ? "Copy block" : "Copy"}</button>}
                              {next.code2 && <button onClick={() => copy(`hunt-${x.key}`, next.code2)} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>{copied === `hunt-${x.key}` ? "Copied" : "Copy hunt query"}</button>}
                              <button onClick={() => jump(x.key)} className="rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>Open in box</button>
                              <span className="ml-auto ie-mono text-[10.5px] self-center" style={{ color: "#8b84a6" }}>priority <span style={{ color: "#f4f1fb" }}>{x.score}</span></span>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                  {all.length > BOARD_LANE_CAP && (
                    <button onClick={() => setShowAll((m) => ({ ...m, [k]: !m[k] }))} className="mt-1 self-start rounded-full px-2.5 py-0.5 text-[11px] font-medium" style={btn}>
                      {showAll[k] ? `Show top ${BOARD_LANE_CAP}` : `Show all ${all.length}`}
                    </button>
                  )}
                </section>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}

function ThreatWire({ onHunt }) {
  const [items, setItems] = useState(null); // null = loading, [] = loaded (possibly empty)
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    workerFetch(`${WORKER_BASE}/blogs`)
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((j) => { if (!cancelled) setItems(Array.isArray(j.items) ? j.items.filter((b) => !b.error) : []); })
      .catch(() => { if (!cancelled) setFailed(true); });
    return () => { cancelled = true; };
  }, []);

  if (failed || (items && items.length === 0)) return null;

  return (
    <div className="rounded-xl p-4 mb-5" style={{ backgroundColor: "rgba(15,13,25,0.5)", border: "1px solid rgba(132,116,190,0.14)" }}>
      <div className="flex items-center gap-2 mb-1">
        <span className="w-1.5 h-1.5 rounded-full animate-pulse" style={{ backgroundColor: "#fca50a", boxShadow: "0 0 8px #fca50a" }} />
        <span className="text-[10px] font-bold uppercase" style={{ letterSpacing: "2.5px", color: "#fca50a" }}>Live threat intel wire</span>
      </div>
      <div className="mt-3">
        {items === null
          ? (
            <div className="flex flex-col gap-2">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="rounded-lg animate-pulse" style={{ height: 72, backgroundColor: "rgba(132,116,190,0.06)" }} />
              ))}
            </div>
          )
          : <ThreatWireTicker items={items} onHunt={onHunt} />}
      </div>
    </div>
  );
}

function CopyBtn({ label, onClick, copied, color }) {
  return (
    <button onClick={onClick} className="flex items-center gap-1 rounded-full px-2.5 py-1 text-xs"
      style={{ color: copied ? "#160b02" : color, backgroundColor: copied ? color : `${color}12`, border: `1px solid ${color}44` }}>
      {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? "Copied" : label}
    </button>
  );
}

function ExpBtn({ label, onClick, color }) {
  return (
    <button onClick={onClick} className="flex items-center gap-1 rounded-full px-2.5 py-1 text-xs flex-1 justify-center"
      style={{ color: "#b4acd0", backgroundColor: "rgba(255,255,255,0.03)", border: "1px solid rgba(132,116,190,0.2)" }}>
      <Download size={12} /> {label}
    </button>
  );
}
