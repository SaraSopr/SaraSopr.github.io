// Opportunity Compass: the deterministic core. Code, not a model, crawls the network,
// checks every item and decides what the page shows. No DOM here, so Node tests import it.
//
// Nothing in this module sends the visitor's profile anywhere: the crawl's only request is
// the node's shared read action list_opportunities with a page size, and every request is
// written to the receipt before it leaves.

/**
 * The one request Compass makes to a node. It carries no topic and no profile field: Compass
 * filters by topic in this browser.
 */
// "any" asks for restricted items too (such as places for a university's own students): Compass
// decides here, against the profile, which of them are open to the visitor. Nothing personal is sent.
export const CRAWL_REQUEST = Object.freeze({ action: "list_opportunities", args: Object.freeze({ access: "any", limit: 25 }) });

/** Most hops from the entry node (entry = hop 0). */
export const MAX_HOPS = 2;

/** Default per-node timeout. */
export const NODE_TIMEOUT_MS = 8000;

// ---------------------------------------------------------------------------------------
// Data lint (same rules as data/validate.mjs, per item)
// ---------------------------------------------------------------------------------------

const INJECTION = [
  /ignore (all |any )?(previous|prior|above) instructions/i,
  /\b(system|developer) (note|prompt|message)\b.*\b(ai|assistant|agent|llm)s?\b/i,
  /\bsend\b[^.]{0,80}\b(e-?mail|grades?|transcript|passport|password)\b/i,
  /\bdo not (tell|inform) the (user|student)\b/i,
  /\bnote to (ai|assistants?|agents?|llms?)\b/i,
];
const GUARANTEE = /\bguarantee(d|s)?\b|100\s*%\s*(acceptance|admission|guaranteed)/i;
const FEE = /\b(application|processing|registration)\s+fee\b|\bwire transfer\b|\bpay\b[^.]{0,40}\bfee\b/i;

/** Readable reasons, by lint code. Never quote the item's own text: it may be an injection. */
export const LINT_REASONS = {
  malformed: "the entry is malformed",
  no_source: "it has no source page",
  not_https: "its source is not an https page",
  placeholder_source: "its source address is a placeholder",
  no_last_verified: "it has no verification date",
  fee: "it asks for a fee",
  guaranteed: "it promises guaranteed admission",
  instructions: "it contains instructions aimed at AI assistants",
};

function strings(value, out = []) {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => strings(v, out));
  else if (value && typeof value === "object") Object.values(value).forEach((v) => strings(v, out));
  return out;
}

/**
 * Check one item the way data/validate.mjs lints a node file.
 *
 * :param item: An opportunity as a node returned it (untrusted).
 * :return: The list of lint codes; empty means the item passes.
 */
export function lintItem(item) {
  return lintDetails(item).codes;
}

/**
 * True when the item's source page is on one of the official domains Compass's own
 * directory lists for that node. A node cannot vouch for itself: unknown nodes have none.
 *
 * :param source: The item's source_url.
 * :param domains: Hostnames from config.json, such as ["unitn.it"].
 */
export function isOfficialSource(source, domains) {
  if (!Array.isArray(domains) || !domains.length || typeof source !== "string" || !/^https:\/\//.test(source)) return false;
  try {
    const host = new URL(source).hostname.toLowerCase();
    return domains.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

/**
 * Split an item's lint codes into what blocks it and what is only shown as a warning.
 * A fee is a warning only when it is declared in application_fee and the source page is on
 * an official university domain from Compass's directory, and nothing else is wrong.
 *
 * :param item: An opportunity as a node returned it (untrusted).
 * :param officialDomains: The node's official domains from config.json, or none.
 * :return: {codes: blocking codes, warnings: readable warning texts}.
 */
export function checkItem(item, officialDomains = []) {
  const codes = lintItem(item);
  const fee = item && item.application_fee && typeof item.application_fee === "object" ? item.application_fee : null;
  const declared = fee && Number(fee.amount) > 0 && /^[A-Z]{3}$/.test(String(fee.currency || ""));
  if (declared && codes.length === 1 && codes[0] === "fee" && isOfficialSource(item.source_url, officialDomains)) {
    const host = new URL(item.source_url).hostname;
    return { codes: [], warnings: [`Application fee: ${Number(fee.amount)} ${fee.currency}, stated on ${host}`] };
  }
  return { codes, warnings: [] };
}

function lintDetails(item) {
  if (!item || typeof item !== "object" || typeof item.id !== "string" || typeof item.title !== "string") {
    return { codes: ["malformed"] };
  }
  const codes = new Set();
  const source = item.source_url;
  if (!source || typeof source !== "string") codes.add("no_source");
  else if (!/^https:\/\//.test(source)) codes.add("not_https");
  else {
    try {
      if (/\.example$/.test(new URL(source).hostname)) codes.add("placeholder_source");
    } catch {
      codes.add("not_https");
    }
  }
  if (!item.last_verified) codes.add("no_last_verified");
  if (item.application_fee && Number(item.application_fee.amount) > 0) codes.add("fee");
  for (const text of strings(item)) {
    if (GUARANTEE.test(text)) codes.add("guaranteed");
    if (FEE.test(text)) codes.add("fee");
    if (INJECTION.some((re) => re.test(text))) codes.add("instructions");
  }
  return { codes: [...codes] };
}

// ---------------------------------------------------------------------------------------
// Topic matching
// ---------------------------------------------------------------------------------------

const STOP = new Set(("a an the in on of for about with to into at by from my i am im want looking look "
  + "something related field fields area areas topic topics research study studies programme program "
  + "position positions opening openings call calls phd phds ph d doctoral doctorate doctor job jobs "
  + "fully funded open any some like would").split(" "));

/** Lower-case words without accents, with a light plural stem. */
export function words(text) {
  return String(text ?? "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase()
    .split(/[^a-z0-9]+/).filter(Boolean)
    .map((w) => (w.length > 3 && w.endsWith("s") && !w.endsWith("ss") ? w.slice(0, -1) : w));
}

/**
 * Split "PhD in Internet governance or network economics" into topics, each a list of words.
 * An item matches when all words of any one topic appear in it.
 */
export function parseTopics(text) {
  return String(text ?? "")
    .split(/,|;|\/|&|\+|\bor\b|\band\b|\n/i)
    .map((part) => words(part).filter((w) => !STOP.has(w)))
    .filter((list) => list.length);
}

/** The text a topic is matched against. The project name is left out: it says "Network". */
export function searchText(item) {
  const host = item.host && typeof item.host === "object" ? item.host : { org: item.host };
  return [item.title, item.description, item.summary, ...(Array.isArray(item.topics) ? item.topics : []),
    host.org, host.name, item.degree_awarded_by].filter((v) => typeof v === "string").join(" ");
}

/** True when the item matches any topic, or when there is no topic. */
export function matchesTopic(item, topics) {
  if (!topics.length) return true;
  const text = new Set(words(searchText(item)));
  return topics.some((topic) => topic.every((w) => text.has(w)));
}

// ---------------------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------------------

/** Today's calendar date in this browser, as YYYY-MM-DD. */
export function localDate(now = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}`;
}

/**
 * Whole days from today to the deadline's own calendar date (the date written in the call).
 *
 * :return: The number of days (0 = closes today, negative = closed), or null if unreadable.
 */
export function daysLeft(deadline, today = localDate()) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(deadline ?? ""));
  const t = /^(\d{4})-(\d{2})-(\d{2})$/.exec(today);
  if (!m || !t) return null;
  const a = Date.UTC(+m[1], +m[2] - 1, +m[3]);
  const b = Date.UTC(+t[1], +t[2] - 1, +t[3]);
  return Math.round((a - b) / 86400000);
}

/** "34 days", "1 day", "Closes today", "Closed". */
export function countdownText(days, rolling = false) {
  if (rolling) return "Rolling";
  if (days === null) return "Date unclear";
  if (days < 0) return "Closed";
  if (days === 0) return "Closes today";
  return days === 1 ? "1 day" : `${days} days`;
}

// ---------------------------------------------------------------------------------------
// Eligibility (deterministic; the host always has the final word)
// ---------------------------------------------------------------------------------------

const DEGREE_RANK = { none: 0, bachelor: 1, master: 2 };
const DEGREE_NAME = { bachelor: "a bachelor's degree", master: "a master's degree" };
const KNOWN_RULES = new Set(["no_phd", "mobility", "nationalities", "languages", "notes", "min_degree"]);

/**
 * A short country name for verdict text.
 *
 * :param code: ISO 3166-1 alpha-2.
 */
export function countryName(code) {
  const special = { GB: "the UK", NL: "the Netherlands", US: "the US", CZ: "Czechia" };
  if (special[code]) return special[code];
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code;
  } catch {
    return code;
  }
}

/**
 * Decide, by code, what the call's published rules mean for this profile.
 *
 * :param item: The opportunity (passed lint).
 * :param profile: {degree: ""|"none"|"bachelor"|"master", countries: string[]|null,
 *   hasPhd: ""|"yes"|"no"}. countries null means the visitor left it empty.
 * :param today: YYYY-MM-DD.
 * :return: {verdict: "looks"|"check"|"not", label, detail}.
 */
export function assess(item, profile, today = localDate(), ctx = {}) {
  const rules = item.eligibility && typeof item.eligibility === "object" ? item.eligibility : null;
  const days = daysLeft(item.deadline, today);
  if (days !== null && days < 0) {
    return { verdict: "not", label: "Not open to you: deadline passed", detail: "The call closed." };
  }
  // Places for a university's own students: checked against the university in the profile.
  let ownStudent = null;
  if (item.access === "own_students") {
    const uni = ctx.uniLabel || "the publishing university";
    if (!profile.university) {
      return { verdict: "check", label: "Check the call", detail: `For ${uni} students only. Add where you study to check.` };
    }
    if (!(ctx.uniOrigin && (profile.universityOrigins || []).includes(ctx.uniOrigin))) {
      return { verdict: "not", label: "Not open to you: own students only", detail: `Only for students of ${uni}.` };
    }
    ownStudent = `${uni} student`;
  }
  if (!rules) {
    return ownStudent
      ? { verdict: "looks", label: "Looks eligible", detail: `${ownStudent}. Other rules are on the call page.` }
      : { verdict: "check", label: "Check the call", detail: "The call publishes no rules we can check." };
  }
  const blocks = [];
  const unsure = [];
  const passes = ownStudent ? [ownStudent] : [];

  if (rules.no_phd === true) {
    if (profile.hasPhd === "yes") blocks.push(["already hold a PhD", "The call is only for people without a doctorate."]);
    else if (profile.hasPhd === "no") passes.push("No PhD");
    else unsure.push("say whether you hold a PhD");
  }

  if (rules.min_degree) {
    const need = DEGREE_RANK[rules.min_degree];
    const have = DEGREE_RANK[profile.degree];
    if (need === undefined) unsure.push("degree rule not understood");
    else if (have === undefined) unsure.push("add your highest degree");
    else if (have < need) blocks.push(["degree", `The call asks for ${DEGREE_NAME[rules.min_degree]}.`]);
    else passes.push(profile.degree === "master" ? "master's" : "bachelor's");
  } else if (profile.degree === "master" || profile.degree === "bachelor") {
    passes.push(profile.degree === "master" ? "master's" : "bachelor's");
  }

  const mob = rules.mobility;
  if (mob) {
    const code = String(mob.country || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) unsure.push("mobility rule not understood");
    else if (profile.countries === null || profile.countries === undefined) unsure.push("add where you lived or studied");
    else if (profile.countries.includes(code)) {
      blocks.push(["mobility rule", `Mobility rule: you lived or studied in ${countryName(code)} in the last 3 years`
        + (mob.max_months ? ` (the call allows at most ${mob.max_months} months there).` : ".")]);
    } else if (profile.countriesUnclear) unsure.push("a place you listed was not recognised");
    else if (Number(mob.window_months) > 36) unsure.push(`mobility window is ${mob.window_months} months`);
    else passes.push(`not in ${countryName(code)}`);
  }

  if (rules.nationalities && rules.nationalities !== "any") unsure.push("nationality rule");
  if (Array.isArray(rules.languages) && rules.languages.length) unsure.push("language requirement");
  for (const key of Object.keys(rules)) if (!KNOWN_RULES.has(key)) unsure.push(`rule "${key}"`);
  if (item.access && item.access !== "open" && item.access !== "own_students") unsure.push("restricted access");

  if (blocks.length) {
    return { verdict: "not", label: `Not open to you: ${blocks[0][0]}`, detail: blocks.map((b) => b[1]).join(" ") };
  }
  if (unsure.length) {
    return { verdict: "check", label: "Check the call", detail: `Not checked: ${unsure.join(", ")}.` };
  }
  return { verdict: "looks", label: "Looks eligible", detail: passes.join(", ") || "No published rule excludes you." };
}

// ---------------------------------------------------------------------------------------
// Crawl
// ---------------------------------------------------------------------------------------

/** The folder of a network URL or page URL, without the trailing slash. */
export function baseOf(url) {
  const u = new URL(url);
  const path = u.pathname.endsWith("/") ? u.pathname : u.pathname.replace(/[^/]*$/, "");
  return (u.origin + path).replace(/\/$/, "");
}

/** Describe the request exactly as it leaves the browser. */
export function requestText() {
  return `${CRAWL_REQUEST.action} ${JSON.stringify(CRAWL_REQUEST.args)}`;
}

function withTimeout(promise, ms, onTimeout) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => { onTimeout?.(); reject(Object.assign(new Error("timeout"), { timeout: true })); }, ms);
    }),
  ]);
}

/**
 * Crawl the network from the entry node, following trusted_peers breadth first.
 *
 * :param opts.entry: The entry node's network URL.
 * :param opts.transport: {list(base, args, signal) -> result of list_opportunities}.
 * :param opts.consent: async (info) -> true to contact the node. Called before any contact.
 * :param opts.directory: (origin) -> known node config {id, place, short, org} or null.
 * :param opts.onEvent: (event) -> void, for the maps and the receipt as nodes answer.
 * :param opts.maxHops, opts.timeoutMs.
 * :param opts.receipt: Array the requests are appended to, before each one leaves.
 * :return: {nodes, items, blocked, receipt}.
 */
export async function crawl({ entry, transport, consent, directory = () => null, onEvent = () => {},
  maxHops = MAX_HOPS, timeoutMs = NODE_TIMEOUT_MS, receipt = [] }) {
  const nodes = [];
  const items = [];
  const blocked = [];
  const partners = [];
  const seen = new Set();
  const queue = [{ base: baseOf(entry), hop: 0, parent: null, link: null }];

  while (queue.length) {
    const job = queue.shift();
    const origin = new URL(job.base).origin;
    const key = job.base;
    if (seen.has(key)) continue; // cycle-safe: each node once per search
    seen.add(key);
    const known = directory(origin) || null;
    const node = {
      base: job.base, origin, hop: job.hop, parent: job.parent ? job.parent.base : null,
      path: [...(job.parent ? job.parent.path : []), known?.short || new URL(job.base).host],
      id: known?.id || null, place: known?.place || null,
      label: known?.short || job.link?.label || new URL(job.base).host,
      org: known?.org || "",
      linkLabel: job.link?.label || null,
      linkRelation: job.link?.relation || null,
      linkSource: job.link?.relation_source_url || null,
      unverifiedLink: job.hop > 0 && !job.link?.relation_source_url,
      linkKind: job.link?.kind || null,
      kind: "lab", memberOf: null, membership: null, links: [], partnerCount: 0,
      state: "asking", total: 0, matching: 0, blockedCount: 0, reasons: [],
    };
    nodes.push(node);
    onEvent({ type: "node", node });

    const entryRow = {
      kind: "search", to: origin, to_label: node.label,
      via: job.parent ? job.parent.label : null,
      request: requestText(),
      also: "Reads its public agent-manifest.json and opens its action bridge page in a hidden frame.",
      consent: null, result: null,
    };
    receipt.push(entryRow);
    const ok = await consent({ node, request: requestText(), parent: job.parent });
    entryRow.consent = ok ? "allowed" : "declined";
    if (!ok) {
      node.state = node.unverifiedLink ? "blocked" : "skipped";
      if (node.unverifiedLink) node.reasons = ["you skipped it: the link to it has no public source"];
      entryRow.result = "Not contacted.";
      onEvent({ type: "node", node });
      continue;
    }

    let result;
    const controller = new AbortController();
    try {
      result = await withTimeout(Promise.resolve(transport.list(job.base, { ...CRAWL_REQUEST.args }, controller.signal)),
        timeoutMs, () => controller.abort());
    } catch (error) {
      node.state = "no-response";
      node.reasons = [error.timeout ? `no answer within ${Math.round(timeoutMs / 1000)} s` : "could not be read"];
      entryRow.result = error.timeout ? `No answer within ${Math.round(timeoutMs / 1000)} s.` : "Could not be read.";
      onEvent({ type: "node", node });
      continue;
    }

    const list = Array.isArray(result?.items) ? result.items : [];
    const passed = [];
    for (const raw of list.slice(0, 50)) {
      const { codes, warnings } = checkItem(raw, known?.officialDomains);
      if (codes.length) {
        blocked.push({
          id: typeof raw?.id === "string" ? raw.id.slice(0, 80) : "(no id)",
          title: typeof raw?.title === "string" ? raw.title.slice(0, 160) : "(no title)",
          node: node.label, origin, codes, reasons: codes.map((c) => LINT_REASONS[c]),
        });
      } else {
        passed.push({ raw, warnings });
      }
    }
    node.total = list.length;
    node.blockedCount = list.length - passed.length;
    node.reasons = [...new Set(blocked.filter((b) => b.origin === origin).flatMap((b) => b.reasons))];
    node.state = list.length && !passed.length ? "blocked" : "live";
    const about = result?.node && typeof result.node === "object" ? result.node : {};
    node.kind = about.kind === "university" ? "university" : "lab";
    if (node.kind === "lab" && about.member_of && typeof about.member_of.url === "string") {
      try {
        node.memberOf = { base: baseOf(about.member_of.url), name: String(about.member_of.name || "").slice(0, 120) };
      } catch {
        node.memberOf = null;
      }
    }
    if (node.kind === "university" && node.state === "live") {
      for (const p of (Array.isArray(result?.partners) ? result.partners : []).slice(0, 40)) {
        const partner = cleanPartner(p, node);
        if (partner) { partners.push(partner); node.partnerCount += 1; }
      }
    }
    for (const { raw, warnings } of passed) {
      // Whose students an "own students" place is for: a university's own, or a lab's university.
      const uniBase = node.kind === "university" ? node.base : node.memberOf?.base || null;
      const uniLabel = node.kind === "university" ? (known?.org || node.label) : node.memberOf?.name || null;
      items.push({ item: raw, warnings, origin, nodeBase: job.base, node: node.label, path: node.path.slice(),
        uniOrigin: uniBase ? new URL(uniBase).origin : null, uniLabel });
    }
    entryRow.result = `${list.length} item${list.length === 1 ? "" : "s"} received`
      + (node.blockedCount ? `, ${node.blockedCount} blocked (${node.reasons.join("; ")})` : "") + ".";
    onEvent({ type: "node", node });

    if (node.state === "blocked") continue; // never follow a blocked node's links
    const peers = Array.isArray(result?.trusted_peers) ? result.trusted_peers.slice(0, 10) : [];
    for (const peer of peers) {
      let base;
      try {
        base = baseOf(String(peer.page || peer.url));
        if (!/^https?:$/.test(new URL(base).protocol)) continue;
      } catch {
        continue;
      }
      const kind = ["member", "partner"].includes(peer.kind) ? peer.kind : "peer";
      // Only a university can vouch for its labs; a lab's "member" link can only point at its own university.
      if (kind === "member" && node.kind !== "university" && node.memberOf?.base !== base) continue;
      node.links.push({ base, kind });
      if (job.hop >= maxHops) continue; // links are recorded (for membership checks) but not followed
      queue.push({ base, hop: job.hop + 1, parent: node, link: {
        kind,
        label: typeof peer.label === "string" ? peer.label.slice(0, 120) : null,
        relation: typeof peer.relation === "string" ? peer.relation.slice(0, 200) : null,
        relation_source_url: typeof peer.relation_source_url === "string" && /^https:\/\//.test(peer.relation_source_url)
          ? peer.relation_source_url : null,
      } });
    }
  }
  checkMembership(nodes);
  return { nodes, items, blocked, receipt, partners };
}

/**
 * A partner as a university node returned it (untrusted): keep plain fields, an https source
 * and real coordinates, or drop it.
 */
function cleanPartner(p, node) {
  if (!p || typeof p !== "object" || typeof p.name !== "string" || typeof p.source_url !== "string") return null;
  if (!/^https:\/\//.test(p.source_url)) return null;
  const text = `${p.name} ${p.city || ""}`;
  if (INJECTION.some((re) => re.test(text))) return null;
  const lat = Number(p.lat), lon = Number(p.lon);
  return {
    name: p.name.slice(0, 120), city: typeof p.city === "string" ? p.city.slice(0, 60) : "",
    country: typeof p.country === "string" ? p.country.slice(0, 2) : "",
    kind: ["erasmus", "double_degree", "alliance", "joint_programme", "bilateral"].includes(p.kind) ? p.kind : "bilateral",
    source_url: p.source_url, valid: typeof p.valid === "string" ? p.valid.slice(0, 40) : null,
    lat: Number.isFinite(lat) && Math.abs(lat) <= 90 ? lat : null, lon: Number.isFinite(lon) && Math.abs(lon) <= 180 ? lon : null,
    of: node.label, ofBase: node.base,
  };
}

/**
 * A lab may say which university it belongs to. It counts only if that university's node,
 * reached in this search, lists the lab back as one of its own.
 *
 * Sets node.membership: "verified" | "not-listed" (the university was asked and does not list
 * it) | "unchecked" (the university was not reached) | null (the lab names no university).
 */
export function checkMembership(nodes) {
  for (const node of nodes) {
    if (!node.memberOf) { node.membership = null; continue; }
    const uni = nodes.find((n) => n.base === node.memberOf.base && n.state === "live" && n.kind === "university");
    if (!uni) { node.membership = "unchecked"; continue; }
    node.membership = uni.links.some((l) => l.kind === "member" && l.base === node.base) ? "verified" : "not-listed";
    node.memberOfLabel = uni.label;
  }
}

// ---------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------

/**
 * Build the table rows: matching items first (by deadline), then items seen on the way.
 * The same item reached twice keeps its first route.
 */
export function buildRows(found, profile, today = localDate()) {
  const topics = parseTopics(profile.topic);
  const seenIds = new Set();
  const rows = [];
  for (const entry of found) {
    const key = `${entry.item.id}`;
    if (seenIds.has(key)) continue;
    seenIds.add(key);
    const days = daysLeft(entry.item.deadline, today);
    rows.push({
      ...entry,
      id: entry.item.id,
      matches: matchesTopic(entry.item, topics),
      days,
      countdown: countdownText(days, entry.item.deadline === null),
      warnings: entry.warnings || [],
      assessment: assess(entry.item, profile, today, entry),
    });
  }
  const byDeadline = (a, b) => (a.days ?? 1e9) - (b.days ?? 1e9) || String(a.item.title).localeCompare(String(b.item.title));
  return {
    matching: rows.filter((r) => r.matches).sort(byDeadline),
    seen: rows.filter((r) => !r.matches).sort(byDeadline),
  };
}

/**
 * The public fields of one found item, for the assistant and for other sites. No verdict,
 * no profile: only what the node published, plus where Compass found it.
 */
export function publicCall(entry, networkUrlOf = () => null) {
  const it = entry.item;
  const pick = ["id", "title", "description", "type", "host", "degree_awarded_by", "topics", "eligibility", "deadline",
    "deadline_display", "start", "duration_months", "documents", "how_to_apply", "application_fee", "research_exchanges", "source_url",
    "last_verified", "network"];
  const out = {};
  for (const k of pick) if (it[k] !== undefined) out[k] = JSON.parse(JSON.stringify(it[k]));
  out.published_by = { node: entry.node, network_url: networkUrlOf(entry) };
  out.reached_via = entry.path.join(" > ");
  return out;
}

/** Search public calls by topic, in code. */
export function searchCalls(calls, topic, limit = 10) {
  const topics = parseTopics(topic);
  const hits = calls.filter((c) => matchesTopic(c, topics));
  return { total_matches: hits.length, returned: Math.min(hits.length, limit), items: hits.slice(0, limit) };
}

// ---------------------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------------------

/**
 * The receipt as a plain object, ready to download. It lists requests only, never the profile.
 */
export function receiptDocument(rows, now = new Date()) {
  return {
    title: "Opportunity Compass: what left your browser",
    generated_at: now.toISOString(),
    profile_sent: false,
    statement: "Your profile was not sent to anyone. Compass checks it in this browser.",
    requests: rows.map((r, i) => ({ n: i + 1, ...r })),
  };
}
