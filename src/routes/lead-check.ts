import { Router, type Request, type Response } from "express";
import { pickRequestParam } from "../utils/field-aliases.js";
import { validateDomain } from "../utils/validators.js";
import { timeouts } from "../config.js";
import { runEmailIntel, type EmailIntelResult } from "./email-intel.js";
import { runEmailAuth, type EmailAuthResult } from "./email-auth.js";
import { runDomainAge, type DomainAgeResult } from "./domain-age.js";

// /lead/check — "should I email this sales lead?" in one call, for the
// prospecting agents that are our one repeat buyer (Mercator's job checks each
// new lead's domain once — 386 distinct domains, zero repeats, Oct 2026).
// Composes three existing checks without new heuristics:
//   address  ← runEmailIntel  (format, MX, disposable / role / free provider)
//   company  ← runEmailAuth   (SPF / DKIM / DMARC on the email's domain)
//            ← runDomainAge   (RDAP → WHOIS → Wayback)
// and reduces them to a verdict: yes | risky | no, each with machine-readable
// reasons. Free-provider addresses (gmail.com…) skip the company checks — that
// domain says nothing about the lead's company. A company check that times out
// or errors is reported in place (`partial: true`); only a failure of the
// address check itself fails the call (502, uncharged).

export const leadCheckRouter = Router();

const EMAIL_ALIASES = ["email", "address", "email_address", "emailAddress", "lead", "e", "q", "to"];
const INSTRUCTIVE_400 =
  'email is required — pass the lead\'s email via ?email=jane@acme.com (GET) or a JSON body ' +
  '{"email":"jane@acme.com"} (POST). Also accepted: address, email_address, emailAddress, lead, e, q, to.';

type Verdict = "yes" | "risky" | "no";
interface Reason { code: string; detail: string }
type Section<T> = T | { error: "timeout" | "unavailable" };

class TimeoutError extends Error {}
function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new TimeoutError("timeout")), ms); });
  return Promise.race([p.finally(() => clearTimeout(timer)), deadline]);
}
async function section<T>(p: Promise<T>, ms: number): Promise<Section<T>> {
  try {
    return await withTimeout(p, ms);
  } catch (err) {
    return { error: err instanceof TimeoutError ? "timeout" : "unavailable" };
  }
}
const failed = (s: unknown): s is { error: string } => typeof s === "object" && s !== null && "error" in s;

export interface LeadCheckResult {
  email: string;
  verdict: Verdict;
  safe_to_email: boolean;
  reasons: Reason[];
  address: {
    format_valid: boolean;
    mx_found: boolean;
    mx_records: string[];
    disposable: boolean;
    role_based: boolean;
    free_provider: boolean;
    business_email: boolean;
  };
  company: null | {
    domain: string;
    email_setup: Section<{ resolves: boolean; grade: string; spf: boolean; dkim: boolean; dmarc: boolean; dmarc_policy: string | null }>;
    domain_age: Section<{ created_at: string | null; age_days: number | null; maturity: DomainAgeResult["maturity"]; source: DomainAgeResult["age_source"] }>;
  };
  partial: boolean;
  smtp_checked: false;
}

/** Pure reduction of the three checks to a verdict — exported for tests. */
export function decideLead(
  intel: EmailIntelResult,
  auth: Section<EmailAuthResult> | null,
  age: Section<DomainAgeResult> | null,
): { verdict: Verdict; reasons: Reason[] } {
  const no: Reason[] = [];
  const risky: Reason[] = [];
  if (!intel.format_valid) no.push({ code: "invalid_format", detail: "not a valid email address" });
  else if (!intel.mx_records_found) no.push({ code: "no_mail_server", detail: `${intel.domain} has no mail server (no MX records), so mail to it bounces` });
  if (intel.is_disposable) no.push({ code: "disposable_address", detail: "a throwaway/temporary mailbox domain" });
  if (auth && !failed(auth) && !auth.resolves) no.push({ code: "domain_not_resolving", detail: `${intel.domain} does not resolve` });

  if (intel.is_role_based) risky.push({ code: "role_address", detail: `a shared inbox (${intel.local_part}@), not a person` });
  if (intel.is_free_provider) risky.push({ code: "personal_address", detail: "a free personal mailbox, not a company address" });
  if (age && !failed(age) && age.maturity === "new") risky.push({ code: "new_domain", detail: `domain registered ${age.age_days ?? "?"} days ago (under 6 months)` });
  if (auth && !failed(auth) && auth.resolves && !auth.spf.found && !auth.dmarc.found) {
    risky.push({ code: "no_email_authentication", detail: "the domain publishes neither SPF nor DMARC — unusual for an active company" });
  }

  if (no.length) return { verdict: "no", reasons: [...no, ...risky] };
  if (risky.length) return { verdict: "risky", reasons: risky };
  return { verdict: "yes", reasons: [{ code: "ok", detail: "address and company domain look legitimate" }] };
}

export async function runLeadCheck(email: string): Promise<LeadCheckResult> {
  const intel = await runEmailIntel(email); // throws → caller answers 502 (uncharged)
  let company: LeadCheckResult["company"] = null;
  let auth: Section<EmailAuthResult> | null = null;
  let age: Section<DomainAgeResult> | null = null;

  const domain = (() => { try { return intel.format_valid ? validateDomain(intel.domain) : null; } catch { return null; } })();
  if (domain && intel.mx_records_found && !intel.is_free_provider && !intel.is_disposable) {
    const ms = timeouts.leadCheck;
    [auth, age] = await Promise.all([section(runEmailAuth(domain), ms), section(runDomainAge(domain), ms)]);
    company = {
      domain,
      email_setup: failed(auth) ? auth : {
        resolves: auth.resolves, grade: auth.grade, spf: auth.spf.found, dkim: auth.dkim.found,
        dmarc: auth.dmarc.found, dmarc_policy: auth.dmarc.policy,
      },
      domain_age: failed(age) ? age : { created_at: age.created_at, age_days: age.age_days, maturity: age.maturity, source: age.age_source },
    };
  }

  const { verdict, reasons } = decideLead(intel, auth, age);
  return {
    email: intel.email,
    verdict,
    safe_to_email: verdict === "yes",
    reasons,
    address: {
      format_valid: intel.format_valid,
      mx_found: intel.mx_records_found,
      mx_records: intel.mx_records.slice(0, 5),
      disposable: intel.is_disposable,
      role_based: intel.is_role_based,
      free_provider: intel.is_free_provider,
      business_email: intel.is_business_email,
    },
    company,
    partial: !!company && (failed(company.email_setup) || failed(company.domain_age)),
    smtp_checked: false,
  };
}

async function handleLeadCheck(req: Request, res: Response): Promise<void> {
  const email = pickRequestParam(req, EMAIL_ALIASES);
  if (!email) {
    res.status(400).json({ error: INSTRUCTIVE_400 });
    return;
  }
  if (email.length < 3 || email.length > 320) {
    res.status(400).json({ error: `email must be 3-320 characters (received ${email.length}).` });
    return;
  }
  try {
    res.json(await runLeadCheck(email));
  } catch (err) {
    console.error("Lead check error:", err);
    res.status(502).json({ error: "lead check temporarily unavailable — nothing was charged" });
  }
}

// GET (?email=) and POST ({"email"}) share one handler and paired paid route
// entries in index.ts — same dual-method pattern as /email/verify.
leadCheckRouter.get("/lead/check", handleLeadCheck);
leadCheckRouter.post("/lead/check", handleLeadCheck);
