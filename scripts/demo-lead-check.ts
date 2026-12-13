/**
 * DEMO for screen recording — "a sales agent qualifies a lead, paying per call on Algorand".
 *
 * One real paid call to algo.netintel.dev/email-auth (SPF / DKIM / DMARC check of a
 * domain, $0.002 USDC), shown step by step with readable output:
 *   0. the buyer wallet and its USDC balance
 *   1. the unpaid request and the 402 price quote
 *   2. the paid retry (USDC on Algorand mainnet, fee sponsored by GoPlausible)
 *   3. the answer
 *   4. the settlement: tx id, allo.info link, GoPlausible receipt, balance after
 *
 * The buyer is a STANDARD Algorand account (e.g. a Pera account): its 25-word
 * recovery phrase is read from a file in the gitignored .secrets/ folder and is
 * never printed. The prize / payout wallet (KGIE…P6EM) is refused outright.
 *
 * ENV:
 *   MNEMONIC_FILE   file holding the 25-word phrase   (default .secrets/demo-buyer.txt)
 *   DOMAIN          domain to check                    (default netintel.dev)
 *   PAUSE=1         wait for Enter between steps (narrate at your own pace)
 *   DRY_RUN=1       steps 0–1 only: show the quote, pay nothing
 *   RESOURCE_SERVER_URL                                (default https://algo.netintel.dev)
 *
 * Run:  PAUSE=1 npx tsx scripts/demo-lead-check.ts
 */
import { readFileSync, existsSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { wrapFetchWithPayment, x402Client } from "@x402-avm/fetch";
import { registerExactAvmScheme } from "@x402-avm/avm/exact/client";
import { toClientAvmSigner } from "@x402-avm/avm";
import { decodePaymentRequiredHeader, decodePaymentResponseHeader } from "@x402-avm/core/http";
import { seedFromMnemonic } from "@algorandfoundation/algokit-utils/algo25";
import { encodeAddress } from "@algorandfoundation/algokit-utils/common";

const PRIZE_WALLET = "KGIEWEWNIZWZB4DVGVFW4FAPL3DON6HT5WFHWMDH42SNAYWVPRQ7YBP6EM";
const USDC_ASA = 31566704;
const ALGOD = process.env.ALGOD_MAINNET_URL ?? "https://mainnet-api.algonode.cloud";
const BASE = (process.env.RESOURCE_SERVER_URL ?? "https://algo.netintel.dev").replace(/\/+$/, "");
const DOMAIN = (process.env.DOMAIN ?? "netintel.dev").trim();
const TARGET = `${BASE}/email-auth`;
const BODY = JSON.stringify({ domain: DOMAIN });
const PAUSE = process.env.PAUSE === "1";
const DRY_RUN = process.env.DRY_RUN === "1";

// --- terminal styling ---------------------------------------------------------
const c = (code: number) => (s: string) => `\x1b[${code}m${s}\x1b[0m`;
const bold = c(1), dim = c(2), teal = c(36), green = c(32), yellow = c(33), red = c(31);
const short = (a: string) => (a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);
const usd = (micro: number) => `$${(micro / 1e6).toFixed(micro % 1000 === 0 ? 3 : 6)}`;
const kv = (k: string, v: string) => console.log(`   ${dim(k.padEnd(14))} ${v}`);
async function step(title: string) {
  if (PAUSE) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    await rl.question(dim("\n   ↵ next"));
    rl.close();
  }
  console.log(`\n${teal(bold(title))}`);
}

// --- buyer wallet (standard Algorand account from a 25-word phrase) -----------
function loadSigner(): { address: string; secretB64: string } | null {
  const file = process.env.MNEMONIC_FILE ?? ".secrets/demo-buyer.txt";
  if (!existsSync(file)) return null;
  const words = readFileSync(file, "utf8").trim().split(/\s+/);
  if (words.length !== 25) {
    console.error(red(`${file}: expected a 25-word Algorand recovery phrase, found ${words.length} words. Nothing sent.`));
    process.exit(1);
  }
  const seed = Buffer.from(seedFromMnemonic(words.join(" ")));
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const pub = createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32);
  const address = encodeAddress(new Uint8Array(pub));
  if (address === PRIZE_WALLET) {
    console.error(red("Refusing to use the prize/payout wallet (KGIE…P6EM) as the demo buyer. Nothing sent."));
    process.exit(1);
  }
  return { address, secretB64: Buffer.concat([seed, pub]).toString("base64") };
}

async function usdcBalance(address: string): Promise<number | null> {
  try {
    const r = await fetch(`${ALGOD}/v2/accounts/${address}`);
    if (!r.ok) return null;
    const j = (await r.json()) as { assets?: { "asset-id": number; amount: number }[] };
    return j.assets?.find((a) => a["asset-id"] === USDC_ASA)?.amount ?? null;
  } catch {
    return null;
  }
}

async function main() {
  console.log(bold("\nNetIntel on Algorand · a sales agent checks a lead's email setup before reaching out"));
  console.log(dim(`POST ${TARGET}  {"domain":"${DOMAIN}"}`));

  // 0 · wallet
  const buyer = loadSigner();
  await step("0 · The agent's wallet");
  if (buyer) {
    const bal = await usdcBalance(buyer.address);
    kv("address", short(buyer.address));
    kv("USDC balance", bal === null ? yellow("not opted in to USDC") : usd(bal));
    kv("account", dim("no signup, no API key: the wallet is the only credential"));
  } else if (!DRY_RUN) {
    console.error(red("No buyer wallet: put the 25-word phrase in .secrets/demo-buyer.txt (or run with DRY_RUN=1)."));
    process.exit(1);
  } else {
    kv("address", dim("(dry run: no wallet loaded)"));
  }

  // 1 · unpaid request → 402 quote
  await step("1 · The agent asks, without paying");
  const probe = await fetch(TARGET, { method: "POST", headers: { "content-type": "application/json" }, body: BODY });
  kv("HTTP", probe.status === 402 ? yellow("402 Payment Required") : String(probe.status));
  const reqHeader = probe.headers.get("PAYMENT-REQUIRED") ?? probe.headers.get("X-PAYMENT-REQUIRED");
  if (reqHeader) {
    const required = decodePaymentRequiredHeader(reqHeader);
    const a = required.accepts?.[0] as { amount?: string; asset?: string; payTo?: string; network?: string; extra?: Record<string, unknown> };
    kv("price", green(`${usd(Number(a?.amount ?? 0))} USDC`) + dim(`  (${a?.amount} micro-USDC)`));
    kv("network", a?.network?.includes("wGHE2") ? "Algorand MainNet" : String(a?.network));
    kv("asset", `USDC · ASA ${a?.asset}`);
    kv("pay to", `NetIntel ${short(String(a?.payTo ?? ""))}`);
    if (a?.extra?.feePayer) kv("network fee", `paid by the facilitator (GoPlausible)`);
  }
  if (DRY_RUN) {
    console.log(dim("\nDRY_RUN=1 — stopping before payment. Nothing was paid."));
    return;
  }

  // 2 · paid retry
  await step("2 · The agent pays in USDC and retries");
  const client = new x402Client();
  registerExactAvmScheme(client, { signer: toClientAvmSigner(buyer!.secretB64), algodConfig: { algodUrl: ALGOD } });
  const payFetch = wrapFetchWithPayment(fetch, client);
  // The AVM client logs its internals ("[x402 AVM Client] …"); keep the recording clean
  // unless SHOW_SDK_LOGS=1.
  const origLog = console.log;
  if (process.env.SHOW_SDK_LOGS !== "1") {
    console.log = (...args: unknown[]) => {
      if (typeof args[0] === "string" && args[0].startsWith("[x402")) return;
      origLog(...args);
    };
  }
  const t0 = Date.now();
  const res = await payFetch(TARGET, { method: "POST", headers: { "content-type": "application/json" }, body: BODY });
  const ms = Date.now() - t0;
  console.log = origLog;
  kv("signed", `USDC transfer ${short(buyer!.address)} → NetIntel, fee sponsored`);
  kv("HTTP", res.ok ? green(`${res.status} OK`) : red(String(res.status)));
  kv("round trip", `${(ms / 1000).toFixed(1)} s  ${dim("(sign, verify, answer, settle)")}`);
  const body = (await res.json()) as Record<string, any>;
  if (!res.ok) {
    console.log(red(JSON.stringify(body, null, 2)));
    process.exit(1);
  }

  // 3 · the answer
  await step(`3 · The answer: is ${DOMAIN} set up to send real email?`);
  kv("grade", bold(`${body.grade}  (${body.score}/100)`));
  const spf = body.spf ?? {}, dkim = body.dkim ?? {}, dmarc = body.dmarc ?? {};
  kv("SPF", spf.found ? green("found") + dim(`  ${spf.record ?? ""}`) : red("missing"));
  const selectors = (dkim.records ?? []).map((r: { selector?: string }) => r.selector).filter(Boolean).join(", ");
  kv("DKIM", dkim.found ? green("found") + dim(selectors ? `  selector ${selectors}` : "") : red("missing"));
  kv("DMARC", dmarc.found ? green("found") + dim(`  policy=${dmarc.policy}`) : red("missing"));
  for (const d of (body.deductions ?? []).slice(0, 3)) kv("to fix", `${d.detail} ${dim(`(${d.points})`)}`);

  // 4 · settlement
  await step("4 · Settled on Algorand");
  const respHeader = res.headers.get("PAYMENT-RESPONSE") ?? res.headers.get("X-PAYMENT-RESPONSE");
  const settle = respHeader ? (decodePaymentResponseHeader(respHeader) as { transaction?: string; payer?: string }) : {};
  const tx = settle.transaction ?? "";
  kv("transaction", bold(tx || "(not reported)"));
  if (tx) {
    kv("explorer", teal(`https://allo.info/tx/${tx}`));
    kv("receipt", teal(`https://facilitator.goplausible.xyz/api/receipt/${tx}`));
  }
  const after = await usdcBalance(buyer!.address);
  if (after !== null) kv("USDC balance", `${usd(after)}  ${dim("(paid only because the call succeeded)")}`);
  console.log();
}

main().catch((e) => {
  console.error(red(`\n${e?.message ?? e}`));
  process.exit(1);
});
