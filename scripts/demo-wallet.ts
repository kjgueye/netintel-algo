/**
 * Demo BUYER wallet for the screen-recorded Algorand demo (scripts/demo-lead-check.ts).
 *
 * A fresh standard Algorand account, separate from the KGIE…P6EM payout/prize wallet.
 * Its 25-word phrase lives only in .secrets/demo-buyer.txt (gitignored) and is never printed.
 *
 *   npx tsx scripts/demo-wallet.ts create   # make the account (refuses to overwrite)
 *   npx tsx scripts/demo-wallet.ts status   # address, ALGO, USDC
 *   npx tsx scripts/demo-wallet.ts optin    # opt in to USDC (needs ~0.2 ALGO first)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes, createPrivateKey, createPublicKey } from "node:crypto";
import { AlgorandClient } from "@algorandfoundation/algokit-utils";
import { mnemonicFromSeed, seedFromMnemonic } from "@algorandfoundation/algokit-utils/algo25";
import { encodeAddress } from "@algorandfoundation/algokit-utils/common";

const FILE = process.env.MNEMONIC_FILE ?? ".secrets/demo-buyer.txt";
const USDC_ASA = 31566704;
const ALGOD = process.env.ALGOD_MAINNET_URL ?? "https://mainnet-api.algonode.cloud";
const PRIZE_WALLET = "KGIEWEWNIZWZB4DVGVFW4FAPL3DON6HT5WFHWMDH42SNAYWVPRQ7YBP6EM";

function addressFromSeed(seed: Uint8Array): string {
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed)]),
    format: "der",
    type: "pkcs8",
  });
  return encodeAddress(new Uint8Array(createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32)));
}

function readPhrase(): string {
  if (!existsSync(FILE)) {
    console.error(`No ${FILE} yet — run: npx tsx scripts/demo-wallet.ts create`);
    process.exit(1);
  }
  return readFileSync(FILE, "utf8").trim().split(/\s+/).join(" ");
}

async function status(address: string) {
  const r = await fetch(`${ALGOD}/v2/accounts/${address}`);
  const j = (await r.json()) as { amount?: number; "min-balance"?: number; assets?: { "asset-id": number; amount: number }[] };
  const usdc = j.assets?.find((a) => a["asset-id"] === USDC_ASA);
  console.log(`address       ${address}`);
  console.log(`ALGO          ${((j.amount ?? 0) / 1e6).toFixed(6)}  (minimum balance ${((j["min-balance"] ?? 100000) / 1e6).toFixed(1)})`);
  console.log(`USDC          ${usdc ? `$${(usdc.amount / 1e6).toFixed(6)}` : "not opted in yet"}`);
  console.log(`explorer      https://allo.info/account/${address}`);
}

async function main() {
  const cmd = process.argv[2] ?? "status";
  if (cmd === "create") {
    if (existsSync(FILE)) {
      console.error(`${FILE} already exists — not overwriting. Use "status".`);
      process.exit(1);
    }
    const seed = new Uint8Array(randomBytes(32));
    const address = addressFromSeed(seed);
    if (address === PRIZE_WALLET) throw new Error("impossible collision");
    mkdirSync(".secrets", { recursive: true });
    writeFileSync(FILE, mnemonicFromSeed(seed) + "\n", { mode: 0o600 });
    console.log(`created demo buyer account (phrase saved to ${FILE}, not shown)`);
    await status(address);
    return;
  }
  const phrase = readPhrase();
  const address = addressFromSeed(seedFromMnemonic(phrase));
  if (address === PRIZE_WALLET) {
    console.error("This is the prize/payout wallet — refusing.");
    process.exit(1);
  }
  if (cmd === "status") return status(address);
  if (cmd === "optin") {
    const algorand = AlgorandClient.mainNet();
    const acct = algorand.account.fromMnemonic(phrase);
    const res = await algorand.send.assetOptIn({ sender: acct.addr, assetId: BigInt(USDC_ASA) });
    console.log(`opted in to USDC · tx ${res.txIds[0]}  https://allo.info/tx/${res.txIds[0]}`);
    return status(address);
  }
  console.error(`unknown command "${cmd}" (create | status | optin)`);
  process.exit(1);
}

main().catch((e) => {
  console.error(e?.message ?? e);
  process.exit(1);
});
