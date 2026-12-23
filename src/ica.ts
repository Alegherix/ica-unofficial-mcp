import { Database } from "bun:sqlite";
import { execFileSync } from "node:child_process";
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

export const BASE = "https://handlaprivatkund.ica.se";
const STORE_LOOKUP = "https://handla.ica.se/api/store/v1";
const HOME = homedir();
const COOKIE_DB =
  process.env.ICA_CHROME_COOKIE_DB ??
  join(HOME, ".config/chromium/Default/Cookies");
const CHROMIUM_BIN = process.env.ICA_CHROMIUM_BIN ?? "/usr/lib/chromium/chromium";
const HANDLA_HOSTS = [".handlaprivatkund.ica.se", "handlaprivatkund.ica.se"];

export class IcaError extends Error {
  status?: number;
  code?: string;
  details?: unknown;

  constructor(
    message: string,
    opts: { status?: number; code?: string; details?: unknown } = {},
  ) {
    super(message);
    this.name = "IcaError";
    this.status = opts.status;
    this.code = opts.code;
    this.details = opts.details;
  }
}

export class WafChallengeError extends IcaError {}

interface CookieRow {
  host_key: string;
  name: string;
  value: string;
  encrypted_value: Uint8Array | null;
  expires_utc: number;
}

let storageKey: Buffer | undefined;

function keyringSecret(): Buffer {
  if (storageKey) return storageKey;
  const fromEnv = process.env.ICA_SAFE_STORAGE_KEY?.trim();
  if (fromEnv) return (storageKey = Buffer.from(fromEnv, "utf8"));
  for (const app of ["chromium", "chrome", "google-chrome"]) {
    try {
      const out = execFileSync("secret-tool", ["lookup", "application", app], {
        encoding: "utf8",
        timeout: 2000,
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (out) return (storageKey = Buffer.from(out, "utf8"));
    } catch {}
  }
  throw new IcaError(
    "Could not read the Chromium Safe Storage key from the keyring. Unlock the keyring, or set ICA_SAFE_STORAGE_KEY to the output of `secret-tool lookup application chromium`.",
  );
}

function unpad(buf: Buffer): Buffer {
  if (buf.length === 0) return buf;
  const pad = buf[buf.length - 1];
  if (pad < 1 || pad > 16 || pad > buf.length) return buf;
  for (let i = buf.length - pad; i < buf.length; i++) {
    if (buf[i] !== pad) return buf;
  }
  return buf.subarray(0, buf.length - pad);
}

export function decryptCookieValue(
  host: string,
  encrypted: Uint8Array,
  key: Buffer,
): string {
  const enc = Buffer.from(encrypted);
  if (enc.length < 4) throw new IcaError("Encrypted cookie is too short");
  const body = enc.subarray(3);
  const aesKey = pbkdf2Sync(key, "saltysalt", 1, 16, "sha1");
  const decipher = createDecipheriv(
    "aes-128-cbc",
    aesKey,
    Buffer.alloc(16, 0x20),
  );
  let plain: Buffer = Buffer.concat([decipher.update(body), decipher.final()]);
  plain = unpad(plain);
  if (plain.length >= 32) {
    const hostHash = createHash("sha256").update(host).digest();
    if (plain.subarray(0, 32).equals(hostHash)) plain = plain.subarray(32);
  }
  return plain.toString("utf8");
}

export interface HandlaCookies {
  storeId: string;
  cookies: Record<string, string>;
}

export function loadHandlaCookies(): HandlaCookies {
  if (!existsSync(COOKIE_DB)) {
    throw new IcaError(
      `Chromium cookie DB not found at ${COOKIE_DB}. Set ICA_CHROME_COOKIE_DB to the profile's Cookies file.`,
    );
  }
  let db: Database;
  let tmpDir: string | undefined;
  try {
    db = new Database(COOKIE_DB, { readonly: true });
    db.query("select 1").get();
  } catch {
    tmpDir = mkdtempSync(join(tmpdir(), "ica-handla-"));
    const copy = join(tmpDir, "Cookies");
    copyFileSync(COOKIE_DB, copy);
    try {
      copyFileSync(`${COOKIE_DB}-journal`, `${copy}-journal`);
    } catch {}
    db = new Database(copy, { readonly: true });
  }
  try {
    try {
      db.exec("PRAGMA busy_timeout = 1000");
    } catch {}
    const placeholders = HANDLA_HOSTS.map(() => "?").join(",");
    const rows = db
      .query(
        `select host_key, name, value, encrypted_value, expires_utc from cookies where host_key in (${placeholders})`,
      )
      .all(...HANDLA_HOSTS) as unknown as CookieRow[];
    const key = keyringSecret();
    const nowChromeMicros = (Date.now() / 1000 + 11644473600) * 1_000_000;
    const cookies: Record<string, string> = {};
    for (const row of rows) {
      if (row.expires_utc > 0 && row.expires_utc < nowChromeMicros) continue;
      let value = row.value ?? "";
      if (!value && row.encrypted_value && row.encrypted_value.length > 0) {
        try {
          value = decryptCookieValue(row.host_key, row.encrypted_value, key);
        } catch {
          continue;
        }
      }
      if (value) cookies[row.name] = value;
    }
    const basePath = cookies.basePath ?? "";
    const storeMatch = /^\/stores\/(\d+)$/.exec(basePath);
    const storeId = process.env.ICA_STORE_ID?.trim() || storeMatch?.[1] || "";
    if (!storeId) {
      throw new IcaError(
        "No ICA store id found. Log into ICA Handla in Chromium with a store selected, or set ICA_STORE_ID.",
      );
    }
    return { storeId, cookies };
  } finally {
    db.close();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  }
}

function cookieHeader(
  storeId: string,
  cookies: Record<string, string>,
): string {
  const parts = Object.entries(cookies)
    .filter(([name]) => name !== "basePath")
    .map(([name, value]) => `${name}=${value}`);
  parts.push(`basePath=/stores/${storeId}`);
  return parts.join("; ");
}

let cachedUserAgent: string | undefined;

export function handlaUserAgent(): string {
  if (process.env.ICA_USER_AGENT) return process.env.ICA_USER_AGENT.trim();
  if (cachedUserAgent) return cachedUserAgent;
  let major = "155";
  try {
    const out = execFileSync(CHROMIUM_BIN, ["--version"], {
      encoding: "utf8",
      timeout: 2000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const match = /(\d+)\./.exec(out);
    if (match) major = match[1];
  } catch {}
  cachedUserAgent = `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`;
  return cachedUserAgent;
}

let csrfCache: { storeId: string; token: string; at: number } | null = null;

async function fetchCsrf(storeId: string, force = false): Promise<string> {
  if (
    !force &&
    csrfCache &&
    csrfCache.storeId === storeId &&
    Date.now() - csrfCache.at < 10 * 60_000
  ) {
    return csrfCache.token;
  }
  const { cookies } = loadHandlaCookies();
  const res = await fetch(`${BASE}/stores/${storeId}/`, {
    headers: {
      "User-Agent": handlaUserAgent(),
      Cookie: cookieHeader(storeId, cookies),
      Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "sv-SE,sv;q=0.9,en;q=0.8",
    },
    cache: "no-store",
  });
  if (res.status === 202 || res.status === 403) {
    throw new WafChallengeError(
      `ICA WAF challenge while loading store page (HTTP ${res.status}). Open https://handlaprivatkund.ica.se/stores/${storeId}/ in the logged-in Chromium, then retry.`,
    );
  }
  const html = await res.text();
  if (!res.ok) {
    throw new IcaError(`Store page request failed: HTTP ${res.status}`, {
      status: res.status,
    });
  }
  const match = /"csrf"\s*:\s*\{\s*"token"\s*:\s*"([0-9a-f-]{36})"/i.exec(
    html,
  );
  if (!match) {
    throw new IcaError(
      "CSRF token not found in the Handla store page HTML (session may be logged out or the page layout changed).",
    );
  }
  csrfCache = { storeId, token: match[1], at: Date.now() };
  return match[1];
}

type Method = "GET" | "POST" | "PUT" | "DELETE";

interface ApiOpts {
  body?: unknown;
  rawBody?: string;
  headers?: Record<string, string>;
  csrf?: boolean;
  retry?: boolean;
}

async function apiRequest(
  method: Method,
  path: string,
  opts: ApiOpts = {},
): Promise<any> {
  const { storeId, cookies } = loadHandlaCookies();
  const headers: Record<string, string> = {
    "User-Agent": handlaUserAgent(),
    Accept: "application/json",
    "Accept-Language": "sv-SE,sv;q=0.9,en;q=0.8",
    "ecom-request-source": "web",
    Cookie: cookieHeader(storeId, cookies),
    Origin: BASE,
    Referer: `${BASE}/stores/${storeId}/`,
  };
  if (method !== "GET" && opts.csrf !== false) {
    headers["X-CSRF-TOKEN"] = await fetchCsrf(storeId);
  }
  let body: string | undefined;
  if (opts.rawBody !== undefined) {
    body = opts.rawBody;
  } else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["Content-Type"] = "application/json; charset=utf-8";
  }
  if (opts.headers) Object.assign(headers, opts.headers);

  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body,
    redirect: "manual",
    cache: "no-store",
  });
  const contentType = res.headers.get("content-type") ?? "";
  const text = await res.text();

  if (
    res.status === 202 ||
    (res.status === 200 && contentType.includes("text/html"))
  ) {
    csrfCache = null;
    throw new WafChallengeError(
      `ICA WAF challenge (HTTP ${res.status}). Open https://handlaprivatkund.ica.se/stores/${storeId}/ in the logged-in Chromium, then retry.`,
    );
  }

  if (res.status >= 300 && res.status < 400) {
    const location = res.headers.get("location") ?? "";
    throw new IcaError(
      `ICA Handla redirected (HTTP ${res.status}${location ? ` to ${location}` : ""}). The browser session may be logged out; log in again at https://handlaprivatkund.ica.se/stores/${storeId}/ in Chromium.`,
      { status: res.status, code: "REDIRECT" },
    );
  }

  if ((res.status === 401 || res.status === 403) && opts.retry !== false) {
    csrfCache = null;
    storageKey = undefined;
    return apiRequest(method, path, { ...opts, retry: false });
  }

  let json: any = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (!res.ok) {
    const code = json?.code ?? json?.error;
    const message =
      json?.message ??
      (text.slice(0, 300).replace(/\s+/g, " ").trim() || res.statusText);
    throw new IcaError(
      `ICA API ${method} ${path} -> ${res.status}${code ? ` (${code})` : ""}: ${message}`,
      { status: res.status, code, details: json ?? text.slice(0, 2000) },
    );
  }
  if (json === null && text.trim().length > 0) {
    throw new IcaError(
      `ICA API ${method} ${path} returned non-JSON (content-type ${contentType || "unknown"})`,
      { status: res.status, details: text.slice(0, 500) },
    );
  }
  return json;
}

function money(value: any): string | null {
  if (!value || typeof value !== "object") return null;
  if (typeof value.amount !== "string" && typeof value.amount !== "number") {
    return null;
  }
  return `${value.amount} ${value.currency ?? "SEK"}`;
}

function normalizeProduct(p: any) {
  const unit = p.unitPrice;
  return {
    productId: p.productId,
    retailerProductId: p.retailerProductId ?? null,
    name: p.name ?? null,
    brand: p.brand ?? null,
    packSize: p.packSizeDescription ?? null,
    price: money(p.price),
    promoPrice: money(p.promoPrice),
    unitPrice: unit?.price
      ? {
          amount: unit.price.amount,
          currency: unit.price.currency ?? "SEK",
          per: unit.unitName ?? unit.unit ?? null,
        }
      : null,
    promotions: Array.isArray(p.promotions)
      ? p.promotions
          .map((pr: any) => pr?.description ?? pr?.type ?? null)
          .filter(Boolean)
      : [],
    available: p.available !== false,
    maxQuantityReached: !!p.maxQuantityReached,
    quantityInBasket: p.quantityInBasket ?? 0,
    image: p.image?.src ?? p.imagePaths?.[0] ?? null,
  };
}

function summaryDelivery(d: any) {
  if (!d) return null;
  return {
    deliveryMethod: d.deliveryMethod ?? null,
    deliveryType: d.deliveryType ?? null,
    slotId: d.slotId ?? null,
    start: d.startTime ?? null,
    end: d.endTime ?? null,
    expiry: d.expiryTime ?? null,
    timeZone: d.timeZoneId ?? null,
    address: d.addressDetails?.displayAddress ?? null,
    destinationId: d.deliveryDestinationId ?? null,
    regionId: d.addressDetails?.regionId ?? null,
  };
}

export function sessionInfo() {
  const { storeId, cookies } = loadHandlaCookies();
  return {
    storeId,
    basePath: `/stores/${storeId}`,
    cookieNames: Object.keys(cookies).sort(),
    cookieDb: COOKIE_DB,
    userAgent: handlaUserAgent(),
  };
}

export async function searchStores(zip?: string) {
  const url = zip
    ? `${STORE_LOOKUP}?zip=${encodeURIComponent(zip)}`
    : `${STORE_LOOKUP}?groupby=citygroup&customerType=B2C`;
  const res = await fetch(url, {
    headers: { "User-Agent": handlaUserAgent(), Accept: "application/json" },
  });
  if (!res.ok) {
    throw new IcaError(`Store lookup failed: HTTP ${res.status}`, {
      status: res.status,
    });
  }
  const data = await res.json();
  const found = new Map<string, any>();
  const visit = (node: unknown) => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (!node || typeof node !== "object") return;
    const obj = node as Record<string, any>;
    if (obj.accountId && obj.name && !found.has(String(obj.accountId))) {
      found.set(String(obj.accountId), obj);
    }
    for (const value of Object.values(obj)) visit(value);
  };
  visit(data);
  const currentStoreId = loadHandlaCookies().storeId;
  const stores = [...found.values()]
    .filter((s) => (zip ? true : Number(s.onlineVersion ?? 0) >= 2))
    .map((s) => ({
      storeId: String(s.accountId),
      name: s.name,
      city: s.city ?? null,
      street: s.street ?? null,
      zipCode: s.zipCode ?? null,
      online: Number(s.onlineVersion ?? 0) >= 2,
      deliveryMethods: s.deliveryMethods ?? [],
      slug: s.slug ?? null,
      isCurrent: String(s.accountId) === currentStoreId,
    }))
    .sort((a, b) => Number(b.isCurrent) - Number(a.isCurrent));
  return { count: stores.length, currentStoreId, stores };
}

export async function searchProducts(
  query: string,
  opts: { limit?: number; pageToken?: string } = {},
) {
  const trimmed = query.trim();
  if (!trimmed) throw new IcaError("query must not be empty");
  const limit = Math.min(Math.max(Math.floor(opts.limit ?? 20), 1), 100);
  const params = new URLSearchParams({
    q: trimmed,
    tag: "web",
    maxPageSize: String(limit),
    maxProductsToDecorate: String(limit),
    includeAdditionalPageInfo: opts.pageToken ? "false" : "true",
  });
  if (opts.pageToken) params.set("pageToken", opts.pageToken);
  const data = await apiRequest(
    "GET",
    `/api/webproductpagews/v6/product-pages/search?${params.toString()}`,
  );
  const products: ReturnType<typeof normalizeProduct>[] = [];
  const seen = new Set<string>();
  for (const group of data?.productGroups ?? []) {
    for (const p of group.decoratedProducts ?? group.products ?? []) {
      if (!p?.productId || seen.has(p.productId)) continue;
      seen.add(p.productId);
      products.push(normalizeProduct(p));
      if (products.length >= limit) break;
    }
    if (products.length >= limit) break;
  }
  const { storeId } = loadHandlaCookies();
  return {
    query: trimmed,
    storeId,
    count: products.length,
    products,
    nextPageToken: data?.metadata?.nextPageToken ?? null,
  };
}

async function getCartRaw() {
  return apiRequest("GET", "/api/cart/v1/carts/active");
}

function summarizeCart(
  cart: any,
  decorated: Map<string, any>,
  storeId: string,
) {
  const group = cart.activeCheckoutGroup ?? null;
  const items = (cart.items ?? []).map((it: any) => {
    const p = decorated.get(it.productId);
    return {
      productId: it.productId,
      name: p?.name ?? null,
      brand: p?.brand ?? null,
      packSize: p?.packSizeDescription ?? null,
      quantity: it.quantity ?? 0,
      maxQuantityReached: !!it.maxQuantityReached,
      available: p?.available !== false,
      price: money(it.finalPrice ?? it.price),
      lineTotal: money(it.totalPrices?.finalPrice),
    };
  });
  return {
    storeId,
    cartId: cart.cartId ?? null,
    cartStatus: cart.cartStatus ?? null,
    orderId: group?.orderId ?? null,
    canCheckout: !!group?.canCheckout,
    basketAboveThreshold: !!group?.basketAboveThreshold,
    checkoutRestrictions: group?.checkoutRestrictions ?? [],
    shippingGroupType: group?.shippingGroupType ?? null,
    minimumCheckoutThreshold: money(group?.minimumCheckoutThreshold),
    delivery: summaryDelivery(group?.delivery),
    itemCount: items.reduce(
      (sum: number, item: any) => sum + (item.quantity ?? 0),
      0,
    ),
    totals: {
      items: money(cart.totals?.itemPriceAfterPromos),
      savings: money(cart.totals?.savingsPrice),
    },
    items,
  };
}

export async function getCart() {
  const { storeId } = loadHandlaCookies();
  const cart = await getCartRaw();
  const ids = (cart.items ?? [])
    .map((it: any) => it.productId)
    .filter(Boolean);
  const decorated = new Map<string, any>();
  if (ids.length > 0) {
    try {
      const res = await apiRequest("PUT", "/api/webproductpagews/v6/products", {
        body: ids,
      });
      for (const p of res?.products ?? []) {
        if (p?.productId) decorated.set(p.productId, p);
      }
    } catch {
      // Enrichment is best-effort; cart quantities remain authoritative.
    }
  }
  return summarizeCart(cart, decorated, storeId);
}

function mutationSummary(res: any) {
  if (!res || typeof res !== "object") return null;
  const nested =
    res.basketUpdateResult && typeof res.basketUpdateResult === "object"
      ? res.basketUpdateResult
      : {};
  const source = { ...res, ...nested };
  const list = (key: string) => {
    const value = source[key];
    return Array.isArray(value) && value.length > 0 ? value : undefined;
  };
  return {
    limitedItems: list("limitedItems")?.map((item: any) => ({
      productId: item.productId ?? item?.item?.productId ?? null,
      reason: item.reason ?? item.reasonCode ?? null,
    })),
    unavailableData: list("unavailableData"),
    pricingNotifications: list("pricingNotifications"),
    limitedPromotionIds: list("limitedPromotionIds"),
  };
}

async function applyQuantity(
  updates: Array<{ productId: string; quantity: number }>,
) {
  if (updates.length === 0) throw new IcaError("updates must not be empty");
  for (const update of updates) {
    if (!update.productId?.trim()) {
      throw new IcaError("Each update requires a productId");
    }
    if (!Number.isInteger(update.quantity) || update.quantity === 0) {
      throw new IcaError("Each quantity delta must be a non-zero integer");
    }
  }
  return apiRequest("POST", "/api/cart/v1/carts/active/apply-quantity", {
    body: updates,
  });
}

export async function addToCart(productId: string, quantity = 1) {
  const id = productId?.trim();
  if (!id) throw new IcaError("productId is required");
  if (!Number.isInteger(quantity) || quantity < 1) {
    throw new IcaError("quantity must be a positive integer");
  }
  const res = await applyQuantity([{ productId: id, quantity }]);
  const cart = await getCart();
  const item = cart.items.find((entry: any) => entry.productId === id);
  return {
    productId: id,
    name: item?.name ?? null,
    delta: quantity,
    quantity: item?.quantity ?? 0,
    ...mutationSummary(res),
    itemCount: cart.itemCount,
    totals: cart.totals,
    canCheckout: cart.canCheckout,
    checkoutRestrictions: cart.checkoutRestrictions,
    delivery: cart.delivery,
  };
}

export async function setCartQuantity(productId: string, quantity: number) {
  const id = productId?.trim();
  if (!id) throw new IcaError("productId is required");
  if (!Number.isInteger(quantity) || quantity < 0) {
    throw new IcaError("quantity must be a non-negative integer");
  }
  const raw = await getCartRaw();
  const current =
    (raw.items ?? []).find((item: any) => item.productId === id)?.quantity ?? 0;
  const delta = quantity - current;
  const res =
    delta === 0
      ? null
      : await applyQuantity([{ productId: id, quantity: delta }]);
  const cart = await getCart();
  const item = cart.items.find((entry: any) => entry.productId === id);
  return {
    changed: delta !== 0,
    productId: id,
    name: item?.name ?? null,
    previousQuantity: current,
    requestedQuantity: quantity,
    delta,
    quantity: item?.quantity ?? 0,
    ...(res ? mutationSummary(res) : {}),
    itemCount: cart.itemCount,
    totals: cart.totals,
    canCheckout: cart.canCheckout,
    checkoutRestrictions: cart.checkoutRestrictions,
    delivery: cart.delivery,
  };
}

export async function removeFromCart(productId: string) {
  return setCartQuantity(productId, 0);
}

async function getCheckoutSummaryRaw() {
  return apiRequest("GET", "/api/cart/v1/carts/active/checkout-summary");
}

export async function getCheckoutSummary() {
  const { storeId } = loadHandlaCookies();
  const cs = await getCheckoutSummaryRaw();
  const group = cs.activeCheckoutGroup ?? null;
  const delivery = summaryDelivery(group?.delivery);
  return {
    storeId,
    cartId: cs.cartId ?? null,
    cartStatus: cs.cartStatus ?? null,
    orderId: cs.orderId ?? group?.orderId ?? null,
    canCheckout: !!group?.canCheckout,
    basketAboveThreshold: !!group?.basketAboveThreshold,
    checkoutRestrictions: group?.checkoutRestrictions ?? [],
    shippingGroupType: group?.shippingGroupType ?? null,
    shippingGroupTypeDisplayName: group?.shippingGroupTypeDisplayName ?? null,
    minimumCheckoutThreshold: money(group?.minimumCheckoutThreshold),
    delivery,
    slotExpired: delivery?.expiry
      ? Date.parse(delivery.expiry) < Date.now()
      : false,
    itemCount: (cs.items ?? []).reduce(
      (sum: number, item: any) => sum + (item.quantity ?? 0),
      0,
    ),
    totals: {
      items: money(cs.totals?.itemPriceAfterPromos),
      charges: money(cs.totals?.chargesPrice),
      savings: money(cs.totals?.savingsPrice),
      vouchersSavings: money(cs.totals?.vouchersSavingsPrice),
      total: money(cs.totals?.totalPrice),
      remainingToMinimum: money(
        cs.totals?.remainingAmountToMinimumCheckoutThreshold,
      ),
    },
    paymentSplit: {
      paidByLoyalty: money(cs.totals?.paymentSplit?.paidByLoyalty),
      remaining: money(cs.totals?.paymentSplit?.remainingPayment),
    },
    appliedPaymentChecks: (cs.appliedPaymentChecks ?? [])
      .map((check: any) => check?.paymentCheckId ?? check ?? null)
      .filter(Boolean),
  };
}

export async function listSlots(
  opts: { numberOfDays?: number; includeUnavailable?: boolean } = {},
) {
  const { storeId } = loadHandlaCookies();
  const cart = await getCartRaw();
  const group = cart.activeCheckoutGroup;
  const delivery = group?.delivery;
  if (!delivery?.deliveryDestinationId) {
    throw new IcaError(
      "The active cart has no delivery destination; cannot list delivery slots.",
    );
  }
  const regionId = cart.regionId ?? delivery.addressDetails?.regionId;
  const body = {
    deliveryDestinationId: delivery.deliveryDestinationId,
    regionId,
    displayConfiguration: "DELIVERY_METHOD",
    shippingGroupType: group.shippingGroupType,
    numberOfDays: Math.min(Math.max(opts.numberOfDays ?? 7, 1), 21),
  };
  const data = await apiRequest("POST", "/api/ecomslots/v2/slots", { body });
  const slots: any[] = [];
  const seen = new Set<string>();
  for (const carrier of data?.carriers ?? []) {
    for (const day of carrier.gridSlots ?? []) {
      for (const slot of day.slots ?? []) {
        if (!slot?.slotId || seen.has(slot.slotId)) continue;
        const attributes: string[] = slot.attributes ?? [];
        if (!opts.includeUnavailable && !attributes.includes("AVAILABLE")) {
          continue;
        }
        seen.add(slot.slotId);
        slots.push({
          slotId: slot.slotId,
          date: day.day ?? null,
          start: slot.slotWindow?.startTime ?? null,
          end: slot.slotWindow?.endTime ?? null,
          attributes,
          badges: slot.badges ?? [],
        });
      }
    }
  }
  slots.sort(
    (a, b) => Date.parse(a.start ?? "") - Date.parse(b.start ?? ""),
  );
  return {
    storeId,
    timeZoneId: data?.timeZoneId ?? null,
    current: summaryDelivery(delivery),
    minimumOrder: money(data?.minimumOrderValue),
    deliveryPriceModificationLevels:
      data?.deliveryPriceModificationLevels ?? null,
    count: slots.length,
    slots,
  };
}

export async function selectSlot(slotId: string) {
  const id = slotId?.trim();
  if (!id) throw new IcaError("slotId is required");
  const available = await listSlots({ includeUnavailable: true });
  const chosen = available.slots.find((slot) => slot.slotId === id);
  if (!chosen) {
    throw new IcaError(
      `Slot ${id} was not returned by the slot listing; call ica_list_delivery_slots first.`,
    );
  }
  if (!chosen.attributes.includes("AVAILABLE")) {
    throw new IcaError(
      `Slot ${id} is not AVAILABLE (attributes: ${chosen.attributes.join(", ") || "none"}).`,
    );
  }
  const { storeId } = loadHandlaCookies();
  const cart = await getCartRaw();
  const group = cart.activeCheckoutGroup;
  const delivery = group?.delivery;
  if (!delivery?.deliveryDestinationId) {
    throw new IcaError("The active cart has no delivery destination.");
  }
  const regionId = cart.regionId ?? delivery.addressDetails?.regionId;
  const reservation = await apiRequest(
    "POST",
    "/api/ecomslots/v1/slots/reservation",
    {
      body: {
        regionId,
        slotId: id,
        deliveryDestinationId: delivery.deliveryDestinationId,
      },
    },
  );
  const data = reservation?.slot
    ? reservation
    : (reservation?.responseData ?? reservation);
  const draftBasketId = data?.confirmationData?.draftBasketId;
  const confirmBody: Record<string, any> = {
    shippingGroupType: group.shippingGroupType,
    deliveryDestinationId: delivery.deliveryDestinationId,
    regionId,
  };
  if (draftBasketId) confirmBody.draftBasketId = draftBasketId;
  await apiRequest("PUT", "/api/ecomslots/v1/slots/confirm", {
    body: confirmBody,
  });
  let updated = await getCartRaw();
  let updatedGroup = updated.activeCheckoutGroup;
  const restrictions: string[] = updatedGroup?.checkoutRestrictions ?? [];
  if (
    !updatedGroup?.canCheckout &&
    (!updatedGroup?.delivery ||
      restrictions.includes("MISSING_SLOT") ||
      restrictions.includes("INVALID_SLOT"))
  ) {
    try {
      await apiRequest("POST", "/api/cart/v1/carts/active/checkout-start", {
        body: { shippingGroupType: group.shippingGroupType },
      });
      updated = await getCartRaw();
      updatedGroup = updated.activeCheckoutGroup;
    } catch {}
  }
  return {
    storeId,
    reserved: {
      slotId: data?.slot?.slotId ?? id,
      start: data?.slot?.slotWindow?.startTime ?? chosen.start,
      end: data?.slot?.slotWindow?.endTime ?? chosen.end,
      expiry: data?.slot?.expiryTime ?? null,
      limitedProducts: data?.confirmationData?.limitedProducts?.length ?? 0,
      draftBasket: !!draftBasketId,
    },
    delivery: summaryDelivery(updatedGroup?.delivery),
    canCheckout: !!updatedGroup?.canCheckout,
    checkoutRestrictions: updatedGroup?.checkoutRestrictions ?? [],
    itemCount: (updated.items ?? []).reduce(
      (sum: number, item: any) => sum + (item.quantity ?? 0),
      0,
    ),
    totals: {
      items: money(updated.totals?.itemPriceAfterPromos),
      savings: money(updated.totals?.savingsPrice),
    },
  };
}

export async function getPaymentOptions() {
  const { storeId } = loadHandlaCookies();
  const [cs, cart] = await Promise.all([
    getCheckoutSummaryRaw(),
    getCartRaw(),
  ]);
  const productIds = (cart.items ?? [])
    .map((item: any) => item.productId)
    .filter(Boolean);
  const [walletItems, paymentSummary] = await Promise.all([
    apiRequest("GET", "/api/walletservice/v3/wallet-items"),
    apiRequest("POST", "/api/orderpayment/v2/payment-checkout-summary", {
      body: { productIds },
    }),
  ]);
  let checks: any = null;
  try {
    checks = await apiRequest(
      "POST",
      "/api/paymentchecks/v1/payment-checks/available",
      {
        body: {
          basketTotal: cs.totals?.itemPriceAfterPromos,
          orderId:
            cs.orderId ??
            cs.activeCheckoutGroup?.orderId ??
            cart.activeCheckoutGroup?.orderId,
        },
      },
    );
  } catch {}
  const currency = paymentSummary?.currency ?? "SEK";
  return {
    storeId,
    paymentMethodGroups: (paymentSummary?.paymentMethodGroups ?? []).map(
      (group: any) => ({
        name: group.name,
        available: group.available !== false,
        displayable: group.displayable !== false,
        applicableType: group.applicableType ?? null,
      }),
    ),
    checkoutPayment: paymentSummary?.checkoutPayment
      ? {
          amountPaidByCustomer: `${paymentSummary.checkoutPayment.amountPaidByCustomer} ${currency}`,
          amountToBeCharged: `${paymentSummary.checkoutPayment.amountToBeCharged} ${currency}`,
          amountToBeRefunded: `${paymentSummary.checkoutPayment.amountToBeRefunded} ${currency}`,
        }
      : null,
    checkoutRestrictions: paymentSummary?.checkoutRestrictions ?? [],
    walletItems: (Array.isArray(walletItems) ? walletItems : []).map(
      (item: any) => ({
        walletItemId: item.walletItemId ?? null,
        isDefault: !!item.isDefault,
        expired: !!item.expired,
        paymentMethod: item.paymentMethod ?? null,
        paymentMethodGroup: item.paymentMethodGroup ?? null,
        lastFourDigits: item.details?.lastFourDigits ?? null,
        cardType: item.details?.cardTypeDisplayName ?? null,
      }),
    ),
    paymentChecks: (checks?.availablePaymentChecks ?? []).map((check: any) => ({
      paymentCheckId: check.paymentCheckId ?? null,
      amount: money(check.paymentCheckAmount),
      expiryDate: check.expiryDate ?? null,
    })),
  };
}

export async function checkoutPrepare() {
  const summary = await getCheckoutSummary();
  let slots: Awaited<ReturnType<typeof listSlots>> | null = null;
  let slotsError: string | null = null;
  try {
    slots = await listSlots({ numberOfDays: 7 });
  } catch (error) {
    slotsError = error instanceof Error ? error.message : String(error);
  }
  const payments = await getPaymentOptions();
  return {
    summary,
    slots,
    slotsError,
    payments,
    readyToPlaceOrder:
      summary.canCheckout &&
      summary.checkoutRestrictions.length === 0 &&
      !!summary.delivery &&
      summary.itemCount > 0,
  };
}

export interface PlaceOrderOpts {
  confirm: boolean;
  paymentMethodGroup?: string;
  paymentMethodType?: string;
  walletItemId?: string;
  toSave?: boolean;
  paymentCheckIds?: string[];
  billingAddressId?: string;
  acknowledgeTerms?: boolean;
}

export async function placeOrder(opts: PlaceOrderOpts) {
  if (opts.confirm !== true) {
    throw new IcaError(
      "Refusing to place an order: pass confirm=true only when you intend to submit the purchase.",
      { code: "CONFIRM_REQUIRED" },
    );
  }
  const { storeId } = loadHandlaCookies();
  const [cart, cs] = await Promise.all([
    getCartRaw(),
    getCheckoutSummaryRaw(),
  ]);
  const group = cs.activeCheckoutGroup ?? cart.activeCheckoutGroup;
  const restrictions: string[] = group?.checkoutRestrictions ?? [];
  if (!group?.canCheckout) {
    throw new IcaError(
      `Cart cannot check out right now (restrictions: ${restrictions.join(", ") || "none"}).`,
      { code: "CANNOT_CHECKOUT", details: { restrictions } },
    );
  }
  if (restrictions.length > 0) {
    throw new IcaError(
      `Cart has checkout restrictions: ${restrictions.join(", ")}.`,
      { code: "CHECKOUT_RESTRICTIONS", details: { restrictions } },
    );
  }
  if (!group?.delivery) {
    throw new IcaError(
      "No delivery slot is selected; call ica_list_delivery_slots and ica_select_delivery_slot first.",
      { code: "MISSING_SLOT" },
    );
  }
  if ((cart.items ?? []).length === 0) {
    throw new IcaError("Cart is empty.", { code: "EMPTY_BASKET" });
  }
  const warnings: string[] = [];
  if (
    group.delivery.expiryTime &&
    Date.parse(group.delivery.expiryTime) < Date.now()
  ) {
    warnings.push(
      "The selected delivery slot reservation has expired; the server may reject the checkout or require a new slot.",
    );
  }

  let termsAcknowledged = false;
  let termsError: string | null = null;
  if (opts.acknowledgeTerms !== false) {
    try {
      await apiRequest(
        "POST",
        "/api/order/v4/checkout/terms-and-conditions/acknowledge",
      );
      termsAcknowledged = true;
    } catch (error) {
      termsError = error instanceof Error ? error.message : String(error);
    }
  }

  const paymentMethod: Record<string, any> = {
    group: opts.paymentMethodGroup ?? "PAY_NOW",
    type: opts.paymentMethodType ?? "UNKNOWN",
    toSave: !!opts.toSave,
  };
  if (opts.walletItemId) paymentMethod.walletItemId = opts.walletItemId;
  const body: Record<string, any> = {
    paymentMethod,
    redirectUrl: `${BASE}/stores/${storeId}/checkout/3ds/end`,
  };
  if (opts.billingAddressId) body.billingAddressId = opts.billingAddressId;
  if (opts.paymentCheckIds?.length) {
    body.paymentCheckIds = opts.paymentCheckIds;
  }

  const res = await apiRequest("POST", "/api/orderpayment/v2/checkout", {
    rawBody: JSON.stringify(body),
    headers: {
      "Content-Type":
        "application/vnd.ocado.orderpayment.customer-initiated-active-session-based+json",
      Accept: "application/json",
    },
  });

  const baseResult = { termsAcknowledged, termsError, warnings };
  const completeUrl = (orderId: string) =>
    `${BASE}/stores/${storeId}/checkout/complete?orderId=${encodeURIComponent(orderId)}`;

  if (res?.type === "checkout-result-response" || res?.orderId) {
    const orderId = res?.orderId != null ? String(res.orderId) : null;
    return {
      status: "completed",
      orderId,
      checkoutId: res?.checkoutId ?? null,
      completeUrl: orderId ? completeUrl(orderId) : null,
      ...baseResult,
    };
  }
  if (res?.type === "payment-session-response") {
    return {
      status: "payment_required",
      mode: "psp_session",
      checkoutId: res?.checkoutId ?? null,
      authenticationUrl: typeof res?.url === "string" ? res.url : null,
      pspSession: res?.pspSession
        ? {
            environment: res.pspSession.environment ?? null,
            hasPublicKey: !!res.pspSession.publicKey,
          }
        : null,
      note: "ICA started a hosted payment session. Complete card authentication in the ICA checkout in Chromium; then pass the PSP resultToken to ica_complete_payment.",
      ...baseResult,
    };
  }
  if (typeof res?.url === "string" && res.url.length > 0) {
    return {
      status: "payment_required",
      mode: "authentication_url",
      checkoutId: res?.checkoutId ?? null,
      authenticationUrl: res.url,
      note: "Open authenticationUrl to finish payment/3DS, then pass the resulting resultToken to ica_complete_payment.",
      ...baseResult,
    };
  }
  return {
    status: "unknown",
    checkoutId: res?.checkoutId ?? null,
    responseType: res?.type ?? null,
    ...baseResult,
  };
}

export async function completePayment(resultToken: string) {
  const token = resultToken?.trim();
  if (!token) throw new IcaError("resultToken is required");
  const { storeId } = loadHandlaCookies();
  const res = await apiRequest(
    "POST",
    "/api/orderpayment/v1/checkout/validate",
    { body: { resultToken: token } },
  );
  const orderId =
    res?.orderId != null
      ? String(res.orderId)
      : res?.order?.orderId != null
        ? String(res.order.orderId)
        : null;
  return {
    status: orderId ? "completed" : "unknown",
    orderId,
    completeUrl: orderId
      ? `${BASE}/stores/${storeId}/checkout/complete?orderId=${encodeURIComponent(orderId)}`
      : null,
    responseType: res?.type ?? null,
  };
}

function normalizeOrder(order: any) {
  return {
    orderId: order.orderId != null ? String(order.orderId) : null,
    status: order.status ?? null,
    orderReference: order.orderReference ?? null,
    totalItems: order.totalItems ?? null,
    deliveryMethod: order.deliveryMethod ?? null,
    deliveryType: order.deliveryType ?? null,
    slotId: order.slotId ?? null,
    deliveryStart: order.dates?.deliveryStartDate ?? null,
    deliveryEnd: order.dates?.deliveryEndDate ?? null,
    total: money(order.orderTotals?.totalPrice ?? order.orderTotals?.finalPrice),
    savings: money(order.orderTotals?.totalSavings),
    wasEdited: order.wasEdited ?? null,
  };
}

export async function listOrders(limit = 10) {
  const data = await apiRequest("GET", "/api/order/v6/orders");
  const ids: string[] = Array.isArray(data?.result)
    ? data.result.map(String)
    : Object.keys(data?.entities?.order ?? {});
  const entities = data?.entities?.order ?? {};
  const cap = Math.min(Math.max(Math.floor(limit), 1), 50);
  return {
    orders: ids.slice(0, cap).map((id) =>
      normalizeOrder({
        ...(entities[id] ?? {}),
        orderId: entities[id]?.orderId ?? id,
      }),
    ),
    nextPageToken: data?.nextPageToken ?? null,
  };
}

export async function getOrder(orderId: string) {
  const id = orderId?.trim();
  if (!id) throw new IcaError("orderId is required");
  const data = await apiRequest(
    "GET",
    `/api/order/v6/orders/${encodeURIComponent(id)}`,
  );
  const entity = data?.entities?.order?.[id];
  const direct =
    data && typeof data === "object" && data.orderId != null ? data : null;
  const result = Array.isArray(data?.result)
    ? data.result.find((entry: any) => String(entry?.orderId ?? entry) === id)
    : data?.result;
  const order =
    entity ??
    direct ??
    (result && typeof result === "object" && result.orderId != null
      ? result
      : null);
  if (!order) {
    throw new IcaError(`Order ${id} was not found in the response.`, {
      code: "ORDER_NOT_FOUND",
    });
  }
  return normalizeOrder({ ...order, orderId: order.orderId ?? id });
}
