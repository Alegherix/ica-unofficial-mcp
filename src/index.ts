#!/usr/bin/env bun
import { createInterface } from "node:readline";
import {
  addToCart,
  checkoutPrepare,
  completePayment,
  getCart,
  getCheckoutSummary,
  getOrder,
  getPaymentOptions,
  IcaError,
  listOrders,
  listSlots,
  placeOrder,
  removeFromCart,
  searchProducts,
  searchStores,
  selectSlot,
  sessionInfo,
  setCartQuantity,
  WafChallengeError,
} from "./ica";

const VERSION = "0.1.0";

type Args = Record<string, unknown>;

function stringArg(args: Args, key: string): string | undefined {
  const value = args[key];
  return typeof value === "string" ? value : undefined;
}

function numberArg(args: Args, key: string): number | undefined {
  const value = args[key];
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function booleanArg(args: Args, key: string): boolean | undefined {
  const value = args[key];
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  return undefined;
}

function requiredString(args: Args, key: string): string {
  const value = stringArg(args, key)?.trim();
  if (!value) throw new IcaError(`${key} is required`);
  return value;
}

const TOOLS = [
  {
    name: "ica_session_info",
    description:
      "Show the ICA Handla store/session detected from the logged-in Chromium profile (no secrets).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ica_search_stores",
    description:
      "Find ICA stores. Pass a Swedish postal code for nearby stores, or omit it to list online-capable ICA stores.",
    inputSchema: {
      type: "object",
      properties: {
        zip: { type: "string", description: "Swedish postal code, digits only" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ica_search_products",
    description:
      "Search products in the currently selected ICA Handla store. Returns productId (UUID, needed for add_to_cart), name, brand, pack size, price, promotions, availability, and image.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Default 20",
        },
        pageToken: {
          type: "string",
          description: "nextPageToken from a previous search",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_get_cart",
    description:
      "Get the active ICA Handla cart with product names, quantities and totals.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ica_add_to_cart",
    description:
      "Increase the quantity of a product in the active cart (delta). Use productId from ica_search_products.",
    inputSchema: {
      type: "object",
      properties: {
        productId: { type: "string" },
        quantity: { type: "integer", minimum: 1, description: "Default 1" },
      },
      required: ["productId"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_set_cart_quantity",
    description:
      "Set a product's quantity in the active cart to an absolute value. Quantity 0 removes the item.",
    inputSchema: {
      type: "object",
      properties: {
        productId: { type: "string" },
        quantity: { type: "integer", minimum: 0 },
      },
      required: ["productId", "quantity"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_remove_from_cart",
    description: "Remove a product entirely from the active cart.",
    inputSchema: {
      type: "object",
      properties: { productId: { type: "string" } },
      required: ["productId"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_get_checkout_summary",
    description:
      "Read checkout eligibility, restrictions, totals, delivery slot and expiry for the active cart.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ica_list_delivery_slots",
    description:
      "List bookable delivery slots (default: AVAILABLE slots only) for the active cart's delivery destination.",
    inputSchema: {
      type: "object",
      properties: {
        numberOfDays: { type: "integer", minimum: 1, maximum: 21, description: "Default 7" },
        includeUnavailable: { type: "boolean", description: "Default false" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ica_select_delivery_slot",
    description:
      "Reserve and confirm a delivery slot for the active cart. Changes the cart's delivery time.",
    inputSchema: {
      type: "object",
      properties: { slotId: { type: "string" } },
      required: ["slotId"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_get_payment_options",
    description:
      "Read available payment method groups, saved wallet items (last four digits only), and payment checks.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ica_checkout_prepare",
    description:
      "One read-only call that returns checkout summary, available delivery slots and payment options, plus readyToPlaceOrder.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "ica_place_order",
    description:
      "SUBMIT A REAL ORDER for the current cart. Requires confirm=true and an explicit user request to purchase. Returns either completed (orderId) or payment_required (PSP authentication URL/session) — payment authentication may still need the user in a browser. Cannot be undone from this tool.",
    inputSchema: {
      type: "object",
      properties: {
        confirm: {
          type: "boolean",
          description: "Must be true; only set when the user has explicitly asked to place this order",
        },
        paymentMethodGroup: { type: "string", description: "Default PAY_NOW" },
        paymentMethodType: {
          type: "string",
          description: "Default UNKNOWN (new card via hosted PSP); for saved wallet items use the wallet item's paymentMethod",
        },
        walletItemId: { type: "string" },
        toSave: { type: "boolean" },
        paymentCheckIds: { type: "array", items: { type: "string" } },
        billingAddressId: { type: "string" },
        acknowledgeTerms: { type: "boolean", description: "Default true" },
      },
      required: ["confirm"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_complete_payment",
    description:
      "Finish a payment-required checkout by validating the PSP/3DS resultToken, returning the resulting orderId.",
    inputSchema: {
      type: "object",
      properties: { resultToken: { type: "string" } },
      required: ["resultToken"],
      additionalProperties: false,
    },
  },
  {
    name: "ica_list_orders",
    description: "List recent ICA Handla orders for this account.",
    inputSchema: {
      type: "object",
      properties: { limit: { type: "integer", minimum: 1, maximum: 50 } },
      additionalProperties: false,
    },
  },
  {
    name: "ica_get_order",
    description: "Get one ICA Handla order by orderId.",
    inputSchema: {
      type: "object",
      properties: { orderId: { type: "string" } },
      required: ["orderId"],
      additionalProperties: false,
    },
  },
];

async function callTool(name: string, args: Args): Promise<unknown> {
  switch (name) {
    case "ica_session_info":
      return sessionInfo();
    case "ica_search_stores":
      return searchStores(stringArg(args, "zip"));
    case "ica_search_products":
      return searchProducts(requiredString(args, "query"), {
        limit: numberArg(args, "limit"),
        pageToken: stringArg(args, "pageToken"),
      });
    case "ica_get_cart":
      return getCart();
    case "ica_add_to_cart":
      return addToCart(
        requiredString(args, "productId"),
        numberArg(args, "quantity") ?? 1,
      );
    case "ica_set_cart_quantity": {
      const quantity = numberArg(args, "quantity");
      if (quantity === undefined) throw new IcaError("quantity is required");
      return setCartQuantity(requiredString(args, "productId"), quantity);
    }
    case "ica_remove_from_cart":
      return removeFromCart(requiredString(args, "productId"));
    case "ica_get_checkout_summary":
      return getCheckoutSummary();
    case "ica_list_delivery_slots":
      return listSlots({
        numberOfDays: numberArg(args, "numberOfDays"),
        includeUnavailable: booleanArg(args, "includeUnavailable"),
      });
    case "ica_select_delivery_slot":
      return selectSlot(requiredString(args, "slotId"));
    case "ica_get_payment_options":
      return getPaymentOptions();
    case "ica_checkout_prepare":
      return checkoutPrepare();
    case "ica_place_order": {
      if (args.confirm !== true) {
        throw new IcaError(
          "ica_place_order requires confirm=true; only call it when the user explicitly asks to place the order.",
          { code: "CONFIRM_REQUIRED" },
        );
      }
      return placeOrder({
        confirm: true,
        paymentMethodGroup: stringArg(args, "paymentMethodGroup"),
        paymentMethodType: stringArg(args, "paymentMethodType"),
        walletItemId: stringArg(args, "walletItemId"),
        toSave: booleanArg(args, "toSave"),
        paymentCheckIds: Array.isArray(args.paymentCheckIds)
          ? args.paymentCheckIds.filter(
              (value): value is string => typeof value === "string",
            )
          : undefined,
        billingAddressId: stringArg(args, "billingAddressId"),
        acknowledgeTerms: booleanArg(args, "acknowledgeTerms"),
      });
    }
    case "ica_complete_payment":
      return completePayment(requiredString(args, "resultToken"));
    case "ica_list_orders":
      return listOrders(numberArg(args, "limit") ?? 10);
    case "ica_get_order":
      return getOrder(requiredString(args, "orderId"));
    default:
      throw new IcaError(`Unknown tool: ${name}`, { code: "UNKNOWN_TOOL" });
  }
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

function errorPayload(error: unknown): JsonRpcError {
  if (error instanceof IcaError) {
    return {
      code: error.code === "CONFIRM_REQUIRED" ? -32000 : -32001,
      message: error.message,
      data: {
        code: error.code,
        status: error.status,
        ...(error instanceof WafChallengeError ? { wafChallenge: true } : {}),
      },
    };
  }
  return {
    code: -32603,
    message: error instanceof Error ? error.message : String(error),
  };
}

async function handleRpc(message: JsonRpcRequest): Promise<unknown> {
  const id = message.id ?? null;
  if (message.id === undefined) return undefined; // notification, no reply
  try {
    switch (message.method) {
      case "initialize": {
        const requested =
          typeof message.params?.protocolVersion === "string"
            ? message.params.protocolVersion
            : "2024-11-05";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: requested,
            capabilities: { tools: {} },
            serverInfo: { name: "ica-handla", version: VERSION },
          },
        };
      }
      case "ping":
        return { jsonrpc: "2.0", id, result: {} };
      case "tools/list":
        return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
      case "tools/call": {
        const name =
          typeof message.params?.name === "string" ? message.params.name : "";
        const rawArgs = message.params?.arguments;
        const args =
          rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
            ? (rawArgs as Args)
            : {};
        try {
          const result = await callTool(name, args);
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(result) }],
            },
          };
        } catch (error) {
          const payload = errorPayload(error);
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    error: payload.message,
                    code: payload.data,
                  }),
                },
              ],
              isError: true,
            },
          };
        }
      }
      default:
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${message.method}` },
        };
    }
  } catch (error) {
    return { jsonrpc: "2.0", id, error: errorPayload(error) };
  }
}

async function runMcp(): Promise<void> {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`,
      );
      continue;
    }
    const response = await handleRpc(parsed);
    if (response !== undefined) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  }
}

function parseCli(argv: string[]): {
  positional: string[];
  flags: Record<string, string | boolean>;
} {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

const USAGE = `ica-handla ${VERSION} — unofficial ICA Handla Online CLI + MCP server

Usage:
  ica-handla mcp                       Run MCP stdio server
  ica-handla session                   Show detected store and cookie names
  ica-handla store [zip]               Search stores (postal code optional)
  ica-handla search <query> [--limit N] [--page-token T]
  ica-handla cart                      Show the active cart
  ica-handla add <productId> [--quantity N]
  ica-handla set <productId> <quantity>
  ica-handla remove <productId>
  ica-handla checkout                  Show checkout summary
  ica-handla slots [--days N] [--all]
  ica-handla select-slot <slotId>
  ica-handla payment-options           Show payment groups / wallet items
  ica-handla prepare                   Summary + slots + payment options
  ica-handla place-order --confirm [--group PAY_NOW] [--type UNKNOWN] [--wallet-id ID] [--save] [--no-terms]
  ica-handla complete-payment <resultToken>
  ica-handla orders [--limit N]
  ica-handla order <orderId>

Cookies are read live from the logged-in Chromium profile (default ~/.config/chromium/Default/Cookies).
Env overrides: ICA_CHROME_COOKIE_DB, ICA_SAFE_STORAGE_KEY, ICA_STORE_ID, ICA_USER_AGENT, ICA_CHROMIUM_BIN.
`;

async function runCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === "help" || command === "--help" || command === "-h") {
    process.stdout.write(USAGE);
    return 0;
  }
  if (command === "mcp") {
    await runMcp();
    return 0;
  }
  const { positional, flags } = parseCli(rest);
  const flagString = (name: string): string | undefined => {
    const value = flags[name];
    return typeof value === "string" ? value : undefined;
  };
  let result: unknown;
  switch (command) {
    case "session":
      result = sessionInfo();
      break;
    case "store":
      result = await searchStores(positional[0]);
      break;
    case "search":
      result = await searchProducts(positional.join(" ").trim(), {
        limit: numberArg(flags, "limit"),
        pageToken: flagString("page-token"),
      });
      break;
    case "cart":
      result = await getCart();
      break;
    case "add": {
      const quantity = numberArg(flags, "quantity") ?? numberArg(flags, "qty") ?? 1;
      result = await addToCart(positional[0] ?? "", quantity);
      break;
    }
    case "set": {
      const quantity = Number(positional[1]);
      if (!Number.isFinite(quantity)) throw new IcaError("quantity is required");
      result = await setCartQuantity(positional[0] ?? "", quantity);
      break;
    }
    case "remove":
      result = await removeFromCart(positional[0] ?? "");
      break;
    case "checkout":
      result = await getCheckoutSummary();
      break;
    case "slots":
      result = await listSlots({
        numberOfDays: numberArg(flags, "days"),
        includeUnavailable: flags.all === true,
      });
      break;
    case "select-slot":
      result = await selectSlot(positional[0] ?? "");
      break;
    case "payment-options":
      result = await getPaymentOptions();
      break;
    case "prepare":
      result = await checkoutPrepare();
      break;
    case "place-order": {
      if (flags.confirm !== true) {
        throw new IcaError(
          "place-order requires --confirm; only use it when you intend to submit the order.",
          { code: "CONFIRM_REQUIRED" },
        );
      }
      result = await placeOrder({
        confirm: true,
        paymentMethodGroup: flagString("group"),
        paymentMethodType: flagString("type"),
        walletItemId: flagString("wallet-id"),
        toSave: flags.save === true,
        acknowledgeTerms: flags["no-terms"] === true ? false : undefined,
      });
      break;
    }
    case "complete-payment":
      result = await completePayment(positional[0] ?? "");
      break;
    case "orders":
      result = await listOrders(numberArg(flags, "limit") ?? 10);
      break;
    case "order":
      result = await getOrder(positional[0] ?? "");
      break;
    default:
      throw new IcaError(`Unknown command: ${command}. Run: ica-handla help`);
  }
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return 0;
}

try {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  const extra =
    error instanceof IcaError
      ? {
          ...(error.code ? { code: error.code } : {}),
          ...(error.status ? { status: error.status } : {}),
          ...(error instanceof WafChallengeError ? { wafChallenge: true } : {}),
        }
      : {};
  process.stderr.write(`${JSON.stringify({ error: message, ...extra })}\n`);
  process.exit(1);
}
