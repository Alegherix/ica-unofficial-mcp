# ICA Unofficial MCP

Unofficial CLI (`ica-handla`) + MCP stdio server for **ICA Handla Online** (`handlaprivatkund.ica.se`), written in [Blood](https://github.com/anomalyco/blood).
It wraps the same private web API the ICA storefront SPA uses, authenticated with the
cookies of a real Chromium session logged into ICA Handla.

- No browser automation, no Playwright, no CAPTCHA solving: reads cookies (and CSRF) from
  the existing Chromium profile and makes plain HTTP requests.
- Search products, read the cart, add/remove items, choose a delivery slot, inspect
  payment options, and initiate checkout / complete PSP payment via API.
- Requires a Swedish egress IP (ICA is Sweden-locked) and a live ICA Handla login in
  Chromium (`~/.config/chromium/Default/Cookies`, profile `Default`).

> Not affiliated with ICA. Private undocumented API; it can change or break without notice.
> Use only on your own account, at low request volume, and respect ICA's terms.

> Blood is early pre-alpha and its `std.crypto` / `pkg/tls` are unaudited. This is a
> personal tool, not production software.

## Requirements

- [Blood](https://github.com/anomalyco/blood) (built and tested with `v0.0.19`) and its prerequisites (Clang 16+)
- Chromium logged into ICA Handla with a store selected, currently open (or at least
  with an unexpired cookie DB and `aws-waf-token`)
- `secret-tool` (libsecret) providing `secret-tool lookup application chromium`
  for cookie decryption; override with `ICA_SAFE_STORAGE_KEY` if needed
- `sqlite3` and `openssl` (cookie DB reads and AES-128-CBC cookie decrypt)
- Developed and tested on Linux. macOS/Windows cookie + keyring paths are not implemented
  yet; point `ICA_CHROME_COOKIE_DB` and `ICA_SAFE_STORAGE_KEY` at them manually.

## Setup

```bash
git clone git@github.com:Alegherix/ica-unofficial-mcp.git
cd ica-unofficial-mcp
blood pkg lock
blood build ica_handla.main -o .build/ica-handla
ln -sf "$PWD/bin/ica-handla" ~/.local/bin/ica-handla
ica-handla session   # should show your store id and cookie names
```

`bin/ica-handla` runs `.build/ica-handla` when present, else falls back to
`blood run <repo> -- ...` (slower startup).

Then register the MCP server in your client. Example for omp
(`~/.omp/agent/mcp.json`, or project `.mcp.json`):

```json
{
  "mcpServers": {
    "ica-handla": {
      "command": "/home/YOU/src/ica-unofficial-mcp/bin/ica-handla",
      "args": ["mcp"],
      "enabled": true
    }
  }
}
```

Keep ICA Handla open and logged in in Chromium while using it; the CLI reads the live
cookie DB on each request and refreshes CSRF from the store page.

## Store coverage

ICA Handla uses **one shared API for every online ICA store**; there is no per-store API.
The store is selected by the store id in the request path (`/stores/{storeId}/api/...`)
and the browser's `basePath` cookie. Only stores with an online version (`onlineVersion >= 2`)
exist in Handla; `ica-handla store` currently returns 355 online stores, including
home-delivery-only, pickup-only, and both. Prices, assortment, delivery methods, and
slots are per-store API data rather than hardcoded values.

This implementation derives the store id from Chromium's `basePath` cookie and accepts
any online store id through `ICA_STORE_ID`, for example:

```bash
ica-handla store 11122                  # find online store ids by postal code
ICA_STORE_ID=1003714 ica-handla search "mjölk"
```

If an overridden store returns `UNAUTHORIZED` during checkout, open that store in
Chromium and make sure you are logged in there so the session is valid for that store.

## Usage

```bash
# CLI (./bin/ica-handla, or built .build/ica-handla directly)
ica-handla session
ica-handla search "mjölk" --limit 5
ica-handla cart
ica-handla add <productId> --quantity 1
ica-handla set <productId> 2
ica-handla remove <productId>

ica-handla checkout
ica-handla slots --days 7
ica-handla select-slot <slotId>
ica-handla payment-options
ica-handla prepare

# Real purchase attempt — explicit confirm required
ica-handla place-order --confirm --type UNKNOWN
ica-handla complete-payment <resultToken>

ica-handla orders --limit 5
ica-handla order <orderId>

# MCP stdio server
ica-handla mcp
```

CLI output is JSON on stdout, errors are JSON on stderr with exit code 1.

### MCP tools

| Tool | Purpose |
|---|---|
| `ica_session_info` | Detected store id and cookie names (no secrets) |
| `ica_search_stores` | Find stores by postal code or list online stores |
| `ica_search_products` | Search products in the current store (returns `productId`) |
| `ica_get_cart` | Active cart with names, quantities, totals |
| `ica_add_to_cart` | Increase quantity (delta) |
| `ica_set_cart_quantity` | Set absolute quantity; 0 removes |
| `ica_remove_from_cart` | Remove product |
| `ica_get_checkout_summary` | Eligibility, restrictions, totals, slot expiry |
| `ica_list_delivery_slots` | Bookable delivery slots |
| `ica_select_delivery_slot` | Reserve + confirm a slot |
| `ica_get_payment_options` | Payment groups, saved wallet items, payment checks |
| `ica_checkout_prepare` | Summary + slots + payment options in one read-only call |
| `ica_place_order` | **Real order attempt**; requires `confirm: true` |
| `ica_complete_payment` | Validate PSP/3DS `resultToken` after payment auth |
| `ica_list_orders` | Recent orders |
| `ica_get_order` | One order by id |

## Environment overrides

| Variable | Effect |
|---|---|
| `ICA_CHROME_COOKIE_DB` | Path to Chromium `Cookies` SQLite DB |
| `ICA_SAFE_STORAGE_KEY` | Keyring secret string (output of `secret-tool lookup application chromium`) |
| `ICA_STORE_ID` | Override account/store id (default: from Chromium `basePath` cookie) |
| `ICA_USER_AGENT` | Override UA (must match the browser that obtained `aws-waf-token`) |
| `ICA_CHROMIUM_BIN` | Chromium binary used to derive the major version for UA |

## Source layout

| File | Contents |
|---|---|
| `main.blood` | CLI commands, argument parsing, error JSON output, MCP entrypoint |
| `mcp.blood` | JSON-RPC 2.0 stdio MCP server + `ica_*` tool dispatch |
| `ica.blood` | ICA HTTP client, CSRF, response models, cart/slots/payment/orders |
| `cookies.blood` | Chromium cookie DB read, keyring secret, AES/CBC cookie decrypt |
| `common.blood` | Shared `Error` type |
| `package.blood` | Blood package manifest (`http` dependency + grants) |

## Reverse-engineered API surface

All requests go to `https://handlaprivatkund.ica.se`, with store-scoped paths
`/stores/{storeId}/api/...` (matching the storefront SPA), `ecom-request-source: web`,
browser UA, and `X-CSRF-TOKEN` (scraped from `"csrf":{"token":"..."}` on the store HTML
page) for mutations.

| Area | Endpoint | Notes |
|---|---|---|
| Stores | `GET https://handla.ica.se/api/store/v1?zip=NNNNN` | no WAF/auth |
| Product search | `GET /api/webproductpagews/v6/product-pages/search?q=&tag=web&maxPageSize=&maxProductsToDecorate=&includeAdditionalPageInfo=true` | returns `productGroups[].decoratedProducts[]`, `metadata.nextPageToken` |
| Product decoration | `PUT /api/webproductpagews/v6/products` | JSON array of product UUIDs → names/prices for cart |
| Cart | `GET /api/cart/v1/carts/active` | items have `productId`/`quantity` (no names) |
| Cart mutation | `POST /api/cart/v1/carts/active/apply-quantity` | body `[{productId, quantity}]` where `quantity` is a **delta**; negative removes |
| Checkout summary | `GET /api/cart/v1/carts/active/checkout-summary` | eligibility, restrictions, totals, delivery, expiry |
| Checkout start | `POST /api/cart/v1/carts/active/checkout-start` | `{shippingGroupType}` |
| Slots | `POST /api/ecomslots/v2/slots` | `{deliveryDestinationId, regionId, displayConfiguration:"DELIVERY_METHOD", shippingGroupType, numberOfDays}` |
| Select slot | `POST /api/ecomslots/v1/slots/reservation` then `PUT /api/ecomslots/v1/slots/confirm` | reservation `{regionId, slotId, deliveryDestinationId}`; confirm `{draftBasketId?, shippingGroupType, deliveryDestinationId, regionId}` |
| Payment options | `POST /api/orderpayment/v2/payment-checkout-summary`, `GET /api/walletservice/v3/wallet-items`, `POST /api/paymentchecks/v1/payment-checks/available` | `productIds` required for summary |
| Terms | `POST /api/order/v4/checkout/terms-and-conditions/acknowledge` | no body |
| Place order | `POST /api/orderpayment/v2/checkout` | content-type `application/vnd.ocado.orderpayment.customer-initiated-active-session-based+json`; body `{billingAddressId?, paymentMethod:{group,type,toSave,walletItemId?}, paymentCheckIds?, redirectUrl}` |
| Complete payment | `POST /api/orderpayment/v1/checkout/validate` | body `{resultToken}` → `orderId` |
| Orders | `GET /api/order/v6/orders`, `GET /api/order/v6/orders/{id}` | `result` ids + `entities.order` map |

### Order placement flow

1. `ica_search_products` → `ica_add_to_cart` (repeat) → `ica_get_checkout_summary`.
2. If delivery slot is missing/expired: `ica_list_delivery_slots` →
   `ica_select_delivery_slot(slotId)` (reserve + confirm).
3. `ica_checkout_prepare` to see totals, `canCheckout`, restrictions and payment options.
4. `ica_place_order({confirm: true, paymentMethodType: ...})`.
   - `status: "completed"` → order placed, returns `orderId` and confirmation URL.
   - `status: "payment_required"` → ICA returned a hosted PSP authentication URL/session.
     With no saved wallet card, payment requires the user to complete card/3DS/Swish in
     the PSP page; then pass the `resultToken` to `ica_complete_payment`.
5. `ica_get_order(orderId)` / `ica_list_orders` to verify.

### Known limits

- `aws-waf-token` is bound to the browser UA and IP and expires. If ICA answers with a
  202/HTML WAF challenge, open the store page in the logged-in Chromium to refresh the
  token, then retry. Cookies are read from Chromium on every request.
- The final payment step cannot be fully automated when ICA returns a hosted PSP session
  or external auth URL (3DS/Swish) and the account has no saved payment method. The tool
  explicitly returns that URL/session rather than pretending the order completed.
- The API is shared by all online ICA Handla stores; `basePath` / `ICA_STORE_ID` selects
  the store context. Offline stores are not in Handla, and pickup-only stores have no
  home-delivery slots. Switching the store in Chromium updates the default; `ICA_STORE_ID`
  can target another online store id.
- Cookie decryption shells out to `openssl enc -d -aes-128-cbc` and reads Chromium's
  cookie DB through `sqlite3`; `secret-tool` supplies the Linux keyring secret.
