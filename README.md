# TikTok Shop Sign Generator

Serverless API that generates the HMAC-SHA256 `sign` parameter required by the
[TikTok Shop Open API](https://partner.tiktokshop.com/docv2/page/sign-your-api-request).
Handy for testing TikTok Shop endpoints from Postman, low-code tools, or any client
that can't compute the signature itself.

**Live:** https://tiktok-shop-sign-generator.vercel.app/api/sign

## How the signature is built

1. Take the query parameters, drop `access_token` and `sign`, and sort the keys alphabetically.
2. Concatenate them as `key` + `value`.
3. Prepend the request path (e.g. `/order/202309/orders/search`).
4. Append the JSON body, unless the request is `multipart/form-data`.
5. Wrap the string with `app_secret` on both ends.
6. HMAC-SHA256 it with `app_secret` as the key → hex digest.

## Usage

`POST /api/sign`

```json
{
  "app_secret": "your_app_secret",
  "requestOption": {
    "uri": "https://open-api.tiktokglobalshop.com/order/202309/orders/search",
    "qs": {
      "app_key": "your_app_key",
      "timestamp": "1716800000",
      "shop_cipher": "your_shop_cipher",
      "page_size": "10"
    },
    "headers": { "content-type": "application/json" },
    "body": { "order_status": "AWAITING_SHIPMENT" }
  }
}
```

Response:

```json
{ "status": "success", "signature": "3f1c…" }
```

> ⚠️ The request carries your `app_secret`. For production, self-host this function
> (or copy `generateSign` from [`api/sign.ts`](api/sign.ts)) instead of sending
> secrets to a shared endpoint.

## Run locally

```bash
npm install
npx vercel dev      # http://localhost:3000/api/sign
```

## Stack

TypeScript · Node.js `crypto` · Vercel Serverless Functions
