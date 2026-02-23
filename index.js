import express from "express";
import dotenv from "dotenv";
import crypto from "crypto";
import { Pool } from "pg";

dotenv.config();

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const APP_URL = process.env.SHOPIFY_APP_URL;
const API_KEY = process.env.SHOPIFY_APP_API_KEY;
const API_SECRET = process.env.SHOPIFY_APP_API_SECRET;
const SCOPES =
  process.env.SHOPIFY_APP_SCOPES ||
  "read_orders,write_merchant_managed_fulfillment_orders";
const API_VERSION = process.env.SHOPIFY_API_VERSION || "2025-01";
const DATABASE_URL = process.env.DATABASE_URL;
const DATABASE_SSL = process.env.DATABASE_SSL || "false";
const AUTH_REDIRECT_URI =
  process.env.SHOPIFY_AUTH_REDIRECT_URI || `${APP_URL}/auth/callback`;

if (!APP_URL || !API_KEY || !API_SECRET || !DATABASE_URL || !AUTH_REDIRECT_URI) {
  throw new Error(
    "Missing required env vars. Set SHOPIFY_APP_URL, SHOPIFY_APP_API_KEY, SHOPIFY_APP_API_SECRET, DATABASE_URL."
  );
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_SSL === "true" ? { rejectUnauthorized: false } : false,
});

/* ----------------------------- */
/* Shopify Helpers               */
/* ----------------------------- */

function normalizeShopDomain(shop) {
  if (typeof shop !== "string") return null;
  const value = shop.trim().toLowerCase();
  if (/^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(value)) return value;
  if (/^[a-z0-9][a-z0-9-]*$/.test(value)) return `${value}.myshopify.com`;
  return null;
}

function safeUrl(input) {
  try {
    const u = new URL(input);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return null;
  }
}

function safeEqual(a, b) {
  const aBuf = Buffer.from(a, "utf8");
  const bBuf = Buffer.from(b, "utf8");
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function verifyOAuthHmac(query) {
  const incomingHmac = query.hmac;
  if (!incomingHmac || typeof incomingHmac !== "string") return false;

  const message = Object.entries(query)
    .filter(([k]) => k !== "hmac" && k !== "signature")
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");

  const digest = crypto
    .createHmac("sha256", API_SECRET)
    .update(message)
    .digest("hex");
  return safeEqual(digest.toLowerCase(), incomingHmac.toLowerCase());
}

function verifyOAuthHmacFromRawUrl(originalUrl) {
  if (!originalUrl || !originalUrl.includes("?")) return false;

  const rawQuery = originalUrl.split("?")[1] || "";
  const parts = rawQuery.split("&").filter(Boolean);

  let incomingHmac = null;
  const pairs = [];

  for (const part of parts) {
    const eqIndex = part.indexOf("=");
    const rawKey = eqIndex === -1 ? part : part.slice(0, eqIndex);
    const rawValue = eqIndex === -1 ? "" : part.slice(eqIndex + 1);
    const key = decodeURIComponent(rawKey);

    if (key === "hmac") {
      incomingHmac = decodeURIComponent(rawValue);
      continue;
    }
    if (key === "signature") continue;

    pairs.push({ key, rawValue });
  }

  if (!incomingHmac) return false;

  const message = pairs
    .sort((a, b) => a.key.localeCompare(b.key))
    .map((p) => `${p.key}=${p.rawValue}`)
    .join("&");

  const digest = crypto
    .createHmac("sha256", API_SECRET)
    .update(message)
    .digest("hex");

  return safeEqual(digest.toLowerCase(), incomingHmac.toLowerCase());
}

function verifyOAuthHmacDecoded(originalUrl) {
  if (!originalUrl || !originalUrl.includes("?")) return false;

  const rawQuery = originalUrl.split("?")[1] || "";
  const params = new URLSearchParams(rawQuery);
  const incomingHmac = params.get("hmac");
  if (!incomingHmac) return false;

  const pairs = [];
  for (const [key, value] of params.entries()) {
    if (key === "hmac" || key === "signature") continue;
    pairs.push({ key, value });
  }

  const message = pairs
    .sort((a, b) => {
      const keyCmp = a.key.localeCompare(b.key);
      if (keyCmp !== 0) return keyCmp;
      return a.value.localeCompare(b.value);
    })
    .map((p) => `${p.key}=${p.value}`)
    .join("&");

  const digest = crypto
    .createHmac("sha256", API_SECRET)
    .update(message)
    .digest("hex");

  return safeEqual(digest.toLowerCase(), incomingHmac.toLowerCase());
}

async function shopifyGraphQL(shop, token, query, variables = {}) {
  const res = await fetch(`https://${shop}/admin/api/${API_VERSION}/graphql.json`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Shopify-Access-Token": token,
    },
    body: JSON.stringify({ query, variables }),
  });

  const json = await res.json();

  if (!res.ok || json.errors) {
    console.error("GraphQL Error:", JSON.stringify(json, null, 2));
    throw new Error("GraphQL failed");
  }

  return json.data;
}

/* ----------------------------- */
/* Database Helpers              */
/* ----------------------------- */

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS shop_tokens (
      shop_domain TEXT PRIMARY KEY,
      access_token TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS oauth_states (
      state TEXT PRIMARY KEY,
      shop_domain TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fulfillment_holds (
      id BIGSERIAL PRIMARY KEY,
      shop_domain TEXT NOT NULL,
      fulfillment_order_id TEXT NOT NULL,
      release_at TIMESTAMPTZ NOT NULL,
      released BOOLEAN NOT NULL DEFAULT FALSE,
      released_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (shop_domain, fulfillment_order_id)
    );
  `);
}

async function getShopToken(shop) {
  const result = await pool.query(
    `SELECT access_token FROM shop_tokens WHERE shop_domain = $1`,
    [shop]
  );
  return result.rows[0]?.access_token || null;
}

async function setShopToken(shop, token) {
  await pool.query(
    `INSERT INTO shop_tokens (shop_domain, access_token, updated_at)
     VALUES ($1, $2, NOW())
     ON CONFLICT (shop_domain)
     DO UPDATE SET access_token = EXCLUDED.access_token, updated_at = NOW()`,
    [shop, token]
  );
}

async function createOAuthState(shop) {
  const state = crypto.randomBytes(16).toString("hex");
  await pool.query(
    `INSERT INTO oauth_states (state, shop_domain, created_at) VALUES ($1, $2, NOW())`,
    [state, shop]
  );
  return state;
}

async function consumeOAuthState(state, shop) {
  const result = await pool.query(
    `DELETE FROM oauth_states
     WHERE state = $1
     RETURNING shop_domain, created_at`,
    [state]
  );

  const record = result.rows[0];
  if (!record) return false;
  if (record.shop_domain !== shop) return false;

  const maxAgeMs = 10 * 60 * 1000;
  const createdAtMs = new Date(record.created_at).getTime();
  return Date.now() - createdAtMs <= maxAgeMs;
}

async function scheduleHoldRelease(shop, fulfillmentOrderId, releaseAtIso) {
  await pool.query(
    `INSERT INTO fulfillment_holds (shop_domain, fulfillment_order_id, release_at, released)
     VALUES ($1, $2, $3::timestamptz, FALSE)
     ON CONFLICT (shop_domain, fulfillment_order_id)
     DO UPDATE SET release_at = EXCLUDED.release_at, released = FALSE, released_at = NULL`,
    [shop, fulfillmentOrderId, releaseAtIso]
  );
}

async function listDueHolds(limit = 100) {
  const result = await pool.query(
    `SELECT id, shop_domain, fulfillment_order_id
     FROM fulfillment_holds
     WHERE released = FALSE AND release_at <= NOW()
     ORDER BY release_at ASC
     LIMIT $1`,
    [limit]
  );
  return result.rows;
}

async function markHoldReleased(id) {
  await pool.query(
    `UPDATE fulfillment_holds
     SET released = TRUE, released_at = NOW()
     WHERE id = $1`,
    [id]
  );
}

/* ----------------------------- */
/* Release Mutation              */
/* ----------------------------- */

async function releaseHold(shop, token, fulfillmentOrderId) {
  return shopifyGraphQL(
    shop,
    token,
    `mutation ReleaseHold($id: ID!) {
      fulfillmentOrderReleaseHold(id: $id) {
        fulfillmentOrder { id status }
        userErrors { field message }
      }
    }`,
    { id: fulfillmentOrderId }
  );
}

/* ----------------------------- */
/* OAuth: Install + Callback     */
/* ----------------------------- */

app.get("/auth", async (req, res) => {
  const shop = normalizeShopDomain(req.query.shop);
  if (!shop) {
    return res.status(400).send("Invalid shop parameter.");
  }

  try {
    const state = await createOAuthState(shop);
    const authUrl = new URL(`https://${shop}/admin/oauth/authorize`);
    authUrl.searchParams.set("client_id", API_KEY);
    authUrl.searchParams.set("scope", SCOPES);
    authUrl.searchParams.set("redirect_uri", AUTH_REDIRECT_URI);
    authUrl.searchParams.set("state", state);

    console.log("OAuth authorize URL:", authUrl.toString());
    return res.redirect(authUrl.toString());
  } catch (err) {
    console.error("Auth start failed:", err.message);
    return res.status(500).send("Failed to start OAuth.");
  }
});

app.get("/debug/oauth-config", (_req, res) => {
  return res.status(200).json({
    appUrl: safeUrl(APP_URL),
    authRedirectUri: safeUrl(AUTH_REDIRECT_URI),
    apiKeyPrefix: API_KEY ? API_KEY.slice(0, 8) : null,
    scopes: SCOPES,
  });
});

app.get("/debug/oauth-url", (req, res) => {
  const shop = normalizeShopDomain(req.query.shop);
  if (!shop) return res.status(400).json({ error: "invalid shop" });

  const authUrl = new URL(`https://${shop}/admin/oauth/authorize`);
  authUrl.searchParams.set("client_id", API_KEY);
  authUrl.searchParams.set("scope", SCOPES);
  authUrl.searchParams.set("redirect_uri", AUTH_REDIRECT_URI);
  authUrl.searchParams.set("state", "debug-state");

  return res.status(200).json({
    shop,
    authorizeUrl: authUrl.toString(),
    redirectUri: AUTH_REDIRECT_URI,
  });
});

app.get("/auth/callback", async (req, res) => {
  const { code, state } = req.query;
  const shop = normalizeShopDomain(req.query.shop);

  if (!shop) {
    return res.status(400).send("Invalid shop parameter.");
  }

  if (
    !code ||
    typeof code !== "string" ||
    !state ||
    typeof state !== "string"
  ) {
    return res.status(400).send("Missing required OAuth callback parameters.");
  }

  if (
    !verifyOAuthHmacFromRawUrl(req.originalUrl) &&
    !verifyOAuthHmacDecoded(req.originalUrl) &&
    !verifyOAuthHmac(req.query)
  ) {
    console.error("Invalid OAuth HMAC for callback URL:", req.originalUrl);
    return res.status(401).send("Invalid HMAC.");
  }

  if (!(await consumeOAuthState(state, shop))) {
    return res.status(401).send("Invalid OAuth state.");
  }

  try {
    const tokenRes = await fetch(`https://${shop}/admin/oauth/access_token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: API_KEY,
        client_secret: API_SECRET,
        code,
      }),
    });

    const tokenJson = await tokenRes.json();
    if (!tokenRes.ok || !tokenJson.access_token) {
      console.error("OAuth token exchange failed:", tokenJson);
      return res.status(500).send("OAuth token exchange failed.");
    }

    await setShopToken(shop, tokenJson.access_token);
    return res.status(200).send(`App installed for ${shop}.`);
  } catch (err) {
    console.error("OAuth callback error:", err.message);
    return res.status(500).send("OAuth callback failed.");
  }
});

/* ----------------------------- */
/* Webhook: Order Created        */
/* ----------------------------- */

app.post("/webhooks/orders-create", async (req, res) => {
  try {
    const shop = normalizeShopDomain(req.get("X-Shopify-Shop-Domain"));
    if (!shop) {
      return res.status(400).send("Invalid shop domain.");
    }

    const token = await getShopToken(shop);
    if (!token) {
      console.error("No access token found for shop:", shop);
      return res.status(401).send("Shop not installed.");
    }

    const orderId = req.body?.id;

    console.log("orders/create webhook received");
    console.log("Shop:", shop);
    console.log("Order ID:", orderId);

    if (!orderId) return res.status(200).send("ok");

    const orderGid = `gid://shopify/Order/${orderId}`;

    const data = await shopifyGraphQL(
      shop,
      token,
      `query GetFulfillmentOrders($id: ID!) {
        order(id: $id) {
          fulfillmentOrders(first: 10) {
            nodes { id status }
          }
        }
      }`,
      { id: orderGid }
    );

    const fulfillmentOrders = data?.order?.fulfillmentOrders?.nodes || [];

    console.log("Fulfillment Orders Found:", fulfillmentOrders.length);

    for (const fo of fulfillmentOrders) {
      await shopifyGraphQL(
        shop,
        token,
        `mutation HoldFulfillment($id: ID!) {
          fulfillmentOrderHold(
            id: $id
            fulfillmentHold: {
              reason: OTHER
              reasonNotes: "OrderBuzz edit window active"
            }
          ) {
            fulfillmentOrder { id status }
            userErrors { field message }
          }
        }`,
        { id: fo.id }
      );

      console.log("Held:", fo.id);

      const releaseAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
      await scheduleHoldRelease(shop, fo.id, releaseAt);

      console.log("Scheduled release at:", releaseAt);
    }

    return res.status(200).send("ok");
  } catch (err) {
    console.error("Webhook error:", err.message);
    return res.status(200).send("ok");
  }
});

/* ----------------------------- */
/* Background Release Poller     */
/* ----------------------------- */

async function pollAndReleaseDueHolds() {
  const holds = await listDueHolds();

  for (const hold of holds) {
    try {
      const token = await getShopToken(hold.shop_domain);
      if (!token) {
        console.log("No token found for shop:", hold.shop_domain);
        continue;
      }

      const data = await releaseHold(
        hold.shop_domain,
        token,
        hold.fulfillment_order_id
      );
      const errors = data?.fulfillmentOrderReleaseHold?.userErrors || [];

      if (errors.length) {
        console.log("Release userErrors:", errors);
        continue;
      }

      await markHoldReleased(hold.id);
      console.log("Released hold:", hold.fulfillment_order_id);
    } catch (e) {
      console.log("Release failed:", e.message);
    }
  }
}

setInterval(() => {
  pollAndReleaseDueHolds().catch((err) => {
    console.error("Poller error:", err.message);
  });
}, 60 * 1000);

/* ----------------------------- */
/* Start Server                  */
/* ----------------------------- */

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true });
});

async function start() {
  await initDatabase();

  app.listen(PORT, () => {
    console.log(`Server listening on port ${PORT}`);
    console.log(
      `OAuth install URL: ${APP_URL}/auth?shop=your-store.myshopify.com`
    );
  });
}

start().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
