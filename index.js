import express from "express";
import dotenv from "dotenv";
import fs from "fs";
import path from "path";

dotenv.config();

const app = express();
app.use(express.json());

const SHOP = process.env.SHOPIFY_SHOP_DOMAIN;
const TOKEN = process.env.SHOPIFY_ADMIN_ACCESS_TOKEN;
const PORT = process.env.PORT || 3000;

const HOLD_FILE = path.join(process.cwd(), "holds.json");

/* ----------------------------- */
/* Shopify GraphQL Helper        */
/* ----------------------------- */

async function shopifyGraphQL(query, variables = {}) {
  const res = await fetch(`https://${SHOP}/admin/api/2025-01/graphql.json`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Shopify-Access-Token": TOKEN,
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
/* Hold Persistence Helpers      */
/* ----------------------------- */

function loadHolds() {
  try {
    return JSON.parse(fs.readFileSync(HOLD_FILE, "utf8"));
  } catch {
    return [];
  }
}

function saveHolds(holds) {
  fs.writeFileSync(HOLD_FILE, JSON.stringify(holds, null, 2));
}

function scheduleHoldRelease(fulfillmentOrderId, releaseAtIso) {
  const holds = loadHolds();
  holds.push({
    fulfillmentOrderId,
    releaseAt: releaseAtIso,
    released: false,
  });
  saveHolds(holds);
}

/* ----------------------------- */
/* Release Mutation              */
/* ----------------------------- */

async function releaseHold(fulfillmentOrderId) {
  return shopifyGraphQL(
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
/* Webhook: Order Created        */
/* ----------------------------- */

app.post("/webhooks/orders-create", async (req, res) => {
  try {
    const orderId = req.body?.id;

    console.log("✅ orders/create webhook received");
    console.log("Order ID:", orderId);

    if (!orderId) return res.status(200).send("ok");

    const orderGid = `gid://shopify/Order/${orderId}`;

    // Get fulfillment orders
    const data = await shopifyGraphQL(
      `query GetFulfillmentOrders($id: ID!) {
        order(id: $id) {
          fulfillmentOrders(first: 10) {
            nodes { id status }
          }
        }
      }`,
      { id: orderGid }
    );

    const fulfillmentOrders =
      data?.order?.fulfillmentOrders?.nodes || [];

    console.log("Fulfillment Orders Found:", fulfillmentOrders.length);

    for (const fo of fulfillmentOrders) {
      // Place hold
      await shopifyGraphQL(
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

      console.log("⏸️ Held:", fo.id);

      // Schedule release in 30 minutes
      const releaseAt = new Date(
        Date.now() + 30 * 60 * 1000
      ).toISOString();

      scheduleHoldRelease(fo.id, releaseAt);

      console.log("🕒 Scheduled release at:", releaseAt);
    }

    res.status(200).send("ok");
  } catch (err) {
    console.error("❌ Error:", err.message);
    res.status(200).send("ok");
  }
});

/* ----------------------------- */
/* Background Release Poller     */
/* ----------------------------- */

async function pollAndReleaseDueHolds() {
  const holds = loadHolds();
  const now = Date.now();
  let changed = false;

  for (const h of holds) {
    if (h.released) continue;

    if (Date.parse(h.releaseAt) <= now) {
      try {
        const data = await releaseHold(h.fulfillmentOrderId);
        const errors =
          data?.fulfillmentOrderReleaseHold?.userErrors || [];

        if (errors.length) {
          console.log(
            "⚠️ Release userErrors:",
            errors
          );
          continue;
        }

        h.released = true;
        changed = true;

        console.log("✅ Released hold:", h.fulfillmentOrderId);
      } catch (e) {
        console.log("❌ Release failed:", e.message);
      }
    }
  }

  if (changed) saveHolds(holds);
}

// Check every 60 seconds
setInterval(pollAndReleaseDueHolds, 60 * 1000);

/* ----------------------------- */
/* Start Server                  */
/* ----------------------------- */

app.listen(PORT, () => {
  console.log(`🚀 Server listening on http://localhost:${PORT}`);
});
