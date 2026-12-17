const express = require("express");
const cors = require("cors");
const axios = require("axios");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const API_BASE_URL = "https://genesyspay.com/api/v2";
const PRIVATE_KEY = process.env.GENESYSPAY_PRIVATE_KEY;
const WEBHOOK_SECRET = process.env.GENESYSPAY_WEBHOOK_SECRET;
const CALLBACK_URL = process.env.CALLBACK_URL || null;

if (!PRIVATE_KEY) {
  console.error("Missing required environment variable: GENESYSPAY_PRIVATE_KEY");
  process.exit(1);
}

// CORS is intentionally open for now, as requested.
// Do not enable credentials with wildcard origins.
app.use(cors({ origin: "*", methods: ["GET", "POST", "OPTIONS"], allowedHeaders: ["Content-Type", "Authorization"] }));

// Keep webhook raw body available for HMAC verification.
// This route must be registered before express.json().
app.post("/webhook", express.raw({ type: "application/json", limit: "1mb" }), handleWebhook);

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

// These are the mobile-money methods explicitly listed in Genesyspay v2 docs.
const MOBILE_MONEY = {
  ZM: { name: "Zambia", currency: "ZMW", methods: ["airtel", "mtn", "zamtel"] },
  CD: { name: "Democratic Republic of Congo", currency: "CDF", methods: ["mpesa", "airtel", "orange", "afrimoney"] }
};

// Demo/local receipt cache. It is lost when the process restarts or a host redeploys.
const receipts = new Map();

function normalizeStatus(status) {
  const value = String(status || "").toUpperCase();
  if (["SUCCESS", "SUCCEEDED", "COMPLETED"].includes(value)) return "success";
  if (["FAILED", "FAILURE"].includes(value)) return "failed";
  if (["CANCELLED", "CANCELED"].includes(value)) return "cancelled";
  if (["PENDING", "SUBMITTED", "PROCESSING", "INITIATED"].includes(value)) return "pending";
  return "pending";
}

function makeTxRef(prefix = "PAY") {
  return `${prefix}-${Date.now()}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
}

function safeError(err) {
  const status = err.response?.status || (err.code === "ECONNABORTED" ? 504 : 502);
  const provider = err.response?.data || {};
  let message = provider.message || (status === 504
    ? "Payment provider request timed out."
    : "Unable to process the payment request.");
  let code = provider.error_code || err.code || "PAYMENT_PROVIDER_ERROR";

  if (["MISSING_TOKEN", "INVALID_TOKEN"].includes(code)) {
    message = "Payment service authentication failed. Please contact support.";
  } else if (code === "IP_NOT_ALLOWED") {
    message = "This server is not authorised to process payments. Please contact support.";
  } else if (status === 429) {
    message = "Too many requests. Please wait and try again.";
    code = "RATE_LIMITED";
  }
  return { status: Math.min(Math.max(status, 400), 599), message, code, errors: provider.errors || null };
}

function validateCommon(body) {
  const errors = {};
  const amount = Number(body.amount);
  if (body.amount === undefined || body.amount === null || body.amount === "" || !Number.isFinite(amount) || amount <= 0) {
    errors.amount = "A valid amount greater than 0 is required.";
  }
  if (!body.channel || !["mobile_money", "card", "bank_transfer"].includes(body.channel)) {
    errors.channel = "channel must be mobile_money, card, or bank_transfer.";
  }
  return errors;
}

function buildPayload(body) {
  const channel = body.channel;
  const amount = Number(body.amount);
  const tx_ref = String(body.tx_ref || makeTxRef()).trim();
  const payload = { amount, currency: body.currency, channel, tx_ref };

  if (CALLBACK_URL) payload.callback_url = CALLBACK_URL;
  if (body.callback_url) payload.callback_url = body.callback_url;
  if (body.extras && typeof body.extras === "object" && !Array.isArray(body.extras)) payload.extras = body.extras;
  if (body.bearer) payload.bearer = body.bearer;

  if (channel === "mobile_money") {
    const country = String(body.country || "").toUpperCase();
    const config = MOBILE_MONEY[country];
    if (!config) throw Object.assign(new Error("Unsupported mobile-money country. Supported countries: CD, ZM."), { validation: { country: "Unsupported country. Supported: CD, ZM." } });
    if (body.currency && body.currency !== config.currency) {
      throw Object.assign(new Error(`Currency for ${country} must be ${config.currency}.`), { validation: { currency: `Currency for ${country} must be ${config.currency}.` } });
    }
    const method = String(body.method || "").toLowerCase();
    const phone = String(body.phone_number || "").trim();
    const errors = {};
    if (!method || !config.methods.includes(method)) errors.method = `Unsupported method for ${country}. Supported: ${config.methods.join(", ")}.`;
    if (!phone) errors.phone_number = "phone_number is required.";
    if (Object.keys(errors).length) throw Object.assign(new Error("Validation failed."), { validation: errors });
    payload.country = country;
    payload.currency = config.currency;
    payload.method = method;
    payload.phone_number = phone;
  } else if (channel === "bank_transfer") {
    if (String(body.country || "").toUpperCase() !== "NG") {
      throw Object.assign(new Error("Bank transfer is currently documented for Nigeria only."), { validation: { country: "country must be NG." } });
    }
    payload.country = "NG";
    payload.currency = "NGN";
    payload.method = "bank_transfer";
  } else if (channel === "card") {
    payload.currency = "USD";
    const required = ["first_name", "last_name", "email", "phone_number", "billing_address_line1", "billing_city", "billing_state", "billing_postal_code", "billing_country"];
    const errors = {};
    for (const field of required) if (!String(body[field] || "").trim()) errors[field] = `${field} is required for card payments.`;
    if (Object.keys(errors).length) throw Object.assign(new Error("Validation failed."), { validation: errors });
    for (const field of required) payload[field] = String(body[field]).trim();
    for (const field of ["redirect_url", "cancel_url"]) if (body[field]) payload[field] = body[field];
    if (body.is_test !== undefined) payload.is_test = Boolean(body.is_test);
  }
  return payload;
}

app.get("/", (_req, res) => {
  res.json({ status: "success", service: "Genesyspay v2 payment server", endpoints: ["/api/countries", "/api/payin", "/api/receipt/:tx_ref", "/api/status/:tx_ref", "/webhook"] });
});

app.get("/health", (_req, res) => res.json({ status: "ok" }));

app.get("/api/countries", (_req, res) => {
  res.json({
    status: "success",
    data: [
      ...Object.entries(MOBILE_MONEY).map(([code, cfg]) => ({
        code, name: cfg.name, currency: cfg.currency, channel: "mobile_money",
        methods: cfg.methods.map(slug => ({ slug, label: slug }))
      })),
      { code: "NG", name: "Nigeria", currency: "NGN", channel: "bank_transfer", methods: [{ slug: "bank_transfer", label: "Bank Transfer" }] },
      { code: "GLOBAL", name: "Global", currency: "USD", channel: "card", methods: [{ slug: "card", label: "Card" }] }
    ]
  });
});

app.post("/api/payin", async (req, res) => {
  const commonErrors = validateCommon(req.body || {});
  if (Object.keys(commonErrors).length) {
    return res.status(422).json({ status: "error", message: "Validation failed.", errors: commonErrors });
  }

  let payload;
  try {
    payload = buildPayload(req.body);
  } catch (err) {
    return res.status(422).json({ status: "error", message: err.message, errors: err.validation || null });
  }

  try {
    const response = await axios.post(`${API_BASE_URL}/payins`, payload, {
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${PRIVATE_KEY}` },
      timeout: 30000
    });
    const data = response.data?.data || {};
    const receipt = {
      tx_ref: data.tx_ref || payload.tx_ref,
      transaction_id: data.transaction_id || null,
      status: normalizeStatus(data.status || "SUBMITTED"),
      amount: data.amount || payload.amount,
      currency: data.currency || payload.currency,
      country: payload.country || null,
      channel: data.channel || payload.channel,
      method: data.payment_method || payload.method || (payload.channel === "card" ? "card" : null),
      phone_number: data.phone_number || payload.phone_number || null,
      payment_url: data.payment_url || null,
      bank_account: data.bank_account || null,
      message: response.data?.message || "Payment initialized successfully.",
      created_at: data.created_at || new Date().toISOString()
    };
    receipts.set(receipt.tx_ref, receipt);
    return res.status(200).json({ status: "success", message: response.data?.message || "Payment initialized successfully.", data: response.data?.data || {}, receipt });
  } catch (err) {
    const failure = safeError(err);
    return res.status(failure.status).json({
      status: "error", message: failure.message, error_code: failure.code,
      errors: failure.errors, tx_ref: payload.tx_ref
    });
  }
});

app.get("/api/receipt/:tx_ref", (req, res) => {
  const receipt = receipts.get(req.params.tx_ref);
  if (!receipt) return res.status(404).json({ status: "error", message: "Receipt not found in this server session.", error_code: "RECEIPT_NOT_FOUND" });
  return res.json({ status: "success", receipt });
});

// Genesyspay docs specify GET /payins/status/{txRef}; avoid the old unsupported ?search= URL.
app.get("/api/status/:tx_ref", async (req, res) => {
  try {
    const response = await axios.get(`${API_BASE_URL}/payins/status/${encodeURIComponent(req.params.tx_ref)}`, {
      headers: { Authorization: `Bearer ${PRIVATE_KEY}` },
      timeout: 15000
    });
    const data = response.data?.data || null;
    if (data && receipts.has(req.params.tx_ref)) {
      const current = receipts.get(req.params.tx_ref);
      current.status = normalizeStatus(data.status);
      current.transaction_id = data.transaction_id || current.transaction_id;
      receipts.set(req.params.tx_ref, current);
    }
    return res.json({ status: "success", data });
  } catch (err) {
    const failure = safeError(err);
    return res.status(failure.status).json({ status: "error", message: failure.message, error_code: failure.code, errors: failure.errors });
  }
});

function handleWebhook(req, res) {
  if (!WEBHOOK_SECRET) {
    console.error("Webhook rejected: GENESYSPAY_WEBHOOK_SECRET is not configured.");
    return res.status(503).json({ status: "error", message: "Webhook verification is not configured." });
  }

  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from("");
  const received = String(req.headers["x-webhook-signature"] || "").trim();
  const expected = crypto.createHmac("sha256", WEBHOOK_SECRET).update(rawBody).digest("hex");
  const expectedBuffer = Buffer.from(expected, "hex");
  let receivedBuffer;
  try { receivedBuffer = Buffer.from(received, "hex"); } catch { receivedBuffer = Buffer.alloc(0); }

  if (!received || receivedBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(expectedBuffer, receivedBuffer)) {
    return res.status(403).json({ status: "error", message: "Invalid webhook signature." });
  }

  let body;
  try { body = JSON.parse(rawBody.toString("utf8")); }
  catch { return res.status(400).json({ status: "error", message: "Invalid JSON payload." }); }

  const data = body.data || {};
  const txRef = data.tx_ref || body.tx_ref;
  const incomingStatus = normalizeStatus(data.status || body.status || String(body.event || "").split(".")[1]);
  if (txRef && receipts.has(txRef)) {
    const receipt = receipts.get(txRef);
    receipt.status = incomingStatus;
    receipt.transaction_id = data.transaction_id || receipt.transaction_id;
    receipt.message = data.failure_reason || `Payment status: ${incomingStatus}`;
    receipt.updated_at = new Date().toISOString();
    receipts.set(txRef, receipt);
  }
  // Always acknowledge valid, signed notifications, including unknown tx_ref values.
  return res.status(200).json({ status: "success", received: true });
}

app.use((req, res) => res.status(404).json({ status: "error", message: `Route ${req.method} ${req.path} not found.`, error_code: "ROUTE_NOT_FOUND" }));

app.use((err, _req, res, _next) => {
  console.error("[Server Error]", err.message);
  res.status(500).json({ status: "error", message: "An internal server error occurred.", error_code: "INTERNAL_ERROR" });
});

app.listen(PORT, () => {
  console.log(`Genesyspay v2 server listening on port ${PORT}`);
  console.log("CORS: open to all frontend origins");
});
