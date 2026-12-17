// Febri Developer — Pembayaran Premium Otomatis (Midtrans QRIS)
// Cloudflare Worker. Server Key TIDAK pernah ada di aplikasi/website;
// hanya disimpan sebagai Secret di Cloudflare (MIDTRANS_SERVER_KEY).
//
// Alur:
//  1. Aplikasi direct POST /order {app, plan, email, phone}
//     -> Worker cek stok kode, buat order, charge QRIS ke Midtrans,
//        balas {order_id, qr_url, token}.
//  2. Pelanggan bayar QRIS.
//  3. Midtrans POST /midtrans/notification -> Worker verifikasi
//     signature SHA512, ambil 1 kode dari stok secara atomik,
//     simpan ke order (idempoten: notifikasi berulang tidak
//     mengambil kode kedua).
//  4. Aplikasi GET /status?order_id=..&token=.. (polling)
//     -> {status:"paid", code:"XXXX-XXXX"} hanya untuk pembeli
//        yang memegang token order tersebut.
//
// Secret yang wajib diisi di Cloudflare:
//  MIDTRANS_SERVER_KEY          Server Key Midtrans (sandbox SB-... / produksi)
//  FIREBASE_SERVICE_ACCOUNT_JSON isi file JSON service account Firebase
//  ORDER_TOKEN_SECRET           teks acak panjang bebas (untuk token order)
// Variabel biasa:
//  MIDTRANS_IS_PRODUCTION       "true" untuk produksi, selain itu sandbox
//  FIREBASE_PROJECT_ID          febri-project230292

// Katalog harga HANYA di server agar tidak bisa diubah dari aplikasi.
// enabled:false = belum dijual otomatis (harga/stok belum diverifikasi).
export const CATALOG = {
  uang:    { name: "UangKu",    plans: { monthly: 10000, permanent: 100000 }, enabled: true },
  musik:   { name: "MusikKu",   plans: { monthly: 5000,  permanent: 50000 },  enabled: true },
  tracker: { name: "Sholat & Puasa Tracker", plans: { monthly: 12000 },      enabled: true },
  // Berikutnya aktifkan setelah harga + stok kode otomatis diverifikasi:
  cpns:     { name: "Lulus CPNS SKD", plans: { monthly: 40000 }, enabled: false },
  bacapdf:  { name: "BacaPDF",   plans: { monthly: 2000, permanent: 15000 }, enabled: false },
  keluarga: { name: "Grup Keluarga", plans: { personal: 12000, family: 25000 }, enabled: false },
  naiklevel:{ name: "NaikLevel", plans: { monthly: 10000, permanent: 100000 }, enabled: false },
  kunciku:  { name: "KunciKu",   plans: { monthly: 10000, permanent: 100000 }, enabled: false },
};

const ALLOWED_ORIGINS = [
  "https://febri-project230292.web.app",
  "https://febri-project230292.firebaseapp.com",
];

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allow = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
}
function json(request, obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(request) },
  });
}

// ---------- kriptografi kecil (WebCrypto) ----------
const enc = new TextEncoder();
async function sha512hex(text) {
  const buf = await crypto.subtle.digest("SHA-512", enc.encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
export async function verifyMidtransSignature(n, serverKey) {
  if (!n || !n.order_id || !n.status_code || !n.gross_amount || !n.signature_key) return false;
  const expected = await sha512hex(
    String(n.order_id) + String(n.status_code) + String(n.gross_amount) + serverKey
  );
  // bandingkan konstan-waktu sederhana
  const a = expected, b = String(n.signature_key).toLowerCase();
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
export async function orderToken(orderId, secret) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(orderId));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function newOrderId(app) {
  const rnd = [...crypto.getRandomValues(new Uint8Array(6))]
    .map(b => b.toString(16).padStart(2, "0")).join("");
  return `FD-${app}-${Date.now()}-${rnd}`; // unik, <= 50 karakter
}

// ---------- Firestore REST via service account ----------
let cachedToken = { value: "", exp: 0 };
function b64url(bytes) {
  let s = "";
  const arr = bytes instanceof Uint8Array ? bytes : enc.encode(bytes);
  arr.forEach(b => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function googleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken.value && cachedToken.exp > now + 60) return cachedToken.value;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now + 3600,
  }));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = new Uint8Array(await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, enc.encode(`${header}.${claim}`)
  ));
  const jwt = `${header}.${claim}.${b64url(sig)}`;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt,
    }),
  });
  const data = await res.json();
  if (!data.access_token) throw new Error("Gagal token Google: " + JSON.stringify(data));
  cachedToken = { value: data.access_token, exp: now + (data.expires_in || 3600) };
  return cachedToken.value;
}
function fsBase(env) {
  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}` +
         `/databases/(default)/documents`;
}
async function fsFetch(env, path, init = {}) {
  const token = await googleAccessToken(env);
  const res = await fetch(fsBase(env) + path, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json",
               ...(init.headers || {}) },
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}
// nilai JS sederhana -> format Firestore REST
function fv(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === "boolean") return { booleanValue: v };
  if (typeof v === "number") return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  return { stringValue: String(v) };
}
function fields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) out[k] = fv(v);
  return out;
}
function unfields(doc) {
  const out = {};
  for (const [k, v] of Object.entries(doc?.fields || {})) {
    out[k] = v.stringValue ?? v.integerValue ?? v.booleanValue ?? v.doubleValue ?? null;
    if (v.integerValue !== undefined) out[k] = Number(v.integerValue);
  }
  return out;
}

// ---------- stok kode & order ----------
// Koleksi autoStock: 1 dokumen per kode {app, plan, code, status, orderId}
// Koleksi autoOrders: 1 dokumen per order.
async function findAvailableCode(env, app, plan, transaction) {
  const body = {
    structuredQuery: {
      from: [{ collectionId: "autoStock" }],
      where: { compositeFilter: { op: "AND", filters: [
        { fieldFilter: { field: { fieldPath: "app" }, op: "EQUAL", value: fv(app) } },
        { fieldFilter: { field: { fieldPath: "plan" }, op: "EQUAL", value: fv(plan) } },
        { fieldFilter: { field: { fieldPath: "status" }, op: "EQUAL", value: fv("available") } },
      ] } },
      limit: 1,
    },
  };
  if (transaction) body.transaction = transaction;
  const r = await fsFetch(env, ":runQuery", { method: "POST", body: JSON.stringify(body) });
  if (!r.ok) throw new Error("Query stok gagal: " + JSON.stringify(r.data));
  const hit = (Array.isArray(r.data) ? r.data : []).find(x => x.document);
  return hit ? hit.document : null;
}

// Ambil 1 kode untuk order yang sudah lunas. Atomik + idempoten.
async function deliverCode(env, orderId) {
  const orderRes = await fsFetch(env, `/autoOrders/${encodeURIComponent(orderId)}`);
  if (!orderRes.ok) throw new Error("Order tidak ditemukan");
  const order = unfields(orderRes.data);
  if (order.status === "paid" && order.code) return order; // sudah terkirim

  for (let attempt = 0; attempt < 5; attempt++) {
    const begin = await fsFetch(env, ":beginTransaction", {
      method: "POST", body: JSON.stringify({ options: { readWrite: {} } }),
    });
    if (!begin.ok) throw new Error("beginTransaction gagal");
    const tx = begin.data.transaction;
    try {
      // baca ulang order di dalam transaksi
      const o = await fsFetch(env,
        `/autoOrders/${encodeURIComponent(orderId)}?transaction=${encodeURIComponent(tx)}`);
      const cur = unfields(o.data);
      if (cur.status === "paid" && cur.code) {
        await fsFetch(env, ":rollback", { method: "POST", body: JSON.stringify({ transaction: tx }) });
        return cur;
      }
      const codeDoc = await findAvailableCode(env, cur.app, cur.plan, tx);
      if (!codeDoc) {
        await fsFetch(env, ":rollback", { method: "POST", body: JSON.stringify({ transaction: tx }) });
        // tandai menunggu stok agar Febri bisa isi ulang lalu kirim manual
        await fsFetch(env, `/autoOrders/${encodeURIComponent(orderId)}?updateMask.fieldPaths=status`, {
          method: "PATCH",
          body: JSON.stringify({ fields: fields({ status: "paid_no_stock" }) }),
        });
        return { ...cur, status: "paid_no_stock" };
      }
      const code = unfields(codeDoc).code;
      const now = new Date().toISOString();
      const commit = await fsFetch(env, ":commit", {
        method: "POST",
        body: JSON.stringify({
          transaction: tx,
          writes: [
            { update: { name: codeDoc.name,
                fields: fields({ ...unfields(codeDoc), status: "sold", orderId, soldAt: now }) } },
            { update: { name: o.data.name,
                fields: fields({ ...cur, status: "paid", code, paidAt: now }) } },
          ],
        }),
      });
      if (commit.ok) return { ...cur, status: "paid", code };
      // konflik transaksi -> coba lagi
    } catch (e) {
      await fsFetch(env, ":rollback", { method: "POST", body: JSON.stringify({ transaction: tx }) })
        .catch(() => {});
      if (attempt === 4) throw e;
    }
  }
  throw new Error("Gagal mengambil kode setelah beberapa percobaan");
}

// ---------- Midtrans ----------
function midtransBase(env) {
  return env.MIDTRANS_IS_PRODUCTION === "true"
    ? "https://api.midtrans.com" : "https://api.sandbox.midtrans.com";
}
async function midtransFetch(env, path, init = {}) {
  const auth = "Basic " + btoa(env.MIDTRANS_SERVER_KEY + ":");
  const res = await fetch(midtransBase(env) + path, {
    ...init,
    headers: { Authorization: auth, "Content-Type": "application/json",
               Accept: "application/json", ...(init.headers || {}) },
  });
  return { ok: res.ok, status: res.status, data: await res.json().catch(() => ({})) };
}
function isPaid(n) {
  return n.transaction_status === "settlement" ||
    (n.transaction_status === "capture" && (n.fraud_status || "accept") === "accept");
}

// ---------- handler ----------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders(request) });
    }
    try {
      // 1) Buat order + QRIS
      if (request.method === "POST" && url.pathname === "/order") {
        const body = await request.json().catch(() => ({}));
        const app = String(body.app || ""), plan = String(body.plan || "");
        const item = CATALOG[app];
        if (!item || !item.enabled || !(plan in item.plans)) {
          return json(request, { error: "Produk belum tersedia untuk pembayaran otomatis." }, 400);
        }
        const amount = item.plans[plan];
        const email = String(body.email || "").slice(0, 120);
        const phone = String(body.phone || "").slice(0, 30);
        // jangan terima pembayaran kalau stok kosong
        const stock = await findAvailableCode(env, app, plan);
        if (!stock) {
          return json(request, { error: "Stok kode Premium sedang habis. Silakan hubungi Febri Developer via WhatsApp." }, 409);
        }
        const orderId = newOrderId(app);
        const created = await fsFetch(env, `/autoOrders?documentId=${encodeURIComponent(orderId)}`, {
          method: "POST",
          body: JSON.stringify({ fields: fields({
            app, plan, amount, email, phone, status: "pending",
            createdAt: new Date().toISOString(),
          }) }),
        });
        if (!created.ok) throw new Error("Gagal membuat order");
        const charge = await midtransFetch(env, "/v2/charge", {
          method: "POST",
          body: JSON.stringify({
            payment_type: "qris",
            transaction_details: { order_id: orderId, gross_amount: amount },
            item_details: [{ id: `${app}-${plan}`, price: amount, quantity: 1,
                             name: `${item.name} Premium (${plan})`.slice(0, 50) }],
            customer_details: { email: email || undefined, phone: phone || undefined },
            custom_expiry: { expiry_duration: 15, unit: "minute" },
          }),
        });
        const qr = (charge.data.actions || []).find(a => a.name === "generate-qr-code");
        if (!charge.ok || !qr) {
          return json(request, { error: "Gagal membuat QRIS. Coba lagi sebentar lagi.",
                                 detail: charge.data.status_message || "" }, 502);
        }
        return json(request, {
          order_id: orderId, amount, qr_url: qr.url,
          token: await orderToken(orderId, env.ORDER_TOKEN_SECRET),
          expires_minutes: 15,
        });
      }

      // 2) Notifikasi Midtrans (webhook)
      if (request.method === "POST" && url.pathname === "/midtrans/notification") {
        const n = await request.json().catch(() => ({}));
        if (!(await verifyMidtransSignature(n, env.MIDTRANS_SERVER_KEY))) {
          return json(request, { error: "signature tidak valid" }, 403);
        }
        if (isPaid(n)) await deliverCode(env, n.order_id);
        else if (["expire", "cancel", "deny"].includes(n.transaction_status)) {
          await fsFetch(env,
            `/autoOrders/${encodeURIComponent(n.order_id)}?updateMask.fieldPaths=status`,
            { method: "PATCH", body: JSON.stringify({ fields: fields({ status: n.transaction_status }) }) }
          ).catch(() => {});
        }
        return json(request, { ok: true });
      }

      // 3) Status order untuk aplikasi (polling pembeli)
      if (request.method === "GET" && url.pathname === "/status") {
        const orderId = url.searchParams.get("order_id") || "";
        const token = url.searchParams.get("token") || "";
        if (!orderId || token !== (await orderToken(orderId, env.ORDER_TOKEN_SECRET))) {
          return json(request, { error: "token tidak valid" }, 403);
        }
        const r = await fsFetch(env, `/autoOrders/${encodeURIComponent(orderId)}`);
        if (!r.ok) return json(request, { error: "order tidak ditemukan" }, 404);
        let order = unfields(r.data);
        if (order.status === "pending") {
          // jaga-jaga webhook terlewat: tanya langsung ke Midtrans
          const st = await midtransFetch(env, `/v2/${encodeURIComponent(orderId)}/status`);
          if (st.ok && isPaid(st.data) &&
              (await verifyMidtransSignature(st.data, env.MIDTRANS_SERVER_KEY))) {
            order = await deliverCode(env, orderId);
          }
        }
        return json(request, {
          status: order.status,
          code: order.status === "paid" ? order.code : undefined,
          app: order.app, plan: order.plan,
        });
      }

      if (url.pathname === "/") return json(request, { ok: true, service: "febri-premium-otomatis" });
      return json(request, { error: "tidak ditemukan" }, 404);
    } catch (e) {
      return json(request, { error: "kesalahan server", detail: String(e.message || e) }, 500);
    }
  },
};
