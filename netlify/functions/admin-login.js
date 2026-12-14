// Set these in Netlify > Site settings > Environment variables:
//   ADMIN_USERNAME, ADMIN_PASSWORD, TOKEN_SECRET (long random string)
const crypto = require("crypto");
const safeEq = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};
exports.handler = async (event) => {
  if (event.httpMethod !== "POST") return { statusCode: 405, body: "Method not allowed" };
  const { ADMIN_USERNAME, ADMIN_PASSWORD, TOKEN_SECRET } = process.env;
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !TOKEN_SECRET)
    return { statusCode: 500, body: JSON.stringify({ error: "Server not configured" }) };
  let b = {};
  try { b = JSON.parse(event.body || "{}"); } catch (e) {}
  const ok = safeEq(b.username || "", ADMIN_USERNAME) & safeEq(b.password || "", ADMIN_PASSWORD);
  if (!ok) return { statusCode: 401, body: JSON.stringify({ error: "Invalid admin credentials" }) };
  const payload = Buffer.from(JSON.stringify({ role: "admin", exp: Date.now() + 8 * 3600 * 1000 })).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return { statusCode: 200, body: JSON.stringify({ token: `${payload}.${sig}` }) };
};
