// Cisum: đẩy thông báo tới quản lý khi có lịch chờ duyệt. Không chứa khoá bí mật nào:
// khoá Supabase lấy từ môi trường, khoá Web Push tự sinh lần đầu và cất trong bảng cisum_vapid.
const U = Deno.env.get("SUPABASE_URL")!;
const SITE = "https://lacnhi2001-afk.github.io/cisum/";
let K = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
try {
  const j = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
  K = (j.default || Object.values(j)[0] || K) as string;
} catch (_) { /* dùng khoá cũ */ }

const enc = new TextEncoder();
type Bytes = Uint8Array;
const b64 = (b: ArrayBuffer | Bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(b as ArrayBuffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const un64 = (s: string): Bytes =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)) as Bytes;
const cat = (...a: Bytes[]): Bytes => {
  const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)) as Bytes;
  let i = 0;
  for (const x of a) { o.set(x, i); i += x.length; }
  return o;
};
const hmac = async (key: Bytes, data: Bytes): Promise<Bytes> =>
  new Uint8Array(await crypto.subtle.sign("HMAC",
    await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), data)) as Bytes;

async function rest(path: string, method = "GET", body?: unknown, prefer = "") {
  const h: Record<string, string> = { apikey: K, "Content-Type": "application/json" };
  if (K.startsWith("eyJ")) h.Authorization = "Bearer " + K;
  if (prefer) h.Prefer = prefer;
  const r = await fetch(U + "/rest/v1/" + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  if (!r.ok) throw new Error("db " + r.status + " " + t.slice(0, 200));
  return t ? JSON.parse(t) : null;
}

async function vapid(): Promise<{ jwk: JsonWebKey; pub: string }> {
  const get = async () => (await rest("cisum_vapid?id=eq.1&select=jwk,pub"))[0];
  const v = await get();
  if (v) return v;
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  await rest("cisum_vapid", "POST", {
    id: 1,
    jwk: await crypto.subtle.exportKey("jwk", k.privateKey),
    pub: b64(await crypto.subtle.exportKey("raw", k.publicKey)),
  }, "resolution=ignore-duplicates");
  return await get();
}

async function encrypt(p256dh: string, auth: string, text: string): Promise<Bytes> {
  const ua = un64(p256dh), salt = crypto.getRandomValues(new Uint8Array(16)) as Bytes;
  const me = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]) as CryptoKeyPair;
  const mine = new Uint8Array(await crypto.subtle.exportKey("raw", me.publicKey)) as Bytes;
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, me.privateKey, 256)) as Bytes;
  const one = new Uint8Array([1]) as Bytes, s = (t: string) => enc.encode(t) as Bytes;
  const ikm = await hmac(await hmac(un64(auth), secret), cat(s("WebPush: info\0"), ua, mine, one));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(s("Content-Encoding: aes128gcm\0"), one))).slice(0, 16) as Bytes;
  const nonce = (await hmac(prk, cat(s("Content-Encoding: nonce\0"), one))).slice(0, 12) as Bytes;
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key,
    cat(s(text), new Uint8Array([2]) as Bytes))) as Bytes;
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]) as Bytes, mine, body);
}

type Sub = { endpoint: string; p256dh: string; auth: string; user_id: string };
async function send(subs: Sub[], msg: unknown) {
  const v = await vapid();
  const key = await crypto.subtle.importKey("jwk", v.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const out = await Promise.all(subs.map(async (s) => {
    try {
      const j = (o: unknown) => b64(enc.encode(JSON.stringify(o)) as Bytes);
      const head = j({ typ: "JWT", alg: "ES256" }) + "." +
        j({ aud: new URL(s.endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: SITE });
      const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(head));
      const r = await fetch(s.endpoint, {
        method: "POST",
        headers: {
          Authorization: `vapid t=${head}.${b64(sig)}, k=${v.pub}`,
          "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "86400", Urgency: "high",
        },
        body: await encrypt(s.p256dh, s.auth, JSON.stringify(msg)),
      });
      const t = await r.text();
      if (r.status === 404 || r.status === 410) await rest("cisum_push?endpoint=eq." + encodeURIComponent(s.endpoint), "DELETE");
      if (!r.ok) console.error("push", r.status, t.slice(0, 200));
      return r.ok;
    } catch (e) { console.error("push", String(e)); return false; }
  }));
  return { sent: out.filter(Boolean).length, total: out.length };
}

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-cisum-user",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...cors, "Content-Type": "application/json" } });
const isStaff = async (): Promise<string[]> => (await rest("cisum_staff?select=user_id")).map((x: { user_id: string }) => x.user_id);

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  try {
    const b = await req.json().catch(() => ({}));
    if (b.action === "key") return json({ key: (await vapid()).pub });
    if (b.action === "test") {
      const r = await fetch(U + "/auth/v1/user", { headers: { apikey: K, Authorization: "Bearer " + (req.headers.get("x-cisum-user") || "") } });
      const u = r.ok ? await r.json() : null;
      if (!u?.id || !(await isStaff()).includes(u.id)) return json({ message: "chưa có quyền" }, 403);
      const subs = await rest("cisum_push?select=*&user_id=eq." + u.id + "&endpoint=eq." + encodeURIComponent(String(b.endpoint)));
      return json(await send(subs, { title: "Cisum", body: "Thông báo đã bật trên máy này.", tag: "thu" }));
    }
    // Kho lịch gọi: chỉ nhận mã lịch, mỗi lịch báo đúng một lần, nên ai gọi bừa cũng không gửi thêm được gì.
    if (typeof b.id !== "string" || !/^[0-9a-f-]{36}$/i.test(b.id)) return json({ message: "thiếu mã" }, 400);
    const k = (await rest("cisum_bookings?select=id,name,start_at,end_at,items&status=eq.pending&deleted_at=is.null&id=eq." + b.id))[0];
    if (!k) return json({ sent: 0 });
    const claim = await rest("cisum_notified?on_conflict=booking_id", "POST", { booking_id: k.id }, "resolution=ignore-duplicates,return=representation");
    if (!claim?.length) return json({ sent: 0 });
    const staff = await isStaff();
    const subs = (await rest("cisum_push?select=*")).filter((s: Sub) => staff.includes(s.user_id));
    const vn = (t: string) => new Date(Date.parse(t) + 7 * 36e5), hm = (t: string) => vn(t).toISOString().slice(11, 16);
    const d = vn(k.start_at), p = (n: number) => String(n).padStart(2, "0");
    const what = (k.items || []).map((i: { name: string }) => i.name).filter(Boolean).join(", ");
    return json(await send(subs, {
      title: k.name + " vừa đăng ký lịch",
      body: `${["CN", "T2", "T3", "T4", "T5", "T6", "T7"][d.getUTCDay()]} ${p(d.getUTCDate())}/${p(d.getUTCMonth() + 1)}, ${hm(k.start_at)} đến ${hm(k.end_at)}${what ? " · " + what : ""}. Chờ duyệt.`,
      tag: k.id,
    }));
  } catch (e) {
    console.error(String(e));
    return json({ message: "lỗi máy chủ" }, 500);
  }
});
