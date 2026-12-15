/**
 * SignMate tarayıcı istemcisi. Bağımlılığı yoktur.
 *
 *   const sm = new SignMate();
 *   if (!(await sm.available())) alert("SignMate'i kurun ya da başlatın");
 *   const { certificates } = await sm.certificates();
 *   const { signatures } = await sm.sign({
 *     documents: [await SignMate.document("sozlesme.txt", file)],
 *     format: "cades",            // "cades" | "pades" | "raw"
 *   });
 */
class SignMate {
  /**
   * @param {{urls?: string[]}} [o] Denenecek adresler. Varsayılan: önce http, sonra https
   *   (Safari http://127.0.0.1 adresini engeller).
   */
  constructor({ urls = ["http://127.0.0.1:47821", "https://localhost:47822"] } = {}) {
    this.urls = urls;
    this.base = null;
    this.queue = Promise.resolve();
  }

  /** Ajan çalışıyor mu? Kullanıcıya SignMate penceresi göstermez. */
  async available() {
    return this.#connect().then(() => true, () => false);
  }

  /** Token'daki imza sertifikaları. Site ilk kez soruyorsa kullanıcı onayı ister. */
  certificates() {
    return this.#call("certificates", {});
  }

  /**
   * @param {{documents: {name: string, content?: string, digest?: string}[],
   *   format?: "cades"|"pades"|"raw", hash?: "SHA-256"|"SHA-384"|"SHA-512",
   *   attached?: boolean, certificateId?: string}} params content/digest base64'tür.
   */
  sign(params) {
    return this.#call("sign", params);
  }

  /** Token takılıp çıkarılınca `fn` çağrılır (yalnızca izinli sitelerde). Durduran işlev döner. */
  onTokensChanged(fn) {
    let ws, timer, stopped = false;
    const open = async () => {
      try {
        const base = await this.#connect();
        if (stopped) return;
        ws = new WebSocket(base.replace(/^http/, "ws") + "/v1/ws");
        ws.onmessage = (m) => JSON.parse(m.data).event === "tokensChanged" && fn();
        ws.onclose = retry;
      } catch {
        retry();
      }
    };
    const retry = () => { if (!stopped) timer = setTimeout(open, 5000); };
    open();
    return () => { stopped = true; clearTimeout(timer); ws?.close(); };
  }

  /** Blob/ArrayBuffer/metinden belge nesnesi üretir. */
  static async document(name, data) {
    return { name, content: await SignMate.toBase64(data) };
  }

  static async toBase64(data) {
    const url = await new Promise((ok, fail) => {
      const r = new FileReader();
      r.onload = () => ok(r.result);
      r.onerror = () => fail(r.error);
      r.readAsDataURL(new Blob([data]));
    });
    return url.slice(url.indexOf(",") + 1);
  }

  static fromBase64(b64) {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }

  async #connect() {
    if (this.base) return this.base;
    for (const u of this.urls) {
      try {
        const r = await fetch(u + "/v1/status");
        if ((await r.json()).name === "SignMate") return (this.base = u);
      } catch { /* sıradaki adres */ }
    }
    throw new SignMateError("unavailable", "SignMate'e ulaşılamıyor");
  }

  /** Ajan aynı anda tek işlem yürütür; çağrılar sıraya konur. */
  #call(method, params) {
    const run = async () => {
      const base = await this.#connect();
      let r;
      try {
        r = await fetch(`${base}/v1/${method}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(params),
        });
      } catch (e) {
        this.base = null;
        throw new SignMateError("unavailable", e.message);
      }
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        throw new SignMateError(body.error?.code ?? `http_${r.status}`, body.error?.message ?? r.statusText);
      }
      return body;
    };
    const p = this.queue.then(run);
    this.queue = p.catch(() => {});
    return p;
  }
}

/** `code`: denied, cancelled, timeout, busy, invalid_request, driver_crashed, unavailable, … */
class SignMateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SignMateError";
    this.code = code;
  }
}

if (typeof module !== "undefined") module.exports = { SignMate, SignMateError };
