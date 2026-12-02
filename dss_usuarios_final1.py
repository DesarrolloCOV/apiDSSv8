#!/usr/bin/env python3
"""
Extractor de usuarios DSS Pro V8 (archivo único: incluye el login automático).

Flujo (confirmado con tus capturas, frames 795/796 y token):
  1) POST /admin/API/accounts/authorize  {userName, ipAddress:"", clientType:"WINPC_V2"}
       -> HTTP 401 con {realm, randomKey, encryptType:"MD5", publickey}
  2) POST /admin/API/accounts/authorize  {mac, signature, clientType:"WINPC_V2", userName, randomKey,
                                          secretKey, publicKey, encryptType:"MD5", ipAddress:"",
                                          secretVector, userType:"0"}    (frame 1661 de tu captura)
       -> HTTP 200 {token, credential, duration:30, tokenRate:1800, userId, ...}
  3) PUT/POST /admin/API/accounts/keepalive {token, duration}  (antes de que pasen `duration` seg)

Uso:
    py dss_client.py            # usa la CONFIGURACIÓN del principio del archivo
    py dss_client.py --debug    # muestra los pasos del login

Requisitos: pip install requests cryptography
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import threading
import time

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ====================== CONFIGURACIÓN (editá acá) ======================
DSS_URL  = os.getenv("DSS_URL", "https://10.1.109.240")
DSS_USER = "TECNICOSCOV"
DSS_PASS = "soportecov817"
DSS_SIG  = "realm_colon"          # fórmula de firma confirmada con tu captura
DSS_REALM = "cf44233bd23b4c4ebabb1725abbcf551"  # solo se usa si el servidor no envía realm

# ========================================================================

BASE_URL = DSS_URL
CLIENT_TYPE = "WINPC_V2"
SESSION_FILE = "dss_session.json"   # temporal: se borra al terminar


def md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def signature_variants(user: str, password: str, random_key: str, realm: str):
    """Fórmulas candidatas. Corré verify_signature.py para saber cuál es la tuya
    y dejala primera (o fijala con DSS_SIG=nombre)."""
    t1 = md5(password)
    t2 = md5(user + t1)
    t3 = md5(t2)
    t4r = md5(f"{user}:{realm}:{t3}")
    t4 = md5(user + t3)
    cands = [
        ("realm_colon", md5(t4r + ":" + random_key)),
        ("realm_nocolon", md5(t4r + random_key)),
        ("norealm", md5(t4 + random_key)),
        ("norealm_colon", md5(t4 + ":" + random_key)),
    ]
    pref = DSS_SIG
    cands.sort(key=lambda c: c[0] != pref)
    yield from cands


def new_client_keys():
    """Par RSA del cliente (publicKey) + AES key/IV aleatorios cifrados con la
    publickey del servidor (secretKey / secretVector), como hace el cliente oficial."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, base64.b64encode(pub_der).decode()


def rsa_encrypt_b64(server_pub_b64: str, plaintext: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_der_public_key(base64.b64decode(server_pub_b64))
    return base64.b64encode(key.encrypt(plaintext.encode(), padding.PKCS1v15())).decode()


def local_mac() -> str:
    import uuid
    m = f"{uuid.getnode():012X}"
    return ":".join(m[i:i + 2] for i in range(0, 12, 2))


class DSSClient:
    def __init__(self, user, password, base_url=BASE_URL, debug=False, timeout=10):
        self.user, self.password = user, password
        self.base = base_url.rstrip("/")
        self.debug = debug
        self.timeout = timeout
        self.token = None
        self.credential = None
        self.duration = 30
        self._lock = threading.RLock()
        self.http = requests.Session()
        self.http.verify = False
        # Mismos encabezados que el cliente oficial (frames 795/1644): sin Accept ni User-Agent
        self.http.headers.clear()
        self.http.headers.update({
            "Connection": "keep-alive",
            "Accept-Language": "es",
            "Time-Zone": "America/Buenos_Aires",
            "Content-Type": "application/json;charset=UTF-8",
        })

    def _log(self, *a):
        if self.debug:
            print("[dss]", *a, file=sys.stderr)

    # ---------- login ----------
    def _challenge(self):
        r = self.http.post(f"{self.base}/admin/API/accounts/authorize", json={
            "userName": self.user, "ipAddress": "", "clientType": CLIENT_TYPE,
        }, timeout=self.timeout)
        self._log("paso 1 ->", r.status_code, r.text[:120])
        try:
            ch = r.json()
        except ValueError:
            raise RuntimeError(f"Respuesta no-JSON en paso 1: {r.text[:200]}")
        if "randomKey" not in ch:
            raise RuntimeError(f"El servidor no devolvió randomKey: {ch}")
        self._log("campos del desafío:", list(ch.keys()), "| headers:", dict(r.headers))
        if not ch.get("realm"):
            ch["realm"] = DSS_REALM
            self._log("el servidor NO envió realm; uso", ch["realm"])
        return ch

    def login(self) -> bool:
        with self._lock:
            url = f"{self.base}/admin/API/accounts/authorize"
            priv, my_pub = new_client_keys()
            self._priv = priv  # por si luego querés descifrar secretKey/pocPassword
            aes_key, aes_iv = os.urandom(16).hex(), os.urandom(8).hex()
            n_variants = len(list(signature_variants("u", "p", "r", "x")))
            last = None
            for idx in range(n_variants):
                ch = self._challenge()  # cada intento consume su randomKey
                name, sig = list(signature_variants(
                    self.user, self.password, ch["randomKey"], ch.get("realm", "")))[idx]
                body = {
                    "mac": local_mac(),
                    "signature": sig,
                    "clientType": CLIENT_TYPE,
                    "userName": self.user,
                    "randomKey": ch["randomKey"],
                    "secretKey": rsa_encrypt_b64(ch["publickey"], aes_key),
                    "publicKey": my_pub,
                    "encryptType": ch.get("encryptType", "MD5"),
                    "ipAddress": "",
                    "secretVector": rsa_encrypt_b64(ch["publickey"], aes_iv),
                    "userType": "0",
                }
                r2 = self.http.post(url, json=body, timeout=self.timeout)
                self._log(f"paso 2 [{name}] ->", r2.status_code, r2.text[:200])
                last = r2
                if r2.status_code == 200:
                    d = r2.json()
                    if d.get("token"):
                        self.token = d["token"]
                        self.credential = d.get("credential")
                        self.duration = int(d.get("duration") or 30)
                        self.http.headers["X-Subject-Token"] = self.token
                        self._save()
                        self._log(f"login OK con fórmula '{name}' (fijala con DSS_SIG={name})")
                        return True
                    raise RuntimeError(f"authorize respondió 200 sin token: {r2.text[:300]}")
                if r2.status_code != 401:
                    break
            raise RuntimeError(
                f"Login falló. Último estado {last.status_code}: {last.text[:300]}")

    def _save(self):
        try:
            with open(SESSION_FILE, "w") as fh:
                json.dump({"token": self.token, "credential": self.credential,
                           "duration": self.duration, "ts": int(time.time())}, fh)
            os.chmod(SESSION_FILE, 0o600)
        except OSError:
            pass

    def _load(self) -> bool:
        try:
            d = json.load(open(SESSION_FILE))
            self.token, self.credential = d["token"], d.get("credential")
            self.duration = int(d.get("duration", 30))
            self.http.headers["X-Subject-Token"] = self.token
            return True
        except Exception:
            return False

    # ---------- sesión ----------
    def keepalive(self) -> bool:
        with self._lock:
            if not self.token:
                return False
            url = f"{self.base}/admin/API/accounts/keepalive"
            body = {"token": self.token, "duration": self.duration}
            for m in ("PUT", "POST"):
                r = self.http.request(m, url, json=body, timeout=self.timeout)
                if r.status_code == 200:
                    d = r.json().get("data") or {}
                    if d.get("token") and d["token"] != self.token:
                        self.token = d["token"]
                        self.http.headers["X-Subject-Token"] = self.token
                        self._save()
                    return True
            return False

    def ensure_session(self):
        """Reusa el token guardado si sigue vivo; si no, hace login."""
        if self.token or self._load():
            if self.keepalive():
                return
            self._log("token guardado inválido -> login")
        self.login()

    def start_keepalive_thread(self):
        def loop():
            interval = max(5, self.duration // 2)  # duration=30 -> cada 15 s
            while True:
                time.sleep(interval)
                try:
                    if not self.keepalive():
                        self.login()
                except Exception as e:
                    self._log("keepalive error:", e)
        threading.Thread(target=loop, daemon=True).start()

    # ---------- API ----------
    def call(self, method, path, payload=None, params=None):
        url = f"{self.base}/{path.lstrip('/')}"
        for attempt in (1, 2):
            r = self.http.request(method, url, json=payload, params=params, timeout=self.timeout)
            if r.status_code == 401 and attempt == 1:
                self._log("401 -> re-login")
                self.login()
                continue
            try:
                return r.json()
            except ValueError:
                return {"http_status": r.status_code, "raw": r.text}

    def post(self, path, payload=None):
        return self.call("POST", path, payload or {})

    def get(self, path, params=None):
        return self.call("GET", path, params=params)




# ======================= EXTRACCIÓN DE USUARIOS =======================
# ============================ CONFIGURACIÓN ============================
LIST_PATH   = "/brms/api/v1.1/user/page"
DETAIL_PATH = "/brms/api/v1.1/user/{id}"
PAGE_SIZE   = 100                  # el cliente oficial usa 20; si el servidor lo limita, se adapta solo
FILTROS     = {"username": "", "online": "", "groupId": "", "roleIds": "", "userType": ""}
ID_FIELDS   = ("id", "userId")     # campo del listado que identifica al usuario
OUTPUT_FILE = "dss_usuarios.json"
OCULTAR_CLAVES = True              # reemplaza por "***" cualquier campo cuyo nombre contenga password/secret
# =======================================================================


def req(c, method, path, params=None, body=None):
    """Pedido con re-login automático si el token venció. Devuelve (status, json|texto)."""
    url = f"{c.base}{path}"
    for attempt in (1, 2):
        r = c.http.request(method, url, params=params, json=body, timeout=c.timeout)
        if r.status_code == 401 and attempt == 1:
            c.login()
            continue
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, r.text


def call(c, path, params=None):
    """GET; si el servidor no lo acepta, reintenta como POST con los mismos parámetros."""
    st, js = req(c, "GET", path, params=params)
    if st in (404, 405, 415) or (isinstance(js, dict) and js.get("code") in (404, 405)):
        c._log(f"GET {path} -> {st}; pruebo POST")
        st, js = req(c, "POST", path, body=params or {})
    return st, js


def find_list(obj):
    if isinstance(obj, list) and (not obj or isinstance(obj[0], dict)):
        return obj
    if isinstance(obj, dict):
        for k in ("pageData", "results", "list", "users", "data", "rows", "items"):
            if k in obj:
                r = find_list(obj[k])
                if r is not None:
                    return r
        for v in obj.values():
            r = find_list(v)
            if r is not None:
                return r
    return None


def find_total(obj):
    if isinstance(obj, dict):
        for k in ("totalRows", "totalCount", "total", "totalElements"):
            if isinstance(obj.get(k), int):
                return obj[k]
        for v in obj.values():
            t = find_total(v)
            if t is not None:
                return t
    return None


def user_id(u):
    for f in ID_FIELDS:
        if u.get(f) not in (None, ""):
            return u[f]
    return None


def ocultar(o):
    if isinstance(o, dict):
        return {k: ("***" if any(s in k.lower() for s in ("password", "secret")) and v else ocultar(v))
                for k, v in o.items()}
    if isinstance(o, list):
        return [ocultar(x) for x in o]
    return o


def fetch_users(c):
    users, page, seen_first, total = [], 1, None, None
    for _ in range(2000):
        st, js = call(c, LIST_PATH, dict(FILTROS, pageSize=PAGE_SIZE, page=page))
        items = find_list(js)
        if items is None:
            raise RuntimeError(f"HTTP {st}: no encontré una lista en la respuesta: {json.dumps(js, ensure_ascii=False)[:500]}")
        total = find_total(js) or total
        if not items:
            break
        first = json.dumps(items[0], sort_keys=True)
        if first == seen_first:        # el servidor repite la misma página: cortar
            break
        seen_first = first
        users.extend(items)
        print(f"[ok] página {page}: {len(items)} usuarios (acumulado {len(users)}"
              f"{' de ' + str(total) if total else ''})", file=sys.stderr)
        if total and len(users) >= total:
            break
        page += 1
    return users


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--sin-detalle", action="store_true")
    ap.add_argument("--out", default=OUTPUT_FILE)
    a = ap.parse_args()

    c = DSSClient(DSS_USER, DSS_PASS, debug=a.debug)
    try:
        c.ensure_session()
        c.start_keepalive_thread()     # el token dura 30 s: mantenerlo vivo durante todo el recorrido
        users = fetch_users(c)

        errores = 0
        if not a.sin_detalle:
            for i, u in enumerate(users, 1):
                uid = user_id(u)
                if uid is None:
                    continue
                st, js = call(c, DETAIL_PATH.format(id=uid))
                if st == 200 and not (isinstance(js, dict) and js.get("code") not in (None, 1000, 0, "1000")):
                    u["_detalle"] = js.get("data", js) if isinstance(js, dict) else js
                else:
                    u["_detalle_error"] = {"http": st, "respuesta": js}
                    errores += 1
                if i % 25 == 0 or i == len(users):
                    print(f"[ok] detalle {i}/{len(users)}", file=sys.stderr)

        if OCULTAR_CLAVES:
            users = ocultar(users)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"fecha": time.strftime("%Y-%m-%d %H:%M:%S"), "servidor": DSS_URL,
                       "total": len(users), "errores_detalle": errores, "usuarios": users},
                      fh, ensure_ascii=False, indent=2)
        print(f"[ok] {len(users)} usuarios guardados en {a.out}", file=sys.stderr)
    finally:
        try:
            os.remove(SESSION_FILE)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
