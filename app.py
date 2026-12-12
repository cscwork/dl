from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64, json, time, re, io
import requests

app = Flask(__name__)

BASE = "https://delhigw.napix.gov.in/nic/parivahan"
PARAM1_URL = "https://ajsjajsjdjsusuxjz-zephrex.vercel.app/token?tkn=generate"

PARAM1 = "6rM%ns~CDF!5ZT^#"
PARAM2 = "2.0.145"
DID = "073a08bc5e100f15"

RECORD_ID = 100032602
MID = "8260656237"

COMMON_HEADERS = {
    "User-Agent": "okhttp/4.9.2",
    "Connection": "Keep-Alive",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
    "Param2": PARAM2,
    "Param1": PARAM1,
}

TMPFILES_UPLOAD = "https://tmpfiles.org/api/v1/upload"
TMPFILES_EXPIRE = 86400


def make_key():
    ctime = str(int(time.time() * 1000))
    return ctime, ctime[-4:][::-1] + ctime[:4][::-1] + "!~)#@*&^"


def aes_encrypt_ecb_pkcs7(plaintext, key):
    key = key.encode() if isinstance(key, str) else key
    cipher = AES.new(key, AES.MODE_ECB)
    return base64.b64encode(cipher.encrypt(pad(plaintext.encode(), AES.block_size))).decode()


def aes_decrypt_ecb_pkcs7(encrypted_text, key):
    key = key.encode() if isinstance(key, str) else key
    encrypted_data = base64.b64decode(encrypted_text)
    cipher = AES.new(key, AES.MODE_ECB)
    return unpad(cipher.decrypt(encrypted_data), AES.block_size).decode()


def refresh_param1():
    global PARAM1
    try:
        r = requests.get(PARAM1_URL, timeout=15)
        j = r.json()
        if j.get("status") == "success" and j.get("token"):
            PARAM1 = str(j["token"])
            COMMON_HEADERS["Param1"] = PARAM1
            return PARAM1
    except Exception as e:
        print("param1 refresh error:", e)
    return None


def post_encrypted(url, plain_json, access_token):
    ctime, key = make_key()
    inner = base64.b64encode(aes_encrypt_ecb_pkcs7(plain_json, key).encode()).decode()
    payload = json.dumps({"data": inner})
    headers = dict(COMMON_HEADERS)
    headers["Content-Type"] = "application/json; charset=utf-8"
    headers["timestamp"] = ctime
    headers["Authorization"] = f"Bearer {access_token}"
    try:
        r = requests.post(url, data=payload, headers=headers, timeout=15)
        if not r.text.strip():
            return None
        j = r.json()
        data = j.get("data")
        if not data:
            return None
        return aes_decrypt_ecb_pkcs7(base64.b64decode(data).decode(), key)
    except Exception as e:
        print("post_encrypted error:", e)
        return None


def getAccesToken():
    url = f"{BASE}/oauth2/token"
    payload = (
        "grant_type=client_credentials&scope=napix"
        "&client_id=b91c303443f61b37106750823881cd2f"
        "&client_secret=de83eeeb148878ae375f28756492e8a0"
    )
    headers = {
        "User-Agent": "okhttp/4.9.2",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    try:
        r = requests.post(url, data=payload, headers=headers, timeout=15)
        return r.json().get("access_token")
    except Exception as e:
        print("token error:", e)
        return None


def normalize_dlno(dlno):
    return re.sub(r"\s+", "", dlno or "")


def normalize_dob(dob):
    if not dob:
        return None
    s = dob.strip()
    if not s:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return s
    m = re.fullmatch(r"(\d{1,2})[-/](\d{1,2})[-/](\d{4})", s)
    if m:
        d, mo, y = m.groups()
        return f"{y}-{int(mo):02d}-{int(d):02d}"
    m = re.fullmatch(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", s)
    if m:
        y, mo, d = m.groups()
        return f"{y}-{int(mo):02d}-{int(d):02d}"
    try:
        from datetime import datetime
        for fmt in ("%d-%b-%Y", "%d %b %Y", "%d-%B-%Y", "%d %B %Y", "%d/%b/%Y", "%d/%B/%Y"):
            try:
                return datetime.strptime(s, fmt).strftime("%Y-%m-%d")
            except ValueError:
                continue
    except Exception:
        pass
    return None


def is_session_expired(obj):
    if not isinstance(obj, dict):
        return False
    code = str(obj.get("statusCode") or "")
    if code in ("NR090", "WRPR076", "WRPR098", "CTZN076", "CTZN098"):
        return True
    desc = str(obj.get("statusDesc") or obj.get("message") or "").lower()
    if "session time out" in desc or "login again" in desc or "token has been expired" in desc:
        return True
    return False


def getLicenceDetails(dlno, dob, access_token):
    url = "https://delhigw.napix.gov.in/nic/parivahan/mparivahan/nrapi/service/getLicenceDetails"
    dl_req = {"dlno": normalize_dlno(dlno)}
    if dob and dob.strip():
        norm_dob = normalize_dob(dob)
        if norm_dob:
            dl_req["dob"] = norm_dob
        else:
            print(f"[WARN] Invalid dob format '{dob}', sending request without dob")
    body = {
        "dlReq": dl_req,
        "recordId": RECORD_ID,
        "did": DID,
        "mid": MID,
        "tid": PARAM1,
    }
    result = post_encrypted(url, json.dumps(body), access_token)
    if result:
        try:
            return json.loads(result)
        except Exception:
            return None
    return None


def upload_to_tmpfiles(image_bytes, filename):
    try:
        files = {"file": (filename, io.BytesIO(image_bytes), "image/jpeg")}
        data = {"expire": str(TMPFILES_EXPIRE)}
        r = requests.post(TMPFILES_UPLOAD, files=files, data=data, timeout=30)
        j = r.json()
        if j.get("status") != "success":
            return None
        url = j.get("data", {}).get("url")
        if not url:
            return None
        return url.replace("tmpfiles.org/", "tmpfiles.org/dl/")
    except Exception as e:
        print("tmpfiles upload error:", e)
        return None


def extract_photo_bytes(obj):
    if isinstance(obj, dict):
        for key in ("biPhotoBase64", "biPhoto", "pht", "photo", "photoBase64", "dlPhoto"):
            if key in obj and isinstance(obj[key], str) and obj[key].strip():
                data = obj[key].strip()
                if "," in data[:64] and data[:64].lower().startswith("data:"):
                    data = data.split(",", 1)[1]
                data = re.sub(r"\s+", "", data)
                try:
                    return base64.b64decode(data)
                except Exception:
                    try:
                        return base64.b64decode(data + "=" * (-len(data) % 4))
                    except Exception:
                        pass
        for v in obj.values():
            result = extract_photo_bytes(v)
            if result:
                return result
    elif isinstance(obj, list):
        for item in obj:
            result = extract_photo_bytes(item)
            if result:
                return result
    return None


def extract_signature_bytes(obj):
    if isinstance(obj, dict):
        b64 = obj.get("biSignatureBase64")
        if isinstance(b64, str) and len(b64) > 64:
            try:
                decoded = base64.b64decode(b64)
                if len(decoded) > 8:
                    return decoded
            except Exception:
                pass
        arr = obj.get("biSignature")
        if isinstance(arr, str) and len(arr) > 64:
            try:
                decoded = base64.b64decode(arr)
                if len(decoded) > 8:
                    return decoded
            except Exception:
                pass
        elif isinstance(arr, (list, tuple)) and len(arr) > 8:
            try:
                return bytes(int(x) & 0xFF for x in arr)
            except Exception:
                pass
        for v in obj.values():
            result = extract_signature_bytes(v)
            if result:
                return result
    elif isinstance(obj, list):
        for item in obj:
            result = extract_signature_bytes(item)
            if result:
                return result
    return None


def strip_binary_fields(obj):
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            v = obj[k]
            if k in ("biSignature", "biSignatureBase64", "biSignatureStr", "biPhoto", "biPhotoBase64"):
                if isinstance(v, str) and len(v) > 256:
                    obj[k] = f"<base64 {len(v)} chars>"
                elif isinstance(v, list) and len(v) > 16:
                    obj[k] = f"<byte-array {len(v)} entries>"
            else:
                strip_binary_fields(v)
    elif isinstance(obj, list):
        for item in obj:
            strip_binary_fields(item)


def process_licence(dlno, dob):
    access_token = getAccesToken()
    if not access_token:
        return None, "Failed to get access token"

    result = getLicenceDetails(dlno, dob, access_token)
    if not result:
        return None, "No data found or API error"

    if is_session_expired(result):
        if refresh_param1():
            result = getLicenceDetails(dlno, dob, access_token)
            if not result:
                return None, "No data found or API error after param1 refresh"

    return result, None


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "ok"}), 200


@app.route("/api/licence", methods=["GET"])
def licence_details():
    dlno = request.args.get("dlNo", "").strip()
    dob = request.args.get("dob", "").strip() or None

    if not dlno:
        return jsonify({"success": False, "error": "dlNo is required"}), 400

    result, err = process_licence(dlno, dob)
    if err:
        code = 500 if "token" in err.lower() else 404
        return jsonify({"success": False, "error": err}), code

    try:
        data = result
        if is_session_expired(data):
            return jsonify({"success": False, "error": "session expired", "data": data}), 401

        safe_dl = re.sub(r"[^A-Za-z0-9]", "", dlno)
        ts = int(time.time())

        photo = extract_photo_bytes(data)
        if photo:
            photo_url = upload_to_tmpfiles(photo, f"photo_{safe_dl}_{ts}.jpg")
            if photo_url:
                data["photo_url"] = photo_url
            data["photo_size"] = len(photo)

        sig = extract_signature_bytes(data)
        if sig:
            sig_url = upload_to_tmpfiles(sig, f"signature_{safe_dl}_{ts}.jpg")
            if sig_url:
                data["signature_url"] = sig_url
            data["signature_size"] = len(sig)

        strip_binary_fields(data)
        return jsonify({"success": True, "dlNo": dlno, "data": data})
    except Exception as e:
        return jsonify({"success": True, "dlNo": dlno, "raw_data": result, "parse_error": str(e)})


@app.route("/api/licence", methods=["POST"])
def licence_details_post():
    body = request.get_json(silent=True) or {}
    dlno = (body.get("dlno") or body.get("dlNo") or "").strip()
    dob = (body.get("dob") or "").strip() or None

    if not dlno:
        return jsonify({"success": False, "error": "dlno is required"}), 400

    result, err = process_licence(dlno, dob)
    if err:
        code = 500 if "token" in err.lower() else 404
        return jsonify({"success": False, "error": err}), code

    if is_session_expired(result):
        return jsonify({"success": False, "error": "session expired", "data": result}), 401

    return jsonify({"success": True, "dlNo": dlno, "data": result})
