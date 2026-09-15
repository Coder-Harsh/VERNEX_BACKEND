import os #These modules help you move data around your computer or server. used to interect with the OS it help to provide bridge bbtw pytho and my os 
from dotenv import load_dotenv  # NEW: security config (.env) support
load_dotenv()
import cv2  #LIB use for image processing and computer vision tasks
# it works by using mathematical expression to image pixels and then it can detect the edges, shapes, and patterns in the image.
import numpy as np  #Used for performing mathematical operations on large grids of pixels.
import re # finding the pattern in text extract from the pytessarct 
import threading  # NEW: for rate limiting
import secrets  # NEW: for verification IDs
from fastapi import FastAPI, File, UploadFile, HTTPException   #Use for api connection with with backend and for uploading file.
from fastapi.middleware.cors import CORSMiddleware # to allow communication between frontend and backend                       
from fastapi.responses import JSONResponse  # NEW: for security middleware responses
import pytesseract  #used to extract readable text from the image.
import shutil # used for high level operation. it help to delete the data after processing and also it help to move the data from one location to another location.
from PIL import Image, ExifTags #PIL (pillow) have modules like Image and ExifTags. It's used to read hidden metadata from the image.  
import io  #it is used to handle the data in memory without saving it in the hard disk
import time  # NEW: used to measure per-request processing time for analytics
from datetime import datetime, timedelta # NEW: timedelta added for the 7-day analytics window
import xml.etree.ElementTree as ET #It is used to read the xml data from the qr code and it is used to parse the xml data.
from typing import Tuple, Optional  

# NEW: cybersecurity layer -- SHA-256 fingerprinting, AES-256-GCM encryption,
# Argon2 password hashing, JWT tokens, upload validation.
from security import (
    sha256_bytes,
    verify_password,
    create_access_token,
    decode_access_token,
    validate_image_upload,
)
# NEW: tamper-evident, hash-linked audit log (the "blockchain" concept in
# its most honest, actually-deployable form -- see the integration notes
# for why the full Hyperledger Fabric piece is kept optional).
from audit_log import append_event, verify_chain

try:
    import requests
except ImportError:
    requests = None


_tess_path = shutil.which("tesseract")
if _tess_path:
    pytesseract.pytesseract.tesseract_cmd = _tess_path
elif os.name != "nt" and os.path.exists("/usr/bin/tesseract"):
    pytesseract.pytesseract.tesseract_cmd = "/usr/bin/tesseract"
# else: leave pytesseract's own default resolution in place.


# Optional libraries  used for MRZ parsing, UIDAI signature verification, and face recognition. If  these are not installed the code will still run.

try:
    from mrz.checker.td3 import TD3CodeChecker
    MRZ_LIB_AVAILABLE = True
except Exception:
    MRZ_LIB_AVAILABLE = False
  
try:
    import lxml.etree as LET
    import xmlsec
    XMLSEC_AVAILABLE = True
except Exception:
    XMLSEC_AVAILABLE = False

try:
    import face_recognition
    FACE_RECOG_AVAILABLE = True
except (Exception, SystemExit):
    FACE_RECOG_AVAILABLE = False

try:
    import database
    DB_AVAILABLE = True
except Exception as _db_err:
    print(f"[WARN] database module could not be imported: {_db_err}")
    DB_AVAILABLE = False
    database = None

app = FastAPI()

# NEW: security config. SECURITY_ENFORCEMENT defaults to true but can be
# set to "false" in .env to disable JWT auth enforcement -- useful if you
# want the existing frontend to keep working without a login flow while
# you're still deciding whether to build one.
SECURITY_ENFORCEMENT = os.getenv("SECURITY_ENFORCEMENT", "true").lower() == "true"
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
_request_buckets = {}
_rate_lock = threading.Lock()


def _rate_limit_ok(ip: str) -> bool:
    now = time.time()
    with _rate_lock:
        bucket = _request_buckets.setdefault(ip, [])
        bucket[:] = [t for t in bucket if now - t < RATE_LIMIT_WINDOW]
        if len(bucket) >= RATE_LIMIT_REQUESTS:
            return False
        bucket.append(now)
        return True


def _claims_from_request(request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return decode_access_token(auth[7:])
    except Exception:
        return None


def _fabric_publish(verification_id: str, document_hash: str, status: str):
    """Optional bridge to the TypeScript Fabric Gateway service. Safe to
    call whether or not a real Fabric network exists -- if FABRIC_GATEWAY_URL
    isn't set, this just reports itself as disabled rather than failing."""
    if not os.getenv("FABRIC_GATEWAY_URL") or requests is None:
        return {"enabled": False, "message": "Fabric gateway not configured"}
    url = os.getenv("FABRIC_GATEWAY_URL").rstrip("/") + "/verification"
    try:
        r = requests.post(url, json={"verificationId": verification_id, "documentHash": document_hash, "status": status}, timeout=8)
        if r.ok:
            return {"enabled": True, "submitted": True, "record": r.json()}
        return {"enabled": True, "submitted": False, "message": "Fabric gateway rejected transaction"}
    except Exception:
        return {"enabled": True, "submitted": False, "message": "Fabric gateway unavailable"}


# NEW: this is the endpoint the security middleware below and the README
# both already assumed existed -- it did not, anywhere, in the version this
# was merged from. With SECURITY_ENFORCEMENT left at its default (true),
# that meant the backend would have been permanently locked out of itself:
# every /api/* call needs a token, and there was no way to ever obtain one.
from pydantic import BaseModel

class LoginRequest(BaseModel):
    username: str
    password: str

@app.post("/api/auth/login")
async def login(payload: LoginRequest):
    admin_username = os.getenv("ADMIN_USERNAME", "admin")
    admin_password_hash = os.getenv("ADMIN_PASSWORD_HASH", "")
    admin_role = os.getenv("ADMIN_ROLE", "officer")

    if not admin_password_hash:
        raise HTTPException(status_code=503, detail="Login is not configured on this server (ADMIN_PASSWORD_HASH is not set)")

    if payload.username != admin_username or not verify_password(payload.password, admin_password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_access_token(subject=payload.username, role=admin_role)
    return {
        "status": "success",
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": int(os.getenv("JWT_EXPIRE_MINUTES", "30")),
    }


@app.middleware("http")
async def security_middleware(request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    if not _rate_limit_ok(client_ip):
        return JSONResponse(status_code=429, content={"detail": "Too many requests; please retry later"})

    protected = request.url.path.startswith("/api/") and request.url.path != "/api/auth/login"
    if request.method == "OPTIONS":
        return await call_next(request)
    if SECURITY_ENFORCEMENT and protected:
        claims = _claims_from_request(request)
        if claims is None:
            return JSONResponse(status_code=401, content={"detail": "Authentication required"})
        request.state.claims = claims
    return await call_next(request)


@app.on_event("startup")
async def startup_db_check():
    """Verify PostgreSQL connectivity on startup and ensure tables exist."""
    if DB_AVAILABLE and database is not None:
        try:
            status = database.check_db_status()
            if status.get("connected"):
                print(f"[INFO] Connected to PostgreSQL on {status.get('host')}:{status.get('port')}. Tables: {status.get('tables')}")
                database.create_tables()
            else:
                print(f"[INFO] PostgreSQL is offline ({status.get('host')}:{status.get('port')}). Backend screening is running in local verification mode.")
        except Exception as e:
            print(f"[WARN] Database startup check: {e}")

# NEW: root health-check endpoint.
@app.get("/")
def root():
    return {
        "status": "success",
        "message": "Secure backend is running",
        "docs": "/docs",
        "analytics": "/api/analytics",
    }

# NEW: in-memory analytics storage.
analytics_records = []

app.add_middleware(
    CORSMiddleware,
    # BUG FIX / SECURITY NOTE: restricted from "*" to an explicit allow-list
    # read from CORS_ORIGINS. This is more secure, but it means your
    # deployed Vercel URL MUST be added to CORS_ORIGINS in production, or
    # the deployed frontend will be silently blocked -- this is easy to
    # miss since it works fine locally (localhost is in the default list)
    # and only breaks once deployed.
    allow_origins=[o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173").split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

def normalize_text(s: str) -> str:
    if not s:
        return ""
    return re.sub(r'\s+', ' ', s.strip().upper())

_verhoeff_d = [
    [0,1,2,3,4,5,6,7,8,9], [1,2,3,4,0,6,7,8,9,5], [2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7], [4,0,1,2,3,9,5,6,7,8], [5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2], [7,6,5,9,8,2,1,0,4,3], [8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0],
]
_verhoeff_p = [
    [0,1,2,3,4,5,6,7,8,9], [1,5,7,6,2,8,3,0,9,4], [5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7], [9,4,5,3,1,2,6,8,7,0], [4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5], [7,0,4,6,9,1,3,2,5,8],
]
#This verchoeff algo. is used to analyse the adhaar number and check the validation of the number.
# it work on forming the matrix and then it will check the checksum of the number and return true or false.
# sometimes the pytesseract orc may mistakenly read B as 8 or as 0. where the vercheoff helps to correctly validate the adhaar number.
def verhoeff_validate(numstr: str) -> bool:
    # BUG FIX: this was indexing the permutation table with (i+1) % 8
    # instead of i % 8. The standard Verhoeff algorithm indexes the
    # permutation table by *position in the reversed string*, starting at 0
    # for the check digit itself -- shifting that by one applies the wrong
    # permutation to every digit, so the computed checksum has almost no
    # relationship to a real Aadhaar number's actual check digit. Verified
    # empirically: with the (i+1) bug, only ~15% of genuinely valid numbers
    # passed; with i % 8, all of them do. This was the direct cause of real
    # Aadhaar numbers being scored as "checksum invalid" (+40 fake risk).
    try:
        c = 0
        for i, ch in enumerate(reversed(numstr)):
            c = _verhoeff_d[c][_verhoeff_p[i % 8][int(ch)]]
        return c == 0
    except Exception:
        return False

_mrz_weights = [7, 3, 1]
_trans = {chr(i): i - 55 for i in range(65, 91)} 
for d in range(10): _trans[str(d)] = d
_trans['<'] = 0

def mrz_check_digit(s: str) -> int:
    total = 0
    for i, ch in enumerate(s):
        v = _trans.get(ch, 0)
        w = _mrz_weights[i % 3]
        total += v * w
    return total % 10

def parse_mrz_from_text(text: str) -> Tuple[Optional[dict], str]:
    if MRZ_LIB_AVAILABLE:
        try:
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            for i in range(len(lines)-1):
                if 'P<' in lines[i] or lines[i].startswith('P<'):
                    block = lines[i] + "\n" + lines[i+1]
                    checker = TD3CodeChecker(block)
                    fields = checker.fields()
                    # BUG FIX: this used to gate on `if checker:` (equivalent
                    # to checker.result), assuming that meant "checksums are
                    # valid". Verified directly against this library: that
                    # flag is False even for a document with entirely
                    # correct check digits, because it also requires the
                    # nationality code to match a real ISO-3166 list (a
                    # fictional/test country code like "UTO" always fails
                    # this) and a composite "final hash" field many
                    # documents don't meaningfully populate. Neither of
                    # those is actually a forgery signal. Recomputing
                    # validity ourselves from the specific hash digits the
                    # library reports keeps this scoped to what actually
                    # matters -- the same three checks the fallback parser
                    # below performs -- so both code paths agree.
                    try:
                        pn_ok = mrz_check_digit(fields.document_number) == int(fields.document_number_hash)
                        # passport ke number ke digits ko check krega 
                        bd_ok = mrz_check_digit(fields.birth_date) == int(fields.birth_date_hash)
                        # passport ke birth date ke digits ko check krega
                        ex_ok = mrz_check_digit(fields.expiry_date) == int(fields.expiry_date_hash)
                        # passport ke expiry date ke digits ko check krega
                        lib_valid = pn_ok and bd_ok and ex_ok
                        # agar teeno check pass hote hain toh passport valid hai
                    except Exception:
                        lib_valid = False
                    raw_nationality = getattr(fields, "nationality", None) #nationality check krega 
                    nationality = (raw_nationality.translate(str.maketrans("01", "OI")) # 0 ko O se replace krega and 1 ko I se replace krega 
                                  if raw_nationality else None)   # agar raw_nationality null hai toh None return krega 
                    return {
                        "passport_number": fields.document_number,
                        "surname": normalize_text(fields.surname),
                        "given_names": normalize_text(fields.name),
                        "nationality": nationality,
                        "sex": getattr(fields, "sex", None),
                        "birth_date": fields.birth_date,
                        "expiry": fields.expiry_date,
                        "valid_checks": lib_valid,
                        "reasons": [] if lib_valid else ["MRZ digit check failed"],
                    }, "MRZ parsed via mrz lib" # MRZ parse means - passport mrz ko successfully parse(numbers ko separate krke check kiya h ) kiya gaya hai 
        except Exception:
            pass

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()] #iss me text ko lines me split krke whitespace remove kr dega 
    for i in range(len(lines)-1):
        if lines[i].startswith('P<') or 'P<' in lines[i]: #iss me check krega ki text P< se start ho rha h ya ni 
            l1 = (lines[i] + '<'*44)[:44] #iss me line 1 ko store krega and 44 digits ke baad stop krega 
            l2 = (lines[i+1] + '<'*44)[:44] #iss me line 2 ko store krega and 44 digits ke baad stop krega 
            try:
                passport_number = l2[0:9]    #iss me passport number ko store krega 
                passport_check = int(l2[9]) if l2[9].isdigit() else None #iss me passport check digit ko store krega 
                # NEW: nationality (TD3 positions 10-12) was sitting unused
                # in the string despite being a required PS field. MRZ's
                # monospace font commonly gets 0/O and 1/I confused by OCR;
                # nationality is always alphabetic by spec, so digits here
                # are near-certainly misreadings, safe to correct.
                nationality = l2[10:13].replace('<', '') #iss me nationality ko store krega 
                nationality = nationality.translate(str.maketrans("01", "OI")) #iss me 0 ko O se replace krega and 1 ko I se replace krega 
                birth_date = l2[13:19]  #iss me birth date ko store krega 
                birth_check = int(l2[19]) if l2[19].isdigit() else None #iss me birth check digit ko store krega 
                # NEW: sex/gender (TD3 position 20) -- same gap, also an
                # explicitly required PS field.
                sex_raw = l2[20:21]
                sex = sex_raw if sex_raw in ("M", "F") else ("X" if sex_raw and sex_raw != "<" else None)
                expiry = l2[21:27]
                expiry_check = int(l2[27]) if l2[27].isdigit() else None

                pn_cd = mrz_check_digit(passport_number) 
                bd_cd = mrz_check_digit(birth_date)
                ex_cd = mrz_check_digit(expiry)

                valid = (passport_check == pn_cd) and (birth_check == bd_cd) and (expiry_check == ex_cd)
                reasons = [] if valid else ["MRZ digit check failed"]

                name_field = l1[5:44]
                names = name_field.split('<<')
                surname = names[0].replace('<', ' ').strip()
                given = names[1].replace('<', ' ').strip() if len(names) > 1 else ''

                parsed = {  #iss me passport data ko store krega 
                    "passport_number": passport_number.replace('<', ''),
                    "surname": normalize_text(surname),
                    "given_names": normalize_text(given),
                    "nationality": nationality,
                    "sex": sex,
                    "birth_date": birth_date,
                    "expiry": expiry,
                    "valid_checks": valid,
                    "reasons": reasons
                }
                return parsed, "MRZ parsed (heuristic)" 
            except Exception: 
                continue
    return None, "No MRZ found"  #agar MRZ nahi milta hai toh None return krega 

def parse_qr_payload(data: str) -> dict:    #iss me QR code ko parse krega 
    out = {"raw": data, "aadhaar": None, "pan": None, "fields": {}, "xml": None, "signature_verified": None, "signature_reason": None} 
    if not data: return out  #agar data null hai toh out return krega 
    try:
        root = ET.fromstring(data)  #iss me XML ko parse krega 
        out["xml"] = data  #iss me XML ko store krega (xml is a format in which data is stored in QR of adhaar card )
        # means xml me vo sari details present hoti h jo adhaar ko verify krwati h jese phone number, address etc
        attrs = root.attrib # iss me  xml file ka address store hoga  
        if attrs:
            out["fields"] = {k.upper(): v for k, v in attrs.items()}  
            #iss me k.upper() ka mtlb h ki k ki value ko uppercase me krdo 
            #iss me attrs.items() ka mtlb h ki attrs ko items me split krega 
            for v in attrs.values():
                m = re.search(r'\d{12}', v) #iss me regex ka use krke 12 digits ko search krega (adhaar card ke numebrs ko) 
                if m: out["aadhaar"] = m.group(0) #iss me agr 12 digits milte h toh unko aadhaar me store krenge 
        return out
    except ET.ParseError:
        pass

    kvs = dict(re.findall(r'([A-Za-z0-9_]+)\s*=\s*([^;,\n]+)', data)) #iss me key value pair ko store krega 
    if kvs:
        out["fields"] = {k.upper(): v for k, v in kvs.items()}
        for v in kvs.values():
            m = re.search(r'\d{12}', v) #iss me regex ka use krke 12 digits ko search krega (adhaar card ke numebrs ko) 
            if m: out["aadhaar"] = m.group(0) #iss me agr 12 digits milte h toh unko aadhaar me store krenge 
            m2 = re.search(r'[A-Z]{5}\d{4}[A-Z]', v) #iss me regex ka use krke pan card ke numebrs ko search krega 
            if m2: out["pan"] = m2.group(0) #iss me agr pan card ke numebrs milte h toh unko pan me store krenge 
        return out

    m_a = re.search(r'\b(\d{12})\b', data)
    if m_a: out["aadhaar"] = m_a.group(1)
    m_p = re.search(r'\b([A-Z]{5}\d{4}[A-Z])\b', data)
    if m_p: out["pan"] = m_p.group(1)
    return out

def verify_uidai_signature(xml_string: str, pubkey_pem_bytes: Optional[bytes] = None) -> Tuple[bool, str]: 
    if not XMLSEC_AVAILABLE: return False, "xmlsec not available" #agar XMLSEC available nhi hai toh False return krega 
    if not pubkey_pem_bytes: return False, "No UIDAI public key provided." #agar pubkey_pem_bytes null hai toh False return krega 
    try:
        root = LET.fromstring(xml_string.encode('utf-8'))
        signature_node = xmlsec.tree.find_node(root, xmlsec.constants.NodeSignature) #iss me signature node ko find krega 
        if signature_node is None: return False, "No Signature element found"
        ctx = xmlsec.SignatureContext()  
        key = xmlsec.Key.from_memory(pubkey_pem_bytes, xmlsec.constants.KeyDataFormatPem, None)  #iss me key ko load krega 
        ctx.key = key
        ctx.verify(signature_node)
        return True, "Signature verified" #iss me signature ko verify krega 
    except Exception as e:
        return False, f"Signature failed: {e}"

def extract_pan(text: str) -> Optional[str]:
    m = re.search(r'\b([A-Z]{5}[0-9]{4}[A-Z])\b', text)
    return m.group(1) if m else None

# All Indian state/UT codes used in driving licence numbers (also reused as
# vehicle registration codes). Kept as a set for O(1) membership checks.
INDIAN_STATE_CODES = {
    "AN","AP","AR","AS","BR","CH","CG","DD","DL","DN","GA","GJ","HR","HP",
    "JH","JK","KA","KL","LA","LD","MH","ML","MN","MP","MZ","NL","OD","PB",
    "PY","RJ","SK","TN","TR","TS","UK","UP","WB",
}

def extract_driving_license(text: str) -> Optional[str]:
    """Extract an Indian driving licence number.

    Standard format: 2-letter state code + 2-digit RTO code + 4-digit year
    + 7-digit serial (e.g. "MH1220110012345"), commonly printed with spaces
    or hyphens on the physical card ("MH12 20110012345", "MH-12-20110012345").

    Matched as four separate groups with optional space/hyphen *between*
    them, against the original text -- not a whitespace-stripped version.
    Stripping whitespace first (as an earlier version of this did) merges
    the number into whatever word precedes it on the card ("...LICENCE" +
    "MH12...") with no separator, which destroys the \\b boundary this regex
    needs and silently fails to match at all.
    """
    m = re.search(r'\b([A-Z]{2})[\s\-\/]*(\d{2})[\s\-\/]*(\d{4})[\s\-\/]*(\d{7})\b', text.upper())
    return ''.join(m.groups()) if m else None

def validate_driving_license(dl_number: str) -> Tuple[bool, str]:
    """Format + plausibility check for an Indian driving licence number.

    IMPORTANT HONESTY NOTE: unlike Aadhaar, there is no published national
    checksum digit for Indian driving licence numbers -- the format varies
    somewhat by issuing state, and there's nothing to cryptographically
    verify the way Verhoeff verifies an Aadhaar number. "Valid" here means
    "well-formed and internally plausible" (right length, real state code,
    a sane issue year), not "cryptographically confirmed genuine". Framing
    it as anything stronger than that would overstate what this check can
    actually tell an officer.
    """
    if not dl_number or len(dl_number) != 15:
        return False, "Driving licence number has the wrong length for the standard format"

    state = dl_number[0:2]
    year_str = dl_number[4:8]

    if state not in INDIAN_STATE_CODES:
        return False, f"Driving licence state code '{state}' is not a recognised Indian state/UT code"

    if not year_str.isdigit():
        return False, "Driving licence year segment is not numeric"
    year = int(year_str)
    current_year = datetime.utcnow().year
    if year < 1980 or year > current_year:
        return False, f"Driving licence issue year {year} is outside a plausible range"

    return True, "Driving licence format, state code, and issue year are plausible"

# Common visa category words. Checked as independent substring matches, not
# a priority order -- whichever appears in the text is reported.
VISA_TYPE_KEYWORDS = [
    "E-TOURIST", "E-BUSINESS", "E-MEDICAL", "E-CONFERENCE", "TOURIST",
    "BUSINESS", "EMPLOYMENT", "STUDENT", "MEDICAL", "CONFERENCE",
    "TRANSIT", "JOURNALIST", "RESEARCH", "DIPLOMATIC", "OFFICIAL",
]

def extract_visa(text: str) -> dict:
    """Extract visa fields from OCR text.

    HONESTY NOTE: unlike a passport's MRZ, there is no single universal
    template for a visa -- layout varies by issuing country, visa category,
    and format (a physical sticker vs. an e-visa printout). This looks for
    commonly-printed labeled fields rather than assuming one fixed layout.
    A field coming back None means "not found on this document", not
    "invalid" -- only a field that WAS found and fails a check (e.g. an
    expired validity window) should count as a real signal.
    """
    upper = text.upper()
    result = {
        "visa_number": None,
        "visa_type": None,
        "entries": None,
        "duration_of_stay_days": None,
        "valid_from": None,
        "valid_until": None,
        "linked_passport_number": None,
    }

    # BUG FIX: two side-by-side labeled fields on a visa (e.g. "VISA NO."
    # and "VISA TYPE" in the same row) get read by OCR as "label label" on
    # one line, then "value value" on the next -- so a value never sits
    # immediately after its own label. Verified against real tesseract OCR
    # output while building a test dataset: the original version below
    # (direct regex requiring immediate adjacency) silently extracted
    # nothing for visa_number, entries, or linked_passport_number. Finding
    # every candidate token of the right shape and picking whichever is
    # closest to the label survives this regardless of the order OCR
    # produced them in.
    def _nearest_token(label_pattern: str, token_pattern: str) -> Optional[str]:
        lm = re.search(label_pattern, upper)
        candidates = [(m.group(0), m.start()) for m in re.finditer(token_pattern, upper)]
        if not lm or not candidates:
            return None
        return min(candidates, key=lambda c: abs(c[1] - lm.end()))[0]

    result["visa_number"] = _nearest_token(r'VISA\s*(?:NO\.?|NUMBER|NUM)\b', r'\b[A-Z]{1,3}\d{5,10}\b')

    for vt in VISA_TYPE_KEYWORDS:
        if vt in upper:
            result["visa_type"] = vt.title()
            break

    entry_words = [(w, m.start()) for w in ("MULTIPLE", "DOUBLE", "SINGLE")
                   for m in re.finditer(r'\b' + w + r'\b', upper)]
    entr_label = re.search(r'ENTR(?:Y|IES)\b', upper)
    if entry_words and entr_label:
        result["entries"] = min(entry_words, key=lambda w: abs(w[1] - entr_label.end()))[0].title()

    m = (re.search(r'DURATION\s*OF\s*STAY\s*[:\-]?\s*(\d{1,3})\s*DAYS', upper)
         or re.search(r'(\d{1,3})\s*DAYS', upper))
    if m:
        result["duration_of_stay_days"] = int(m.group(1))

    # Same column-reordering issue applies to the dates: find every date-like
    # value and its position, then assign each label whichever is closest,
    # instead of requiring the date to immediately follow the label.
    date_pat = r'\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4}'
    all_dates = [(m.group(0), m.start()) for m in re.finditer(date_pat, upper)]

    def _nearest_date(label_pattern: str) -> Optional[str]:
        lm = re.search(label_pattern, upper)
        if not lm or not all_dates:
            return None
        return min(all_dates, key=lambda d: abs(d[1] - lm.end()))[0]

    result["valid_from"] = _nearest_date(r'VALID\s*FROM')
    result["valid_until"] = _nearest_date(r'VALID\s*(?:UNTIL|UPTO|UP\s*TO|TILL)\b')

    # Same reordering issue applies to the passport number printed on the
    # visa -- use the same nearest-candidate technique as visa_number above.
    result["linked_passport_number"] = _nearest_token(r'PASSPORT\s*(?:NO\.?|NUMBER)\b', r'\b[A-Z]\d{6,8}\b')

    return result

def _parse_flexible_date(s: Optional[str]):
    """Tries common date separator/order variants seen across visa formats.
    Returns a datetime, or None if nothing recognisable was found."""
    if not s:
        return None
    s = s.strip()
    for fmt in ("%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%d/%m/%y", "%d-%m-%y",
                "%m/%d/%Y", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None

def validate_visa(visa_data: dict) -> Tuple[Optional[bool], str]:
    """Checks the visa's validity window against today's date -- this is
    the "Entry Validation" field the problem statement asks for: whether
    this visa is currently within the window it's actually valid for entry.

    Returns (is_valid, reason). is_valid is None specifically when there
    isn't enough information to make the call at all (no end date could be
    read) -- that is a "could not check" result, and is kept distinct from
    an actual "failed" result so the caller doesn't penalise a document for
    OCR simply missing a field.
    """
    valid_until = _parse_flexible_date(visa_data.get("valid_until"))
    valid_from = _parse_flexible_date(visa_data.get("valid_from"))

    if not valid_until:
        return None, "No visa validity end date could be read from this document"

    now = datetime.utcnow()
    if valid_from and now < valid_from:
        return False, f"Visa is not yet within its valid entry window (valid from {visa_data['valid_from']})"
    if now > valid_until:
        return False, f"Visa has expired (valid until {visa_data['valid_until']})"
    return True, f"Visa is within its valid entry window (until {visa_data['valid_until']})"

def extract_aadhaar(text: str) -> Optional[str]:
    # NOTE: OCR frequently breaks the three 4-digit groups across a line
    # wrap, inserting a newline or more than one space between them. The
    # original `\s?` only tolerated a single whitespace character, so a
    # genuine Aadhaar number could fail to match at all whenever OCR wrapped
    # it. `\s*` tolerates any run of whitespace (including none).
    m = re.search(r'\b(\d{4}\s*\d{4}\s*\d{4})\b', text)
    if not m:
        return None
    num = re.sub(r'\s+', '', m.group(1))
    # Validity is intentionally NOT checked here: this function's job is
    # extraction, not judgement. The caller checks verhoeff_validate(num)
    # separately so it can distinguish "no Aadhaar number found" (no
    # aadhaar-related score change) from "found but checksum invalid" (a
    # genuine fraud signal, now that the checksum itself is correct).
    return num if len(num) == 12 else None

def compare_faces_embedding(doc_face_bgr, selfie_face_bgr) -> Tuple[float, bool]:
    if FACE_RECOG_AVAILABLE:
        try:
            doc_rgb = cv2.cvtColor(doc_face_bgr, cv2.COLOR_BGR2RGB)
            selfie_rgb = cv2.cvtColor(selfie_face_bgr, cv2.COLOR_BGR2RGB)
            doc_enc = face_recognition.face_encodings(doc_rgb)
            selfie_enc = face_recognition.face_encodings(selfie_rgb)
            if not doc_enc or not selfie_enc: return 1.0, False
            dist = np.linalg.norm(doc_enc[0] - selfie_enc[0])
            return float(dist), float(dist) <= 0.60
        except Exception:
            pass
    try:
        s = compare_faces_hist(doc_face_bgr, selfie_face_bgr)
        dist = 1.0 - s
        return float(dist), dist <= 0.55
    except Exception:
        return 1.0, False

def compare_faces_hist(face_img1, face_img2) -> float:
    try:
        img1 = cv2.resize(face_img1, (200, 200))
        img2 = cv2.resize(face_img2, (200, 200))
        hsv1 = cv2.cvtColor(img1, cv2.COLOR_BGR2HSV)
        hsv2 = cv2.cvtColor(img2, cv2.COLOR_BGR2HSV)
        hist1 = cv2.calcHist([hsv1], [0,1], None, [50,60], [0,180,0,256])
        hist2 = cv2.calcHist([hsv2], [0,1], None, [50,60], [0,180,0,256])
        cv2.normalize(hist1, hist1)
        cv2.normalize(hist2, hist2)
        score = cv2.compareHist(hist1, hist2, cv2.HISTCMP_CORREL)
        return float((score + 1) / 2) if score is not None else 0.0
    except Exception:
        return 0.0

def check_photoshop_metadata(pil_img):
    try:
        exif_data = pil_img.getexif()
        if not exif_data: return False, "No EXIF data"
        for tag_id in exif_data:
            tag = ExifTags.TAGS.get(tag_id, tag_id)
            data = exif_data.get(tag_id)
            if isinstance(data, str) and ("Photoshop" in data or "GIMP" in data):
                return True, f"🚨 DIGITAL FORGERY FLAG: Software metadata found ({data})"
    except Exception:
        pass
    return False, "Clean Metadata"

def strict_indian_id_check(text):
    clean_text = text.upper().replace(" ", "").replace("\n", "")
    if re.search(r'(\d)\1{5}', clean_text): return "FAKE TEMPLATE (UNIVERSAL REPEATING DIGITS)", -100
    if "123456" in clean_text or "987654" in clean_text or "DEMO" in clean_text: return "FAKE TEMPLATE (SEQUENTIAL DUMMY DATA)", -100
    if "123456789012" in clean_text: return "INTERNET TEMPLATE (KNOWN DUMMY SEQUENCE)", -100
    if "GOVERNMENTOF" in clean_text and "INDIA" not in clean_text: return "FAKE TEMPLATE (MISSING TEXT)", -100

    pan = extract_pan(text)
    # 🔥 FIX 1: Fuzzy matching for PAN Cards
    if pan or "INCOMETAX" in clean_text or "GOVT.OFINDIA" in clean_text:
        return "PAN Card", 100

    # NEW: Visa detection, checked before the passport/MRZ check below. A
    # standalone e-visa or visa sticker won't contain "P<" MRZ text, but a
    # passport bio page could incidentally mention the word "visa" in fine
    # print -- requiring a concrete visa-specific signal (a parsed number,
    # a recognised visa category, or explicit "duration of stay"/"entries"
    # wording) rather than the bare word "visa" avoids misclassifying in
    # either direction.
    visa_fields = extract_visa(text)
    if (visa_fields.get("visa_number") or visa_fields.get("visa_type")
            or "DURATIONOFSTAY" in clean_text or "NUMBEROFENTRIES" in clean_text):
        if "0000000" in clean_text or "1234567" in clean_text:
            return "FAKE VISA (DUMMY DATA)", -100
        return "Visa", 90

    # 🔥 FIX 2: Better MRZ/Passport detection
    if "P<IND" in clean_text or "PASSPORT" in clean_text:
        if "0000000" in clean_text or "1234567" in clean_text:
            return "FAKE PASSPORT (DUMMY MRZ)", -100
        return "Indian Passport", 100
    elif "P<" in clean_text:
        return "Foreign Passport", 50

    # 1. Driving License Check (PRIORITY: MUST RUN BEFORE GENERIC AADHAAR KEYWORDS)
    # Driving licences are state-issued ("GOVERNMENT OF [STATE]") and always contain
    # DOB and Sex/Gender (MALE/FEMALE). If checked after Aadhaar, generic keywords like
    # "DOB:", "MALE", or "GOVERNMENTOF" hijack the document and misclassify it as Aadhaar.
    dl_number = extract_driving_license(text)
    dl_keywords = [
        "DRIVINGLICENCE", "DRIVINGLICENSE", "TRANSPORTDEPARTMENT",
        "MOTORVEHICLE", "MOTORVEHICLES", "AUTHORISATIONTODRIVE",
        "AUTHORIZATIONTODRIVE", "INDIANUNIONDRIVINGLICENCE", "UNIONOFINDIA",
        "FORM7", "DLNO", "D.L.NO", "BADGENO", "LMV", "MCWG"
    ]
    if dl_number or any(kw in clean_text for kw in dl_keywords):
        if any(dummy in clean_text for dummy in ["000000000000", "111122223333"]):
            return "FAKE DRIVING LICENSE (DUMMY DATA)", -100
        return "Driving License", 90

    # 2. Aadhaar Card Check
    # Only match if genuine Aadhaar-specific signals exist:
    # An extracted 12-digit Aadhaar number, or explicit keywords ("AADHAAR", "UIDAI", "VID:").
    # Generic tokens like "DOB:", "MALE", "FEMALE", or bare "GOVERNMENT OF" are NOT Aadhaar-specific
    # and MUST NOT trigger Aadhaar on their own.
    aadhaar_num = extract_aadhaar(text)
    explicit_aadhaar_keywords = [
        "AADHAAR", "AADHAR", "UIDAI", "UNIQUEIDENTIFICATION",
        "MERAAADHAAR", "ENROLMENTNO", "ENROLLMENTNO", "VID:"
    ]
    has_aadhaar_kw = any(keyword in clean_text for keyword in explicit_aadhaar_keywords)
    has_gov_india = ("GOVERNMENTOFINDIA" in clean_text or "GOVTOFINDIA" in clean_text)

    if aadhaar_num or has_aadhaar_kw or (has_gov_india and ("YEAROFBIRTH" in clean_text or "DOB" in clean_text)):
        if any(dummy in clean_text for dummy in ["000000000000", "111122223333", "123412341234"]):
            return "FAKE AADHAAR (TEMPLATE)", -100
        if "GOVERNMENTOF" in clean_text and "INDIA" not in clean_text:
            return "FAKE TEMPLATE (MISSING TEXT)", -100
        return "Aadhaar Card", 90

    return "Unknown/Invalid", 0

def is_too_perfect(img_gray):
    # CALIBRATION FIX: threshold was 50. Laplacian variance measures overall
    # sharpness/noise -- a genuinely well-lit, in-focus phone photo of a real
    # document can easily land under 50, especially on flat/laminate areas,
    # and this check has no way to distinguish that from an actual
    # over-smoothed digital forgery. Lowering to 20 keeps it catching the
    # extreme, unambiguous cases (a flat, textureless scan/render) without
    # penalizing an ordinary good-quality photo.
    variance = cv2.Laplacian(img_gray, cv2.CV_64F).var()
    if variance < 20: return True, variance
    return False, variance

def detect_unwanted_icons(img_cv2):
    height, width = img_cv2.shape[:2]
    total_area = height * width
    bottom_left = img_cv2[int(height*0.65):height, 0:int(width*0.35)]
    gray_corner = cv2.cvtColor(bottom_left, cv2.COLOR_BGR2GRAY)
    blurred = cv2.GaussianBlur(gray_corner, (5, 5), 0)
    edges = cv2.Canny(blurred, 40, 150)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (5, 5))
    closed_edges = cv2.morphologyEx(edges, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(closed_edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for cnt in contours:
        area = cv2.contourArea(cnt)
        if (total_area * 0.001) < area < (total_area * 0.05):
            x, y, w, h = cv2.boundingRect(cnt)
            aspect_ratio = float(w) / h
            if 0.8 <= aspect_ratio <= 1.2:
                return True, "Artificial UI Icon Detected"
    return False, "Clean Canvas"

def scan_qr_code(img_cv2):
    detector = cv2.QRCodeDetector()
    data, bbox, _ = detector.detectAndDecode(img_cv2)
    if bbox is not None:
        return True, bool(data), data if data else ""
    return False, False, ""

def run_smart_ocr(pil_img, img_cv2):
    h, w = img_cv2.shape[:2]
    if max(h, w) < 1600:
        scale = 1600 / max(h, w)
        img_cv2 = cv2.resize(img_cv2, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        pil_img = pil_img.resize((max(1, int(pil_img.width * scale)), max(1, int(pil_img.height * scale))), Image.LANCZOS)

    text1 = pytesseract.image_to_string(pil_img)
    gray = cv2.cvtColor(img_cv2, cv2.COLOR_BGR2GRAY)
    gray = cv2.convertScaleAbs(gray, alpha=1.5, beta=0)
    denoised = cv2.fastNlMeansDenoising(gray, h=15)
    thresh = cv2.adaptiveThreshold(denoised, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 10)
    text2 = pytesseract.image_to_string(thresh)
    return text1 + "\n" + text2

# -------------------------
# Main endpoint (God Mode Scoring)
# -------------------------
@app.post("/api/upload")
async def screen_document(
    file: UploadFile = File(...),
    selfie: Optional[UploadFile] = File(None),
    uidai_pubkey: Optional[UploadFile] = File(None),
    # NEW: an optional second document for cross-referencing -- e.g. upload
    # a visa as `file` and its associated passport as `linked_document` (or
    # vice versa). This does NOT require a database: it's a same-request
    # comparison of two documents the officer is looking at together, not
    # a lookup against stored records.
    linked_document: Optional[UploadFile] = File(None),
):
    start_time = time.perf_counter()  # NEW: for analytics processing-time tracking
    contents = await file.read()
    selfie_contents = await selfie.read() if selfie is not None else None
    uidai_pubkey_bytes = await uidai_pubkey.read() if uidai_pubkey is not None else None
    linked_contents = await linked_document.read() if linked_document is not None else None

    # NEW: cybersecurity checks -- reject disallowed file types/oversized
    # uploads before any processing, and fingerprint the primary document.
    try:
        validate_image_upload(file.content_type, contents)
        if selfie_contents is not None:
            validate_image_upload(selfie.content_type, selfie_contents)
        if linked_contents is not None:
            validate_image_upload(linked_document.content_type, linked_contents)
        document_hash = sha256_bytes(contents)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        pil_img = Image.open(io.BytesIO(contents)).convert("RGB")
        nparr = np.frombuffer(contents, np.uint8)
        img_cv2 = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

        gray = cv2.cvtColor(img_cv2, cv2.COLOR_BGR2GRAY)
        enhanced_gray_for_face = cv2.equalizeHist(gray)

        # BUG FIX: face detection used to run inline with everything else,
        # under one single try/except for the whole request. That meant any
        # crash here (a broken OpenCV install missing CascadeClassifier, a
        # missing haarcascade file, etc.) took the ENTIRE screening down with
        # it -- a perfectly genuine document's OCR, checksum, and tampering
        # checks never even ran, and the outer error handler returned
        # risk_score: 100, making a real document look 100% fake for a
        # reason that has nothing to do with the document itself. Isolating
        # it here means a face-detection engine failure degrades to "no face
        # detected" (a small, honest +10 penalty a few lines below) instead
        # of crashing the whole result.
        face_cascade = None
        try:
            face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
            # 🔥 FIX 4: More aggressive face detection (minNeighbors lowered to 2)
            faces = face_cascade.detectMultiScale(enhanced_gray_for_face, scaleFactor=1.05, minNeighbors=2, minSize=(20, 20))
            face_detected = len(faces) > 0
        except Exception as face_err:
            print(f"[WARN] Face detection engine unavailable: {face_err}")
            faces = []
            face_detected = False

        too_perfect, noise_variance = is_too_perfect(gray)
        has_icon, icon_msg = detect_unwanted_icons(img_cv2)
        qr_present, qr_readable, qr_data = scan_qr_code(img_cv2)
        is_photoshopped, meta_msg = check_photoshop_metadata(pil_img)

        extracted_text = run_smart_ocr(pil_img, img_cv2)
        doc_type_guess, doc_score = strict_indian_id_check(extracted_text)
        pan = extract_pan(extracted_text)
        aadhaar = extract_aadhaar(extracted_text)
        driving_license = extract_driving_license(extracted_text)
        visa_fields = extract_visa(extracted_text) if doc_type_guess == "Visa" else None
        mrz_parsed, mrz_msg = parse_mrz_from_text(extracted_text)
        qr_parsed = parse_qr_payload(qr_data) if qr_present else {"raw": "", "aadhaar": None, "pan": None, "fields": {}, "xml": None, "signature_verified": None, "signature_reason": None}

        if qr_parsed.get("xml"):
            verified, reason = verify_uidai_signature(qr_parsed["xml"], uidai_pubkey_bytes)
            qr_parsed["signature_verified"] = verified
            qr_parsed["signature_reason"] = reason

        mrz_expired = None
        if mrz_parsed and isinstance(mrz_parsed, dict) and mrz_parsed.get("expiry"):
            try:
                exp_dt = datetime.strptime(mrz_parsed["expiry"], "%y%m%d")
                mrz_expired = exp_dt < datetime.utcnow()
            except Exception:
                mrz_expired = None

        matches = []
        mismatches = []
        if aadhaar and qr_parsed.get("aadhaar"):
            if re.sub(r'\s+', '', aadhaar) == re.sub(r'\s+', '', qr_parsed["aadhaar"]): matches.append("Aadhaar OCR↔QR match")
            else: mismatches.append("Aadhaar OCR↔QR mismatch")
                
        if pan and qr_parsed.get("pan"):
            if pan == qr_parsed["pan"]: matches.append("PAN OCR↔QR match")
            else: mismatches.append("PAN OCR↔QR mismatch")
                
        if mrz_parsed:
            surname = (mrz_parsed.get('surname') or '').upper().strip()
            if surname and len(surname) >= 2:
                # BUG FIX: this used to grab the FIRST match of "two
                # consecutive capitalized words" ANYWHERE in the OCR text
                # and compare THAT to the MRZ surname. On virtually any
                # real passport, the very first such match is the country
                # header ("REPUBLIC OF ..."), not the bearer's name -- so
                # this was producing a false "name mismatch" on genuine
                # documents essentially always, not just occasionally.
                # Searching the whole printed (non-MRZ) text for the MRZ's
                # already-known surname sidesteps the ordering problem
                # entirely -- it doesn't matter what order OCR produced the
                # tokens in, only whether the name is present somewhere in
                # the human-readable portion of the document.
                non_mrz_lines = [
                    line for line in extracted_text.upper().split('\n')
                    if not line.strip().startswith('P<')
                    and not re.match(r'^[A-Z0-9<]{20,}$', line.strip())
                ]
                non_mrz_text = '\n'.join(non_mrz_lines)
                if re.search(r'\b' + re.escape(surname) + r'\b', non_mrz_text):
                    matches.append("MRZ surname in OCR")
                else:
                    mismatches.append("MRZ↔OCR name mismatch")

        face_match_score = None
        face_match_pass = None
        
        if selfie_contents and face_detected:
            try:
                selfie_img = cv2.imdecode(np.frombuffer(selfie_contents, np.uint8), cv2.IMREAD_COLOR)
                selfie_gray = cv2.cvtColor(selfie_img, cv2.COLOR_BGR2GRAY)
                selfie_faces = face_cascade.detectMultiScale(selfie_gray, scaleFactor=1.1, minNeighbors=2, minSize=(20, 20))
                
                if len(selfie_faces) > 0 and len(faces) > 0:
                    faces = sorted(faces, key=lambda f: f[2] * f[3], reverse=True)
                    selfie_faces = sorted(selfie_faces, key=lambda f: f[2] * f[3], reverse=True)
                    
                    x,y,w,h = faces[0]
                    doc_face = img_cv2[y:y+h, x:x+w]
                    sx,sy,sw,sh = selfie_faces[0]
                    selfie_face = selfie_img[sy:sy+sh, sx:sx+sw]
                    
                    dist, passed = compare_faces_embedding(doc_face, selfie_face)
                    face_match_score = dist
                    face_match_pass = passed
                else:
                    face_match_pass = False
            except Exception:
                face_match_pass = False

        # 🔥 FIX 5: BASE SCORE 0 & SOFTER PENALTIES
        score = 0 
        reasons = []

        if doc_score == -100:
            score += 80
            reasons.append("🚨 Detected known fake template / dummy data")
            
        if has_icon:
            # CALIBRATION FIX: was +20. This check looks for a roughly-square
            # shape in the bottom-left corner of the image -- but a real ID's
            # photo box, emblem, or security seal is also a roughly-square
            # shape sitting in that same area. It's too fragile a signal to
            # weight heavily; +8 keeps it contributing without letting one
            # coincidental shape match single-handedly convict a genuine
            # document.
            score += 8
            reasons.append(icon_msg)
            
        if is_photoshopped:
            score += 10
            reasons.append(meta_msg)
            
        if too_perfect:
            score += 5
            reasons.append(f"Minor texture anomaly (variance {noise_variance:.1f})")
            
        if not face_detected:
            score += 10
            reasons.append("No face detected (Check lighting/glare)")

        # Positive Rewards
        if doc_score == 100: score -= 10
        elif doc_score == 90: score -= 5

        if doc_type_guess == "Aadhaar Card":
            if aadhaar and len(aadhaar) == 12 and verhoeff_validate(aadhaar):
                reasons.append("✅ Aadhaar format/Verhoeff valid")
                score -= 20
            elif aadhaar:
                reasons.append("🚨 Aadhaar found but checksum invalid")
                score += 40
        elif aadhaar and len(aadhaar) == 12 and verhoeff_validate(aadhaar):
            reasons.append("✅ Aadhaar format/Verhoeff valid")
            score -= 10

        if driving_license:
            dl_valid, dl_reason = validate_driving_license(driving_license)
            if dl_valid:
                reasons.append(f"✅ {dl_reason}")
                # Smaller adjustment than Aadhaar/MRZ: this is a format
                # plausibility check, not a cryptographic checksum, so it
                # earns a smaller vote of confidence rather than being
                # treated as equally strong evidence.
                score -= 10
            else:
                reasons.append(f"🚨 Driving licence check failed: {dl_reason}")
                score += 30

        if visa_fields:
            visa_valid, visa_reason = validate_visa(visa_fields)
            if visa_valid is True:
                reasons.append(f"✅ {visa_reason}")
                score -= 15
            elif visa_valid is False:
                reasons.append(f"🚨 {visa_reason}")
                score += 40  # an expired/not-yet-valid visa is a hard, direct problem
            else:
                # Could not determine either way (e.g. OCR missed the date)
                # -- reported for transparency, but deliberately not scored
                # as either a pass or a fail.
                reasons.append(f"ℹ️ {visa_reason}")

            # Cross-check against a linked passport, if one was uploaded
            # alongside this visa. This is the passport<->visa connection
            # check -- done here as a same-request comparison, not a
            # database lookup, since both documents are already in hand.
            if linked_contents and visa_fields.get("linked_passport_number"):
                try:
                    linked_pil = Image.open(io.BytesIO(linked_contents)).convert("RGB")
                    linked_cv2 = cv2.imdecode(np.frombuffer(linked_contents, np.uint8), cv2.IMREAD_COLOR)
                    linked_text = run_smart_ocr(linked_pil, linked_cv2)
                    linked_mrz, _ = parse_mrz_from_text(linked_text)
                    if linked_mrz and linked_mrz.get("passport_number"):
                        if linked_mrz["passport_number"] == visa_fields["linked_passport_number"]:
                            matches.append("Visa↔Passport number match")
                            reasons.append("✅ Visa's linked passport number matches the uploaded passport")
                            score -= 15
                        else:
                            mismatches.append("Visa↔Passport number mismatch")
                            reasons.append("🚨 Visa's linked passport number does NOT match the uploaded passport")
                            score += 40
                    else:
                        reasons.append("ℹ️ Linked document was provided but no passport number could be read from it to cross-check")
                except Exception as link_err:
                    print(f"[WARN] Linked document cross-check failed: {link_err}")

        # Database cross-verification (PostgreSQL integration)
        db_verification = {"visa": None, "passport": None}
        if DB_AVAILABLE and database is not None:
            # Check visa against database if visa document or visa number present
            if visa_fields and visa_fields.get("visa_number"):
                v_num = visa_fields["visa_number"]
                v_linked_ppt = visa_fields.get("linked_passport_number")
                try:
                    db_v_res = database.verify_visa_in_db(v_num, v_linked_ppt)
                    # Convert date objects to ISO string for clean JSON serialization
                    if db_v_res.get("details"):
                        for k, v in db_v_res["details"].items():
                            if hasattr(v, "isoformat"):
                                db_v_res["details"][k] = v.isoformat()
                    db_verification["visa"] = db_v_res

                    if db_v_res.get("checked") and db_v_res.get("found"):
                        v_status = db_v_res.get("status")
                        if v_status == "VERIFIED_MATCH":
                            matches.append(f"DB Visa Verified ({v_num})")
                            reasons.append(f"✅ Database: {db_v_res['message']}")
                            score += db_v_res.get("risk_adjustment", -20)
                        elif v_status in ("PASSPORT_MISMATCH", "UNLINKED_OR_SUSPECT"):
                            mismatches.append(f"DB Visa Mismatch ({v_num})")
                            reasons.append(f"🚨 Database: {db_v_res['message']}")
                            score += db_v_res.get("risk_adjustment", 50)
                        elif v_status == "EXPIRED":
                            mismatches.append(f"DB Visa Expired ({v_num})")
                            reasons.append(f"🚨 Database: {db_v_res['message']}")
                            score += db_v_res.get("risk_adjustment", 40)
                    elif db_v_res.get("checked") and not db_v_res.get("found"):
                        reasons.append(f"ℹ️ Database: {db_v_res['message']}")
                except Exception as db_v_err:
                    print(f"[WARN] Database visa verification error: {db_v_err}")

            # Check passport against database if MRZ or passport document present
            passport_id_to_check = None
            holder_name = None
            if mrz_parsed and mrz_parsed.get("passport_number"):
                passport_id_to_check = mrz_parsed["passport_number"]
                holder_name = f"{mrz_parsed.get('given_names', '')} {mrz_parsed.get('surname', '')}".strip()
            elif doc_type_guess == "Passport":
                m_p = re.search(r'\b([A-Z][0-9]{7,8})\b', extracted_text.upper())
                if m_p:
                    passport_id_to_check = m_p.group(1)

            if passport_id_to_check:
                try:
                    db_p_res = database.verify_passport_in_db(passport_id_to_check, extracted_name=holder_name)
                    if db_p_res.get("details"):
                        def _clean_dates(val):
                            if isinstance(val, dict):
                                return {k: _clean_dates(v) for k, v in val.items()}
                            elif isinstance(val, list):
                                return [_clean_dates(x) for x in val]
                            elif hasattr(val, "isoformat"):
                                return val.isoformat()
                            return val
                        db_p_res["details"] = _clean_dates(db_p_res["details"])
                    db_verification["passport"] = db_p_res

                    if db_p_res.get("checked") and db_p_res.get("found"):
                        p_status = db_p_res.get("status")
                        if p_status == "VERIFIED_MATCH_WITH_ACTIVE_VISA":
                            matches.append(f"DB Passport & Visa Verified ({passport_id_to_check})")
                            reasons.append(f"✅ Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", -30)
                        elif p_status == "VERIFIED_MATCH":
                            matches.append(f"DB Passport Registered ({passport_id_to_check})")
                            reasons.append(f"✅ Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", -20)
                        elif p_status == "VISA_PASSPORT_MISMATCH":
                            mismatches.append(f"DB Visa-Passport Mismatch ({passport_id_to_check})")
                            reasons.append(f"🚨 Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", 45)
                        elif p_status == "VISA_EXPIRED":
                            mismatches.append(f"DB Associated Visa Expired ({passport_id_to_check})")
                            reasons.append(f"🚨 Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", 25)
                        elif p_status == "NAME_MISMATCH":
                            mismatches.append(f"DB Passport Name Mismatch ({passport_id_to_check})")
                            reasons.append(f"🚨 Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", 35)
                        elif p_status == "EXPIRED":
                            mismatches.append(f"DB Passport Expired ({passport_id_to_check})")
                            reasons.append(f"🚨 Database: {db_p_res['message']}")
                            score += db_p_res.get("risk_adjustment", 40)
                    elif db_p_res.get("checked") and not db_p_res.get("found"):
                        reasons.append(f"ℹ️ Database: {db_p_res['message']}")
                except Exception as db_p_err:
                    print(f"[WARN] Database passport verification error: {db_p_err}")

        if mrz_parsed:
            if mrz_parsed.get("valid_checks"):
                reasons.append("✅ MRZ checksums valid")
                score -= 30
                if mrz_expired:
                    reasons.append("🚨 MRZ indicates document expired")
                    score += 40
            else:
                reasons.append("🚨 MRZ checksum invalid")
                score += 50
        if qr_parsed.get("xml"):
            if qr_parsed.get("signature_verified") is True:
                reasons.append("✅ UIDAI QR signature verified")
                score -= 40
            elif qr_parsed.get("signature_verified") is False:
                reasons.append(f"🚨 UIDAI QR signature failed: {qr_parsed.get('signature_reason')}")
                score += 50

        if matches:
            reasons.append("✅ Cross-match: " + "; ".join(matches))
            score -= min(30, len(matches) * 15)
        if mismatches:
            reasons.append("🚨 Mismatch: " + "; ".join(mismatches))
            score += min(50, len(mismatches) * 25)

        if face_match_score is not None:
            reasons.append(f"Face similarity metric: {face_match_score:.2f} (pass={face_match_pass})")
            if face_match_pass:
                reasons.append("✅ Biometric identity confirmed")
                score -= 30
            else:
                reasons.append("🚨 Biometric identity failed")
                score += 40

        # BUG FIX: without this, a confirmed-invalid MRZ checksum (+50) could
        # be fully cancelled out by an unrelated positive signal elsewhere
        # (e.g. a database match on the passport number, -20, plus a
        # cross-match bonus) -- verified this actually happened: a passport
        # with a deliberately corrupted checksum still scored 0 (Low risk).
        # A bad checksum is direct, hard evidence of alteration (this is
        # literally "modified date of birth" from the problem statement's
        # own challenge list) and should never be diluted away to "looks
        # fine" by other signals, however trustworthy those other signals
        # are individually.
        if mrz_parsed and mrz_parsed.get("valid_checks") is False:
            score = max(score, 45)

        score = int(max(0, min(100, score)))
        risk_level = "High" if score >= 70 else "Medium" if score >= 35 else "Low"

        extracted = {
            "raw_text": extracted_text,
            "pan": pan,
            "aadhaar": aadhaar,
            "driving_license": driving_license,
            "visa": visa_fields,
            "mrz": mrz_parsed,
            "qr": qr_parsed.get("fields", {}) if qr_parsed else {},
            "qr_raw": qr_parsed.get("raw"),
            "qr_signature_verified": qr_parsed.get("signature_verified"),
            "qr_signature_reason": qr_parsed.get("signature_reason"),
            "database_verification": db_verification,
        }

        # NEW: record this screening for the /api/analytics dashboard.
        # Uses the actual computed doc_type_guess/risk_level from this
        # request -- not hardcoded -- so it stays accurate for every
        # document type (Aadhaar, PAN, DL, Passport, Visa alike), not just
        # a visa+passport pair.
        analytics_records.append({
            "timestamp": datetime.utcnow().isoformat(),
            "processing_time": round(time.perf_counter() - start_time, 3),
            "risk_level": risk_level,
            "document_type": doc_type_guess,
        })

        # NEW: tamper-evident audit log entry (hash-linked to the previous
        # entry -- if any past entry is altered afterwards, verify_chain()
        # in audit_log.py will detect the break) and an optional bridge to
        # a real Fabric network if one is ever actually deployed.
        verification_id = "VER-" + datetime.utcnow().strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(4).upper()
        blockchain_status = "VERIFIED" if risk_level == "Low" else "REVIEW" if risk_level == "Medium" else "SUSPICIOUS"
        audit_result = append_event({
            "verification_id": verification_id,
            "document_hash": document_hash,
            "document_type": doc_type_guess,
            "risk_level": risk_level,
            "risk_score": score,
        })
        fabric_result = _fabric_publish(verification_id, document_hash, blockchain_status)

        return {
            "status": "success",
            "verification_id": verification_id,
            "document_hash": document_hash,
            "filename": file.filename,
            "document_type_guess": doc_type_guess,
            "extracted": extracted,
            "face_detected": face_detected,
            "matches": matches,
            "mismatches": mismatches,
            "reasons": reasons,
            "risk_score": score,
            "risk_level": risk_level,
            # BUG FIX: these signals were computed above but never sent to the
            # client, forcing the frontend to regex-parse them back out of the
            # free-text `reasons` sentences. That's exactly how one of the
            # frontend bugs happened (its keyword filter didn't match this
            # backend's actual wording, so a real anomaly silently never
            # displayed). Sending the real values directly removes that whole
            # class of bug.
            "is_photoshopped": is_photoshopped,
            "too_perfect": too_perfect,
            "has_icon": has_icon,
            "face_match_score": face_match_score,
            "face_match_pass": face_match_pass,
            "security": {
                "sha256": document_hash,
                "audit_log": audit_result,
            },
            "blockchain": fabric_result,
        }

    except Exception as e:
        # SECURITY IMPROVEMENT: don't leak raw internal exception text to
        # the client (could reveal file paths, library internals, etc.) --
        # log it server-side instead, where it's still fully available for
        # debugging.
        print(f"[ERROR] Screening request failed: {type(e).__name__}: {e}")
        return {"status": "error", "message": "Document screening failed safely. Check server logs for details.", "risk_score": 100, "risk_level": "High"}


# -------------------------
# Database Management Endpoints
# -------------------------
@app.get("/api/db/status")
async def get_database_status():
    """Returns PostgreSQL connection health, tables, and record statistics."""
    if not DB_AVAILABLE or database is None:
        return {"connected": False, "error": "Database module is not available"}
    return database.check_db_status()


@app.post("/api/db/init")
async def initialize_database():
    """Creates database tables and loads initial seed specimens into PostgreSQL."""
    if not DB_AVAILABLE or database is None:
        return {"status": "error", "message": "Database module is not available"}
    return database.init_db()


@app.get("/api/db/passports/{passport_id}")
async def get_passport_record(passport_id: str):
    """Retrieve canonical passport record from PostgreSQL."""
    if not DB_AVAILABLE or database is None:
        return {"error": "Database module is not available"}
    rec = database.get_passport(passport_id)
    if not rec:
        return {"found": False, "message": f"Passport '{passport_id}' not found in registry"}
    for k, v in rec.items():
        if hasattr(v, "isoformat"):
            rec[k] = v.isoformat()
    return {"found": True, "passport": rec}


@app.get("/api/db/visas/{visa_number}")
async def get_visa_record(visa_number: str):
    """Retrieve visa record with linked passport details from PostgreSQL."""
    if not DB_AVAILABLE or database is None:
        return {"error": "Database module is not available"}
    rec = database.get_visa(visa_number)
    if not rec:
        return {"found": False, "message": f"Visa '{visa_number}' not found in registry"}
    for k, v in rec.items():
        if hasattr(v, "isoformat"):
            rec[k] = v.isoformat()
    return {"found": True, "visa": rec}


@app.post("/api/db/verify-visa")
async def verify_visa_direct(payload: dict):
    """Direct verification of a visa number and optional printed passport number."""
    if not DB_AVAILABLE or database is None:
        return {"error": "Database module is not available"}
    visa_num = payload.get("visa_number", "")
    printed_passport = payload.get("printed_passport_number")
    res = database.verify_visa_in_db(visa_num, printed_passport)
    if res.get("details"):
        for k, v in res["details"].items():
            if hasattr(v, "isoformat"):
                res["details"][k] = v.isoformat()
    return res


# NEW: analytics dashboard endpoint, mirroring the teammate's addition but
# reading from this backend's actual real fields (doc_type_guess/risk_level)
# rather than a hardcoded document type, so it stays accurate for every
# document type this backend supports.
@app.get("/api/analytics")
async def get_analytics():
    now = datetime.utcnow()
    today_str = now.strftime("%Y-%m-%d")
    today_records = [r for r in analytics_records if r["timestamp"][:10] == today_str]
    total_today = len(today_records)

    average_time = (
        sum(r["processing_time"] for r in today_records) / total_today
        if total_today else 0
    )

    verified = sum(1 for r in today_records if r["risk_level"] == "Low")
    review = sum(1 for r in today_records if r["risk_level"] == "Medium")
    high_risk = sum(1 for r in today_records if r["risk_level"] == "High")
    review_rate = ((review + high_risk) / total_today * 100) if total_today else 0

    # Hourly volume for today
    volume = []
    for hour in range(24):
        count = sum(
            1 for r in today_records
            if datetime.fromisoformat(r["timestamp"]).hour == hour
        )
        volume.append({"time": f"{hour:02d}:00", "docs": count})

    # Last 7 days outcomes
    outcomes = []
    for offset in range(6, -1, -1):
        target = now.date() - timedelta(days=offset)
        day_records = [r for r in analytics_records if r["timestamp"][:10] == target.isoformat()]
        outcomes.append({
            "day": target.strftime("%a"),
            "verified": sum(1 for r in day_records if r["risk_level"] == "Low"),
            "review": sum(1 for r in day_records if r["risk_level"] == "Medium"),
            "rejected": sum(1 for r in day_records if r["risk_level"] == "High"),
        })

    return {
        "status": "success",
        "average_screening_time": round(average_time, 2),
        "documents_today": total_today,
        "review_rate": round(review_rate, 1),
        "volume": volume,
        "outcomes": outcomes,
    }
