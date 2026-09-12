import os
import cv2
import numpy as np
import re
import time

from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware

import pytesseract
import shutil
from PIL import Image, ExifTags
import io

from datetime import datetime, timedelta
import xml.etree.ElementTree as ET
from typing import Tuple, Optional


# ============================================================
# TESSERACT CONFIGURATION
# ============================================================

_tess_path = shutil.which("tesseract")

if _tess_path:
    pytesseract.pytesseract.tesseract_cmd = _tess_path
elif os.name != "nt" and os.path.exists("/usr/bin/tesseract"):
    pytesseract.pytesseract.tesseract_cmd = "/usr/bin/tesseract"


# ============================================================
# OPTIONAL LIBRARIES
# ============================================================

try:
    from mrz.parser import MRZParser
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
except Exception:
    FACE_RECOG_AVAILABLE = False


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI()
@app.get("/")
def root():
    return {
        "status": "success",
        "message": "AI SHIELD Backend is running",
        "docs": "/docs",
        "analytics": "/api/analytics"
    }


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# LIVE ANALYTICS STORAGE
# ============================================================

# Stores screening statistics while the backend is running.
# No document images or OCR text are stored here.
analytics_records = []


# ============================================================
# TEXT NORMALIZATION
# ============================================================

def normalize_text(s: str) -> str:
    if not s:
        return ""

    return re.sub(
        r'\s+',
        ' ',
        s.strip().upper()
    )


# ============================================================
# VERHOEFF TABLES
# ============================================================

_verhoeff_d = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,2,3,4,0,6,7,8,9,5],
    [2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],
    [4,0,1,2,3,9,5,6,7,8],
    [5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],
    [7,6,5,9,8,2,1,0,4,3],
    [8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0],
]


_verhoeff_p = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,5,7,6,2,8,3,0,9,4],
    [5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],
    [9,4,5,3,1,2,6,8,7,0],
    [4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],
    [7,0,4,6,9,1,3,2,5,8],
]


def verhoeff_validate(numstr: str) -> bool:
    try:
        c = 0

        for i, ch in enumerate(reversed(numstr)):
            c = _verhoeff_d[c][
                _verhoeff_p[i % 8][int(ch)]
            ]

        return c == 0

    except Exception:
        return False


# ============================================================
# MRZ
# ============================================================

_mrz_weights = [7, 3, 1]

_trans = {
    chr(i): i - 55
    for i in range(65, 91)
}

for d in range(10):
    _trans[str(d)] = d

_trans['<'] = 0


def mrz_check_digit(s: str) -> int:

    total = 0

    for i, ch in enumerate(s):
        v = _trans.get(ch, 0)
        w = _mrz_weights[i % 3]

        total += v * w

    return total % 10


def parse_mrz_from_text(
    text: str
) -> Tuple[Optional[dict], str]:

    if MRZ_LIB_AVAILABLE:

        try:

            lines = [
                ln.strip()
                for ln in text.splitlines()
                if ln.strip()
            ]

            for i in range(len(lines) - 1):

                if (
                    'P<' in lines[i]
                    or lines[i].startswith('P<')
                ):

                    block = (
                        lines[i]
                        + "\n"
                        + lines[i + 1]
                    )

                    parsed = MRZParser(block).parse()

                    if parsed:
                        return (
                            parsed.to_dict(),
                            "MRZ parsed via mrz lib"
                        )

        except Exception:
            pass


    lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip()
    ]


    for i in range(len(lines) - 1):

        if (
            lines[i].startswith('P<')
            or 'P<' in lines[i]
        ):

            l1 = (
                lines[i] + '<' * 44
            )[:44]

            l2 = (
                lines[i + 1] + '<' * 44
            )[:44]

            try:

                passport_number = l2[0:9]

                passport_check = (
                    int(l2[9])
                    if l2[9].isdigit()
                    else None
                )

                birth_date = l2[13:19]

                birth_check = (
                    int(l2[19])
                    if l2[19].isdigit()
                    else None
                )

                expiry = l2[21:27]

                expiry_check = (
                    int(l2[27])
                    if l2[27].isdigit()
                    else None
                )


                pn_cd = mrz_check_digit(
                    passport_number
                )

                bd_cd = mrz_check_digit(
                    birth_date
                )

                ex_cd = mrz_check_digit(
                    expiry
                )


                valid = (
                    passport_check == pn_cd
                    and birth_check == bd_cd
                    and expiry_check == ex_cd
                )


                reasons = (
                    []
                    if valid
                    else ["MRZ digit check failed"]
                )


                name_field = l1[5:44]

                names = name_field.split('<<')

                surname = (
                    names[0]
                    .replace('<', ' ')
                    .strip()
                )

                given = (
                    names[1]
                    .replace('<', ' ')
                    .strip()
                    if len(names) > 1
                    else ''
                )


                parsed = {
                    "passport_number":
                        passport_number.replace('<', ''),

                    "surname":
                        normalize_text(surname),

                    "given_names":
                        normalize_text(given),

                    "birth_date":
                        birth_date,

                    "expiry":
                        expiry,

                    "valid_checks":
                        valid,

                    "reasons":
                        reasons
                }


                return (
                    parsed,
                    "MRZ parsed (heuristic)"
                )

            except Exception:
                continue


    return None, "No MRZ found"


# ============================================================
# QR CODE
# ============================================================

def parse_qr_payload(data: str) -> dict:

    out = {
        "raw": data,
        "aadhaar": None,
        "pan": None,
        "fields": {},
        "xml": None,
        "signature_verified": None,
        "signature_reason": None
    }

    if not data:
        return out


    try:

        root = ET.fromstring(data)

        out["xml"] = data

        attrs = root.attrib

        if attrs:

            out["fields"] = {
                k.upper(): v
                for k, v in attrs.items()
            }


            for v in attrs.values():

                m = re.search(
                    r'\d{12}',
                    v
                )

                if m:
                    out["aadhaar"] = m.group(0)


        return out


    except ET.ParseError:
        pass


    kvs = dict(
        re.findall(
            r'([A-Za-z0-9_]+)\s*=\s*([^;,\n]+)',
            data
        )
    )


    if kvs:

        out["fields"] = {
            k.upper(): v
            for k, v in kvs.items()
        }


        for v in kvs.values():

            m = re.search(
                r'\d{12}',
                v
            )

            if m:
                out["aadhaar"] = m.group(0)


            m2 = re.search(
                r'[A-Z]{5}\d{4}[A-Z]',
                v
            )

            if m2:
                out["pan"] = m2.group(0)


        return out


    m_a = re.search(
        r'\b(\d{12})\b',
        data
    )

    if m_a:
        out["aadhaar"] = m_a.group(1)


    m_p = re.search(
        r'\b([A-Z]{5}\d{4}[A-Z])\b',
        data
    )

    if m_p:
        out["pan"] = m_p.group(1)


    return out


# ============================================================
# UIDAI SIGNATURE
# ============================================================

def verify_uidai_signature(
    xml_string: str,
    pubkey_pem_bytes: Optional[bytes] = None
) -> Tuple[bool, str]:

    if not XMLSEC_AVAILABLE:
        return False, "xmlsec not available"


    if not pubkey_pem_bytes:
        return False, "No UIDAI public key provided."


    try:

        root = LET.fromstring(
            xml_string.encode('utf-8')
        )

        signature_node = xmlsec.tree.find_node(
            root,
            xmlsec.constants.NodeSignature
        )


        if signature_node is None:
            return False, "No Signature element found"


        ctx = xmlsec.SignatureContext()


        key = xmlsec.Key.from_memory(
            pubkey_pem_bytes,
            xmlsec.constants.KeyDataFormatPem,
            None
        )


        ctx.key = key

        ctx.verify(signature_node)

        return True, "Signature verified"


    except Exception as e:

        return False, f"Signature failed: {e}"


# ============================================================
# PAN
# ============================================================

def extract_pan(text: str) -> Optional[str]:

    m = re.search(
        r'\b([A-Z]{5}[0-9]{4}[A-Z])\b',
        text
    )

    return m.group(1) if m else None


# ============================================================
# INDIAN STATE CODES
# ============================================================

INDIAN_STATE_CODES = {
    "AN", "AP", "AR", "AS", "BR", "CH", "CG",
    "DD", "DL", "DN", "GA", "GJ", "HR", "HP",
    "JH", "JK", "KA", "KL", "LA", "LD", "MH",
    "ML", "MN", "MP", "MZ", "NL", "OD", "PB",
    "PY", "RJ", "SK", "TN", "TR", "TS", "UK",
    "UP", "WB",
}


# ============================================================
# DRIVING LICENCE
# ============================================================

def extract_driving_license(
    text: str
) -> Optional[str]:

    m = re.search(
        r'\b([A-Z]{2})[\s-]*(\d{2})[\s-]*(\d{4})[\s-]*(\d{7})\b',
        text.upper()
    )

    return ''.join(m.groups()) if m else None


def validate_driving_license(
    dl_number: str
) -> Tuple[bool, str]:

    if not dl_number or len(dl_number) != 15:

        return (
            False,
            "Driving licence number has the wrong length "
            "for the standard format"
        )


    state = dl_number[0:2]

    year_str = dl_number[4:8]


    if state not in INDIAN_STATE_CODES:

        return (
            False,
            f"Driving licence state code '{state}' "
            f"is not a recognised Indian state/UT code"
        )


    if not year_str.isdigit():

        return (
            False,
            "Driving licence year segment is not numeric"
        )


    year = int(year_str)

    current_year = datetime.utcnow().year


    if year < 1980 or year > current_year:

        return (
            False,
            f"Driving licence issue year {year} "
            f"is outside a plausible range"
        )


    return (
        True,
        "Driving licence format, state code, "
        "and issue year are plausible"
    )


# ============================================================
# AADHAAR
# ============================================================

def extract_aadhaar(
    text: str
) -> Optional[str]:

    m = re.search(
        r'\b(\d{4}\s*\d{4}\s*\d{4})\b',
        text
    )


    if not m:
        return None


    num = re.sub(
        r'\s+',
        '',
        m.group(1)
    )


    return (
        num
        if len(num) == 12
        else None
    )


# ============================================================
# FACE COMPARISON
# ============================================================

def compare_faces_embedding(
    doc_face_bgr,
    selfie_face_bgr
) -> Tuple[float, bool]:

    if FACE_RECOG_AVAILABLE:

        try:

            doc_rgb = cv2.cvtColor(
                doc_face_bgr,
                cv2.COLOR_BGR2RGB
            )

            selfie_rgb = cv2.cvtColor(
                selfie_face_bgr,
                cv2.COLOR_BGR2RGB
            )


            doc_enc = face_recognition.face_encodings(
                doc_rgb
            )

            selfie_enc = face_recognition.face_encodings(
                selfie_rgb
            )


            if not doc_enc or not selfie_enc:
                return 1.0, False


            dist = np.linalg.norm(
                doc_enc[0] - selfie_enc[0]
            )


            return (
                float(dist),
                float(dist) <= 0.60
            )


        except Exception:
            pass


    try:

        s = compare_faces_hist(
            doc_face_bgr,
            selfie_face_bgr
        )

        dist = 1.0 - s

        return (
            float(dist),
            dist <= 0.55
        )


    except Exception:

        return 1.0, False


def compare_faces_hist(
    face_img1,
    face_img2
) -> float:

    try:

        img1 = cv2.resize(
            face_img1,
            (200, 200)
        )

        img2 = cv2.resize(
            face_img2,
            (200, 200)
        )


        hsv1 = cv2.cvtColor(
            img1,
            cv2.COLOR_BGR2HSV
        )

        hsv2 = cv2.cvtColor(
            img2,
            cv2.COLOR_BGR2HSV
        )


        hist1 = cv2.calcHist(
            [hsv1],
            [0, 1],
            None,
            [50, 60],
            [0, 180, 0, 256]
        )


        hist2 = cv2.calcHist(
            [hsv2],
            [0, 1],
            None,
            [50, 60],
            [0, 180, 0, 256]
        )


        cv2.normalize(hist1, hist1)
        cv2.normalize(hist2, hist2)


        score = cv2.compareHist(
            hist1,
            hist2,
            cv2.HISTCMP_CORREL
        )


        return (
            float((score + 1) / 2)
            if score is not None
            else 0.0
        )


    except Exception:

        return 0.0


# ============================================================
# TAMPERING / PHOTOSHOP METADATA
# ============================================================

def check_photoshop_metadata(
    pil_img
):

    try:

        exif_data = pil_img.getexif()


        if not exif_data:
            return False, "No EXIF data"


        for tag_id in exif_data:

            tag = ExifTags.TAGS.get(
                tag_id,
                tag_id
            )

            data = exif_data.get(tag_id)


            if (
                isinstance(data, str)
                and (
                    "Photoshop" in data
                    or "GIMP" in data
                )
            ):

                return (
                    True,
                    f"🚨 DIGITAL FORGERY FLAG: "
                    f"Software metadata found ({data})"
                )


    except Exception:
        pass


    return False, "Clean Metadata"


# ============================================================
# DOCUMENT TYPE DETECTION
# ============================================================

def strict_indian_id_check(text):

    clean_text = (
        text
        .upper()
        .replace(" ", "")
        .replace("\n", "")
    )


    if re.search(
        r'(\d)\1{5}',
        clean_text
    ):

        return (
            "FAKE TEMPLATE "
            "(UNIVERSAL REPEATING DIGITS)",
            -100
        )


    if (
        "123456" in clean_text
        or "987654" in clean_text
        or "DEMO" in clean_text
    ):

        return (
            "FAKE TEMPLATE "
            "(SEQUENTIAL DUMMY DATA)",
            -100
        )


    if "123456789012" in clean_text:

        return (
            "INTERNET TEMPLATE "
            "(KNOWN DUMMY SEQUENCE)",
            -100
        )


    if (
        "GOVERNMENTOF" in clean_text
        and "INDIA" not in clean_text
    ):

        return (
            "FAKE TEMPLATE "
            "(MISSING TEXT)",
            -100
        )


    pan = extract_pan(text)


    if (
        pan
        or "INCOMETAX" in clean_text
        or "GOVT.OFINDIA" in clean_text
    ):

        return "PAN Card", 100


    if (
        "P<IND" in clean_text
        or "PASSPORT" in clean_text
    ):

        if (
            "0000000" in clean_text
            or "1234567" in clean_text
        ):

            return (
                "FAKE PASSPORT "
                "(DUMMY MRZ)",
                -100
            )


        return "Indian Passport", 100


    elif "P<" in clean_text:

        return "Foreign Passport", 50


    aadhaar_keywords = [
        "GOVERNMENTOF",
        "GOVTOFINDIA",
        "AADHAAR",
        "AADHAR",
        "VID:",
        "UID:",
        "DOB:",
        "YEAROFBIRTH",
        "MALE",
        "FEMALE",
        "UNIQUEIDENTIFICATION"
    ]


    if any(
        keyword in clean_text
        for keyword in aadhaar_keywords
    ):

        if any(
            dummy in clean_text
            for dummy in [
                "000000000000",
                "111122223333"
            ]
        ):

            return (
                "FAKE AADHAAR "
                "(TEMPLATE)",
                -100
            )


        return "Aadhaar Card", 90


    if (
        "DRIVINGLICENCE" in clean_text
        or "TRANSPORTDEPARTMENT" in clean_text
        or "LICENSE" in clean_text
        or extract_driving_license(text)
    ):

        return "Driving License", 90


    return "Unknown/Invalid", 0


# ============================================================
# IMAGE QUALITY CHECK
# ============================================================

def is_too_perfect(
    img_gray
):

    variance = cv2.Laplacian(
        img_gray,
        cv2.CV_64F
    ).var()


    if variance < 20:

        return True, variance


    return False, variance


# ============================================================
# ARTIFICIAL ICON DETECTION
# ============================================================

def detect_unwanted_icons(
    img_cv2
):

    height, width = img_cv2.shape[:2]

    total_area = height * width


    bottom_left = img_cv2[
        int(height * 0.65):height,
        0:int(width * 0.35)
    ]


    gray_corner = cv2.cvtColor(
        bottom_left,
        cv2.COLOR_BGR2GRAY
    )


    blurred = cv2.GaussianBlur(
        gray_corner,
        (5, 5),
        0
    )


    edges = cv2.Canny(
        blurred,
        40,
        150
    )


    kernel = cv2.getStructuringElement(
        cv2.MORPH_RECT,
        (5, 5)
    )


    closed_edges = cv2.morphologyEx(
        edges,
        cv2.MORPH_CLOSE,
        kernel
    )


    contours, _ = cv2.findContours(
        closed_edges,
        cv2.RETR_EXTERNAL,
        cv2.CHAIN_APPROX_SIMPLE
    )


    for cnt in contours:

        area = cv2.contourArea(cnt)


        if (
            total_area * 0.001
            < area
            < total_area * 0.05
        ):

            x, y, w, h = cv2.boundingRect(cnt)

            aspect_ratio = float(w) / h


            if 0.8 <= aspect_ratio <= 1.2:

                return (
                    True,
                    "Artificial UI Icon Detected"
                )


    return False, "Clean Canvas"


# ============================================================
# QR SCANNER
# ============================================================

def scan_qr_code(
    img_cv2
):

    detector = cv2.QRCodeDetector()


    data, bbox, _ = detector.detectAndDecode(
        img_cv2
    )


    if bbox is not None:

        return (
            True,
            bool(data),
            data if data else ""
        )


    return False, False, ""


# ============================================================
# SMART OCR
# ============================================================

def run_smart_ocr(
    pil_img,
    img_cv2
):

    h, w = img_cv2.shape[:2]


    if max(h, w) < 1600:

        scale = 1600 / max(h, w)


        img_cv2 = cv2.resize(
            img_cv2,
            None,
            fx=scale,
            fy=scale,
            interpolation=cv2.INTER_CUBIC
        )


        pil_img = pil_img.resize(
            (
                max(
                    1,
                    int(pil_img.width * scale)
                ),
                max(
                    1,
                    int(pil_img.height * scale)
                )
            ),
            Image.LANCZOS
        )


    text1 = pytesseract.image_to_string(
        pil_img
    )


    gray = cv2.cvtColor(
        img_cv2,
        cv2.COLOR_BGR2GRAY
    )


    gray = cv2.convertScaleAbs(
        gray,
        alpha=1.5,
        beta=0
    )


    denoised = cv2.fastNlMeansDenoising(
        gray,
        h=15
    )


    thresh = cv2.adaptiveThreshold(
        denoised,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY,
        21,
        10
    )


    text2 = pytesseract.image_to_string(
        thresh
    )


    return text1 + "\n" + text2


# ============================================================
# MAIN DOCUMENT SCREENING ENDPOINT
# ============================================================

@app.post("/api/upload")
async def screen_document(
    primary_file: UploadFile = File(...),
    secondary_file: UploadFile = File(...),
    selfie: Optional[UploadFile] = File(None),
    uidai_pubkey: Optional[UploadFile] = File(None),
):

    # --------------------------------------------------------
    # START PROCESSING TIMER
    # --------------------------------------------------------

    start_time = time.perf_counter()

    # --------------------------------------------------------
    # READ UPLOADED FILES
    # --------------------------------------------------------

    primary_contents = await primary_file.read()
    secondary_contents = await secondary_file.read()

    selfie_contents = (
        await selfie.read()
        if selfie is not None
        else None
    )

    uidai_pubkey_bytes = (
        await uidai_pubkey.read()
        if uidai_pubkey is not None
        else None
    )

    try:

        # ====================================================
        # HELPER FUNCTION
        # Process one document using the existing
        # OCR / validation / tampering functions
        # ====================================================

        def process_document(contents: bytes, filename: str):

            # ------------------------------------------------
            # IMAGE LOADING
            # ------------------------------------------------

            pil_img = Image.open(
                io.BytesIO(contents)
            ).convert("RGB")

            nparr = np.frombuffer(
                contents,
                np.uint8
            )

            img_cv2 = cv2.imdecode(
                nparr,
                cv2.IMREAD_COLOR
            )

            if img_cv2 is None:
                raise ValueError(
                    f"Unable to decode image: {filename}"
                )

            gray = cv2.cvtColor(
                img_cv2,
                cv2.COLOR_BGR2GRAY
            )

            enhanced_gray_for_face = cv2.equalizeHist(
                gray
            )

            # ------------------------------------------------
            # FACE DETECTION
            # ------------------------------------------------

            face_cascade = None
            faces = []
            face_detected = False

            try:

                face_cascade = cv2.CascadeClassifier(
                    cv2.data.haarcascades
                    + "haarcascade_frontalface_default.xml"
                )

                faces = face_cascade.detectMultiScale(
                    enhanced_gray_for_face,
                    scaleFactor=1.05,
                    minNeighbors=2,
                    minSize=(20, 20)
                )

                face_detected = len(faces) > 0

            except Exception as face_err:

                print(
                    f"[WARN] Face detection engine unavailable: "
                    f"{face_err}"
                )

                faces = []
                face_detected = False

            # ------------------------------------------------
            # IMAGE / TAMPERING CHECKS
            # ------------------------------------------------

            too_perfect, noise_variance = is_too_perfect(
                gray
            )

            has_icon, icon_msg = detect_unwanted_icons(
                img_cv2
            )

            qr_present, qr_readable, qr_data = scan_qr_code(
                img_cv2
            )

            is_photoshopped, meta_msg = check_photoshop_metadata(
                pil_img
            )

            # ------------------------------------------------
            # OCR
            # ------------------------------------------------

            extracted_text = run_smart_ocr(
                pil_img,
                img_cv2
            )

            # ------------------------------------------------
            # DOCUMENT TYPE
            # ------------------------------------------------

            doc_type_guess, doc_score = strict_indian_id_check(
                extracted_text
            )

            # ------------------------------------------------
            # FIELD EXTRACTION
            # ------------------------------------------------

            pan = extract_pan(
                extracted_text
            )

            aadhaar = extract_aadhaar(
                extracted_text
            )

            driving_license = extract_driving_license(
                extracted_text
            )

            mrz_parsed, mrz_msg = parse_mrz_from_text(
                extracted_text
            )

            # ------------------------------------------------
            # QR PARSING
            # ------------------------------------------------

            qr_parsed = (
                parse_qr_payload(qr_data)
                if qr_present
                else {
                    "raw": "",
                    "aadhaar": None,
                    "pan": None,
                    "fields": {},
                    "xml": None,
                    "signature_verified": None,
                    "signature_reason": None
                }
            )

            # ------------------------------------------------
            # UIDAI SIGNATURE
            # ------------------------------------------------

            if qr_parsed.get("xml"):

                verified, reason = verify_uidai_signature(
                    qr_parsed["xml"],
                    uidai_pubkey_bytes
                )

                qr_parsed["signature_verified"] = verified
                qr_parsed["signature_reason"] = reason

            # ------------------------------------------------
            # MRZ EXPIRY
            # ------------------------------------------------

            mrz_expired = None

            if (
                mrz_parsed
                and isinstance(mrz_parsed, dict)
                and mrz_parsed.get("expiry")
            ):

                try:

                    exp_dt = datetime.strptime(
                        mrz_parsed["expiry"],
                        "%y%m%d"
                    )

                    mrz_expired = (
                        exp_dt < datetime.utcnow()
                    )

                except Exception:

                    mrz_expired = None

            # ------------------------------------------------
            # DOCUMENT-SPECIFIC MATCHING
            # ------------------------------------------------

            matches = []
            mismatches = []

            # Aadhaar OCR ↔ QR

            if aadhaar and qr_parsed.get("aadhaar"):

                if (
                    re.sub(r'\s+', '', aadhaar)
                    ==
                    re.sub(
                        r'\s+',
                        '',
                        qr_parsed["aadhaar"]
                    )
                ):

                    matches.append(
                        "Aadhaar OCR↔QR match"
                    )

                else:

                    mismatches.append(
                        "Aadhaar OCR↔QR mismatch"
                    )

            # PAN OCR ↔ QR

            if pan and qr_parsed.get("pan"):

                if pan == qr_parsed["pan"]:

                    matches.append(
                        "PAN OCR↔QR match"
                    )

                else:

                    mismatches.append(
                        "PAN OCR↔QR mismatch"
                    )

            # MRZ ↔ OCR name

            if mrz_parsed:

                ocr_names = re.findall(
                    r'([A-Z][A-Z]+\s+[A-Z][A-Z]+)',
                    extracted_text.upper()
                )

                if ocr_names:

                    name_found = normalize_text(
                        ocr_names[0]
                    )

                    if (
                        mrz_parsed.get("surname")
                        and
                        mrz_parsed["surname"]
                        in name_found
                    ):

                        matches.append(
                            "MRZ surname in OCR"
                        )

                    else:

                        mismatches.append(
                            "MRZ↔OCR name mismatch"
                        )

            # ------------------------------------------------
            # DOCUMENT RISK SCORING
            # ------------------------------------------------

            score = 0
            reasons = []

            # Fake template

            if doc_score == -100:

                score += 80

                reasons.append(
                    "🚨 Detected known fake template / dummy data"
                )

            # Artificial icon

            if has_icon:

                score += 8

                reasons.append(
                    icon_msg
                )

            # Photoshop metadata

            if is_photoshopped:

                score += 10

                reasons.append(
                    meta_msg
                )

            # Texture anomaly

            if too_perfect:

                score += 5

                reasons.append(
                    f"Minor texture anomaly "
                    f"(variance {noise_variance:.1f})"
                )

            # Face not detected

            if not face_detected:

                score += 10

                reasons.append(
                    "No face detected "
                    "(Check lighting/glare)"
                )

            # Document type reward

            if doc_score == 100:

                score -= 10

            elif doc_score == 90:

                score -= 5

            # Aadhaar Verhoeff

            if (
                aadhaar
                and len(aadhaar) == 12
                and verhoeff_validate(aadhaar)
            ):

                reasons.append(
                    "✅ Aadhaar format/Verhoeff valid"
                )

                score -= 20

            elif aadhaar:

                reasons.append(
                    "🚨 Aadhaar found but checksum invalid"
                )

                score += 40

            # Driving licence

            if driving_license:

                dl_valid, dl_reason = validate_driving_license(
                    driving_license
                )

                if dl_valid:

                    reasons.append(
                        f"✅ {dl_reason}"
                    )

                    score -= 10

                else:

                    reasons.append(
                        f"🚨 Driving licence check failed: "
                        f"{dl_reason}"
                    )

                    score += 30

            # MRZ

            if mrz_parsed:

                if mrz_parsed.get("valid_checks"):

                    reasons.append(
                        "✅ MRZ checksums valid"
                    )

                    score -= 30

                    if mrz_expired:

                        reasons.append(
                            "🚨 MRZ indicates document expired"
                        )

                        score += 40

                else:

                    reasons.append(
                        "🚨 MRZ checksum invalid"
                    )

                    score += 50

            # QR signature

            if qr_parsed.get("xml"):

                if qr_parsed.get(
                    "signature_verified"
                ) is True:

                    reasons.append(
                        "✅ UIDAI QR signature verified"
                    )

                    score -= 40

                elif qr_parsed.get(
                    "signature_verified"
                ) is False:

                    reasons.append(
                        "🚨 UIDAI QR signature failed: "
                        + str(
                            qr_parsed.get(
                                "signature_reason"
                            )
                        )
                    )

                    score += 50

            # Document internal cross matches

            if matches:

                reasons.append(
                    "✅ Cross-match: "
                    + "; ".join(matches)
                )

                score -= min(
                    30,
                    len(matches) * 15
                )

            if mismatches:

                reasons.append(
                    "🚨 Mismatch: "
                    + "; ".join(mismatches)
                )

                score += min(
                    50,
                    len(mismatches) * 25
                )

            # ------------------------------------------------
            # FINAL DOCUMENT SCORE
            # ------------------------------------------------

            score = int(
                max(
                    0,
                    min(100, score)
                )
            )

            risk_level = (
                "High"
                if score >= 70
                else
                "Medium"
                if score >= 35
                else
                "Low"
            )

            # ------------------------------------------------
            # EXTRACTED DATA
            # ------------------------------------------------

            extracted = {

                "raw_text":
                    extracted_text,

                "pan":
                    pan,

                "aadhaar":
                    aadhaar,

                "driving_license":
                    driving_license,

                "mrz":
                    mrz_parsed,

                "qr":
                    qr_parsed.get(
                        "fields",
                        {}
                    )
                    if qr_parsed
                    else {},

                "qr_raw":
                    qr_parsed.get("raw"),

                "qr_signature_verified":
                    qr_parsed.get(
                        "signature_verified"
                    ),

                "qr_signature_reason":
                    qr_parsed.get(
                        "signature_reason"
                    ),
            }

            # ------------------------------------------------
            # RETURN DOCUMENT RESULT
            # ------------------------------------------------

            return {

                "filename":
                    filename,

                "document_type_guess":
                    doc_type_guess,

                "extracted":
                    extracted,

                "face_detected":
                    face_detected,

                "matches":
                    matches,

                "mismatches":
                    mismatches,

                "reasons":
                    reasons,

                "risk_score":
                    score,

                "risk_level":
                    risk_level,

                "is_photoshopped":
                    is_photoshopped,

                "too_perfect":
                    too_perfect,

                "has_icon":
                    has_icon,

                "face_match_score":
                    None,

                "face_match_pass":
                    None,

                # Useful for face comparison later
                "_img_cv2":
                    img_cv2,

                "_faces":
                    faces,

                "_face_cascade":
                    face_cascade,
            }


        # ====================================================
        # PROCESS PRIMARY DOCUMENT
        # ====================================================

        primary_result = process_document(
            primary_contents,
            primary_file.filename
        )

        # ====================================================
        # PROCESS SECONDARY DOCUMENT
        # ====================================================

        secondary_result = process_document(
            secondary_contents,
            secondary_file.filename
        )

        # ====================================================
        # REMOVE INTERNAL IMAGE OBJECTS BEFORE RESPONSE
        # ====================================================

        primary_img = primary_result.pop(
            "_img_cv2",
            None
        )

        primary_faces = primary_result.pop(
            "_faces",
            []
        )

        primary_face_cascade = primary_result.pop(
            "_face_cascade",
            None
        )

        secondary_img = secondary_result.pop(
            "_img_cv2",
            None
        )

        secondary_faces = secondary_result.pop(
            "_faces",
            []
        )

        secondary_result.pop(
            "_face_cascade",
            None
        )

        # ====================================================
        # VISA ↔ PASSPORT CROSS-DOCUMENT MATCHING
        # ====================================================

        cross_matches = []
        cross_mismatches = []

        primary_extracted = primary_result["extracted"]
        secondary_extracted = secondary_result["extracted"]

        primary_mrz = primary_extracted.get("mrz")
        secondary_mrz = secondary_extracted.get("mrz")

        # ----------------------------------------------------
        # NAME COMPARISON
        # ----------------------------------------------------

        primary_text = normalize_text(
            primary_extracted.get("raw_text", "")
        )

        secondary_text = normalize_text(
            secondary_extracted.get("raw_text", "")
        )

        # Compare MRZ names when available

        if primary_mrz and secondary_mrz:

            primary_name = normalize_text(
                (
                    str(primary_mrz.get("surname", ""))
                    + " "
                    + str(primary_mrz.get("given_names", ""))
                )
            )

            secondary_name = normalize_text(
                (
                    str(secondary_mrz.get("surname", ""))
                    + " "
                    + str(secondary_mrz.get("given_names", ""))
                )
            )

            if (
                primary_name
                and secondary_name
            ):

                primary_parts = set(
                    primary_name.split()
                )

                secondary_parts = set(
                    secondary_name.split()
                )

                if (
                    primary_parts
                    & secondary_parts
                ):

                    cross_matches.append(
                        "Visa↔Passport name match"
                    )

                else:

                    cross_mismatches.append(
                        "Visa↔Passport name mismatch"
                    )

        # ----------------------------------------------------
        # PASSPORT NUMBER / MRZ PRESENCE
        # ----------------------------------------------------

        if secondary_mrz:

            passport_number = (
                secondary_mrz.get(
                    "passport_number"
                )
            )

            if passport_number:

                cross_matches.append(
                    "Passport MRZ identity number extracted"
                )

        # ----------------------------------------------------
        # RAW TEXT NAME CHECK
        # ----------------------------------------------------

        if (
            primary_text
            and secondary_text
            and not primary_mrz
        ):

            # Extract simple two-word uppercase names
            # as a fallback when MRZ is unavailable.

            primary_names = re.findall(
                r'\b[A-Z]{2,}\s+[A-Z]{2,}\b',
                primary_text
            )

            secondary_names = re.findall(
                r'\b[A-Z]{2,}\s+[A-Z]{2,}\b',
                secondary_text
            )

            if primary_names and secondary_names:

                primary_name_set = set(
                    normalize_text(x)
                    for x in primary_names
                )

                secondary_name_set = set(
                    normalize_text(x)
                    for x in secondary_names
                )

                if (
                    primary_name_set
                    &
                    secondary_name_set
                ):

                    cross_matches.append(
                        "Visa↔Passport OCR name match"
                    )

                else:

                    cross_mismatches.append(
                        "Visa↔Passport OCR name mismatch"
                    )

        # ====================================================
        # COMBINED RISK SCORE
        # ====================================================

        primary_score = primary_result["risk_score"]
        secondary_score = secondary_result["risk_score"]

        # Use the higher-risk document as the base,
        # then add a controlled penalty for cross-document
        # mismatches.

        combined_score = max(
            primary_score,
            secondary_score
        )

        if cross_matches:

            combined_score -= min(
                10,
                len(cross_matches) * 5
            )

        if cross_mismatches:

            combined_score += min(
                40,
                len(cross_mismatches) * 20
            )

        combined_score = int(
            max(
                0,
                min(100, combined_score)
            )
        )

        combined_risk_level = (
            "High"
            if combined_score >= 70
            else
            "Medium"
            if combined_score >= 35
            else
            "Low"
        )

        # ====================================================
        # COMBINED REASONS
        # ====================================================

        reasons = []

        reasons.extend(
            [
                "Primary document: "
                + str(
                    primary_result["document_type_guess"]
                )
            ]
        )

        reasons.extend(
            [
                "Secondary document: "
                + str(
                    secondary_result["document_type_guess"]
                )
            ]
        )

        if cross_matches:

            reasons.append(
                "✅ Cross-document match: "
                + "; ".join(cross_matches)
            )

        if cross_mismatches:

            reasons.append(
                "🚨 Cross-document mismatch: "
                + "; ".join(cross_mismatches)
            )

        reasons.extend(
            primary_result["reasons"]
        )

        reasons.extend(
            secondary_result["reasons"]
        )

        # ====================================================
        # SELFIE FACE VERIFICATION
        # ====================================================

        face_match_score = None
        face_match_pass = None

        if (
            selfie_contents
            and primary_img is not None
            and primary_faces
        ):

            try:

                selfie_img = cv2.imdecode(
                    np.frombuffer(
                        selfie_contents,
                        np.uint8
                    ),
                    cv2.IMREAD_COLOR
                )

                if selfie_img is not None:

                    selfie_gray = cv2.cvtColor(
                        selfie_img,
                        cv2.COLOR_BGR2GRAY
                    )

                    if primary_face_cascade is not None:

                        selfie_faces = (
                            primary_face_cascade.detectMultiScale(
                                selfie_gray,
                                scaleFactor=1.1,
                                minNeighbors=2,
                                minSize=(20, 20)
                            )
                        )

                    else:

                        selfie_faces = []

                    if (
                        len(selfie_faces) > 0
                        and len(primary_faces) > 0
                    ):

                        primary_faces = sorted(
                            primary_faces,
                            key=lambda f: f[2] * f[3],
                            reverse=True
                        )

                        selfie_faces = sorted(
                            selfie_faces,
                            key=lambda f: f[2] * f[3],
                            reverse=True
                        )

                        x, y, w, h = primary_faces[0]

                        doc_face = primary_img[
                            y:y+h,
                            x:x+w
                        ]

                        sx, sy, sw, sh = selfie_faces[0]

                        selfie_face = selfie_img[
                            sy:sy+sh,
                            sx:sx+sw
                        ]

                        dist, passed = compare_faces_embedding(
                            doc_face,
                            selfie_face
                        )

                        face_match_score = dist
                        face_match_pass = passed

                        if face_match_pass:

                            reasons.append(
                                "✅ Biometric identity confirmed"
                            )

                            combined_score -= 30

                        else:

                            reasons.append(
                                "🚨 Biometric identity failed"
                            )

                            combined_score += 40

            except Exception as face_err:

                print(
                    f"[WARN] Selfie face comparison failed: "
                    f"{face_err}"
                )

                face_match_pass = False

        # ====================================================
        # FINAL COMBINED SCORE AFTER FACE MATCH
        # ====================================================

        combined_score = int(
            max(
                0,
                min(100, combined_score)
            )
        )

        combined_risk_level = (
            "High"
            if combined_score >= 70
            else
            "Medium"
            if combined_score >= 35
            else
            "Low"
        )

        # ====================================================
        # ADD FACE RESULT TO PRIMARY DOCUMENT
        # ====================================================

        primary_result["face_match_score"] = (
            face_match_score
        )

        primary_result["face_match_pass"] = (
            face_match_pass
        )

        # ====================================================
        # PROCESSING TIME
        # ====================================================

        processing_time = (
            time.perf_counter()
            - start_time
        )

        # ====================================================
        # LIVE ANALYTICS RECORD
        # ====================================================

        analytics_records.append({

            "timestamp":
                datetime.utcnow().isoformat(),

            "processing_time":
                round(
                    processing_time,
                    3
                ),

            "risk_level":
                combined_risk_level,

            "document_type":
                "Visa + Passport",

        })

        # ====================================================
        # FINAL RESPONSE
        # ====================================================

        return {

            "status":
                "success",

            "filename":
                primary_file.filename,

            "primary_document":
                primary_result,

            "secondary_document":
                secondary_result,

            "document_type_guess":
                primary_result[
                    "document_type_guess"
                ],

            "extracted":
                primary_result[
                    "extracted"
                ],

            "matches":
                cross_matches,

            "mismatches":
                cross_mismatches,

            "reasons":
                reasons,

            "risk_score":
                combined_score,

            "risk_level":
                combined_risk_level,

            "face_detected":
                primary_result[
                    "face_detected"
                ],

            "is_photoshopped":
                (
                    primary_result[
                        "is_photoshopped"
                    ]
                    or
                    secondary_result[
                        "is_photoshopped"
                    ]
                ),

            "too_perfect":
                (
                    primary_result[
                        "too_perfect"
                    ]
                    or
                    secondary_result[
                        "too_perfect"
                    ]
                ),

            "has_icon":
                (
                    primary_result[
                        "has_icon"
                    ]
                    or
                    secondary_result[
                        "has_icon"
                    ]
                ),

            "face_match_score":
                face_match_score,

            "face_match_pass":
                face_match_pass,

            "processing_time":
                round(
                    processing_time,
                    3
                ),

        }

    except Exception as e:

        print(
            f"[ERROR] Document screening failed: {e}"
        )

        return {

            "status":
                "error",

            "message":
                str(e),

            "risk_score":
                100,

            "risk_level":
                "High"

        }

# ============================================================
# LIVE ANALYTICS ENDPOINT
# ============================================================

@app.get("/api/analytics")
async def get_analytics():

    now = datetime.utcnow()


    # --------------------------------------------------------
    # TODAY'S RECORDS
    # --------------------------------------------------------

    today_records = [

        r
        for r in analytics_records

        if r["timestamp"][:10]
        ==
        now.strftime("%Y-%m-%d")

    ]


    total_today = len(
        today_records
    )


    # --------------------------------------------------------
    # AVERAGE PROCESSING TIME
    # --------------------------------------------------------

    if total_today:

        average_time = (
            sum(
                r["processing_time"]
                for r in today_records
            )
            / total_today
        )

    else:

        average_time = 0


    # --------------------------------------------------------
    # OUTCOME COUNTS
    # --------------------------------------------------------

    verified = sum(

        1

        for r in today_records

        if r["risk_level"] == "Low"

    )


    review = sum(

        1

        for r in today_records

        if r["risk_level"] == "Medium"

    )


    high_risk = sum(

        1

        for r in today_records

        if r["risk_level"] == "High"

    )


    # --------------------------------------------------------
    # REVIEW RATE
    # --------------------------------------------------------

    review_rate = (

        (
            (review + high_risk)
            / total_today
        )
        * 100

        if total_today

        else 0

    )


    # ========================================================
    # HOURLY PROCESSING VOLUME
    # ========================================================

    volume = []


    for hour in range(24):

        count = sum(

            1

            for r in today_records

            if datetime.fromisoformat(
                r["timestamp"]
            ).hour == hour

        )


        volume.append({

            "time":
                f"{hour:02d}:00",

            "docs":
                count

        })


    # ========================================================
    # LAST 7 DAYS
    # ========================================================

    outcomes = []


    for offset in range(6, -1, -1):

        target = (
            now.date()
            - timedelta(days=offset)
        )


        records = [

            r

            for r in analytics_records

            if r["timestamp"][:10]
            ==
            target.isoformat()

        ]


        outcomes.append({

            "day":
                target.strftime("%a"),

            "verified":
                sum(
                    1
                    for r in records
                    if r["risk_level"] == "Low"
                ),

            "review":
                sum(
                    1
                    for r in records
                    if r["risk_level"] == "Medium"
                ),

            "rejected":
                sum(
                    1
                    for r in records
                    if r["risk_level"] == "High"
                ),

        })


    # ========================================================
    # ANALYTICS RESPONSE
    # ========================================================

    return {

        "status":
            "success",

        "average_screening_time":
            round(
                average_time,
                2
            ),

        "documents_today":
            total_today,

        "review_rate":
            round(
                review_rate,
                1
            ),

        "volume":
            volume,

        "outcomes":
            outcomes,

    }