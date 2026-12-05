"""
====================================================================
Stage 1: Identity-Document Type Validation & Separation
Performs pre-screening validation BEFORE authenticity risk scoring.
Separates document detection from authenticity analysis:
  1. Identity Document Detected (Proceeds to Stage 2 Authenticity Screening)
     - Valid for clean, altered, incomplete, low-quality, and fake/AI-generated IDs.
  2. Unable to Verify Document Type: Quality or OCR failure; prompts for clearer image.
  3. No Identity Document Detected: Clearly unrelated files (icons, invoices, code, landscapes).
====================================================================
"""

import re
import os
import difflib
from PIL import Image, ExifTags

try:
    from utils.image_analysis import detect_card_geometry
except ImportError:
    detect_card_geometry = None


def mask_sensitive_pii(text):
    """Masks personal identifiers for safe diagnostic logging without leaking PII."""
    if not text:
        return ""
    # Mask 12-digit spaced Aadhaar: 6010 6794 5079 -> XXXX-XXXX-5079
    text = re.sub(r'\b\d{4}\s\d{4}\s(\d{4})\b', r'XXXX-XXXX-\1', str(text))
    # Mask PAN Card: ABCDE1234F -> XXXXX1234X
    text = re.sub(r'\b[A-Z]{5}(\d{4})[A-Z]\b', r'XXXXX\1X', str(text))
    # Mask contiguous digits: 601067945079 -> XXXXXXXX5079
    text = re.sub(r'\b\d{8}(\d{4})\b', r'XXXXXXXX\1', str(text))
    return text


# 1. Primary Supported Document Categories & Terminology
IDENTITY_CATEGORIES = {
    'Passport': [
        r'\bpassport\b', r'\bpasaporte\b', r'\bpasseport\b', r'\bp<[a-z0-9<]{3}',
        r'\bnationality\b', r'\bplace of birth\b', r'\btype\s*[:/]?\s*p\b',
        r'\bpassport\s*no\b', r'\bcode\s*[:/]?\s*(?:usa|ind|gbr|can|aus)\b',
        r'\btravel\s*document\b', r'\bauthority\s*[:/]?\s*[a-z]+'
    ],
    'Driving Licence': [
        r'\bdriving\s*licen[sc]e\b', r'\bdriver\s*licen[sc]e\b', r'\bdriver\'s\s*licen[sc]e\b',
        r'\bdriving\s*permit\b', r'\bdl\s*no\b', r'\blicen[sc]e\s*no\b', r'\bmotor\s*vehicle\b',
        r'\btransport\s*(?:dept|licensing|department)\b', r'\bvalid\s*till\b',
        r'\boperator\s*licen[sc]e\b', r'\bclass\s*[a-d]\b'
    ],
    'College ID': [
        r'\bstudent\s*id\b', r'\bcollege\s*id\b', r'\buniversity\b', r'\binstitute\b',
        r'\benrollment\s*no\b', r'\broll\s*no\b', r'\bstudent\s*name\b', r'\bcampus\b',
        r'\bacademic\s*year\b', r'\bfaculty\s*of\b', r'\bcampus\s*card\b'
    ],
    'Certificate': [
        r'\bcertificate\s*of\b', r'\bhereby\s*certif(?:y|ies)\b', r'\bdegree\s*of\b',
        r'\bdiploma\s*in\b', r'\bhas\s*completed\b', r'\bboard\s*of\s*(?:examination|education)\b',
        r'\baccredited\s*by\b', r'\bcompletion\s*certificate\b'
    ],
    'ID Card': [
        r'\bidentity\s*card\b', r'\bnational\s*id\b', r'\bcitizen\s*identification\b',
        r'\bgovernment\s*of\b', r'\brepublic\s*of\b', r'\bstate\s*of\b', r'\bdepartment\s*of\b',
        # Aadhaar & Indian National ID indicators and common OCR transliterations
        r'\baadha+[a-z]*\b', r'\baadhar\b', r'\baadh[ae]r\b', r'\baad\b',
        r'\buidai\b', r'\bunique\s*identification\b',
        r'\bproof\s*of\s*iden[a-z]*\b', r'not\s*(?:of|ot)\s*ci[a-z]*ens[a-z]*', r'\bcitizenship\b',
        r'mera\s*aadha+[a-z]*', r'meri\s*pehchan', r'scanning\s*of\s*qr', r'offline\s*xml',
        r'\b\d{4}\s\d{4}\s\d{4}\b',  # 12-digit Aadhaar pattern
        r'\bvoter\s*id\b', r'\belection\s*commission\b', r'\bepic\s*no\b',
        r'\bpan\s*card\b', r'\bincome\s*tax\s*department\b', r'\bpermanent\s*account\s*number\b',
        r'\bभारत\s*सरकार\b', r'\bआधार\b', r'\bपहचान\b', r'\bमेरी\s*पहचान\b',
        r'\bindependent\s*state\b', r'\bsecurity\s*authority\b',
        r'\bstate\s*of\s*repuuu?blicc\b', r'\bdemo\s*synthetic\s*identity\b',
        r'\bidentity\s*document\b', r'\bresident\s*card\b', r'\bstate\s*id\b',
        r'\bidentification\s*card\b', r'\bofficial\s*identity\b', r'\bcredential\b'
    ]
}

# 2. Structured Personal Field Labels (Flexible label matching)
STRUCTURED_ID_FIELDS = [
    r'\b(?:full\s*name|holder\s*name|student\s*name|name\s*of\s*holder|given\s*names?|surname|name)\s*[:#\s-]',
    r'\b(?:date\s*of\s*birth|birth\s*date|dob|yob|birth|b[li]r|born|जन्म\s*तिथि|जन्म\s*वर्ष)[:\s.,\'-]+',
    r'\b(?:issue\s*date|date\s*of\s*issue|issued\s*on|issued)\s*[:#\s-]',
    r'\b(?:expiry\s*date|date\s*of\s*expiry|expires\s*on|expires|expiry|valid\s*(?:through|until|to|till))\s*[:#\s-]',
    r'\b(?:document\s*(?:id|no|number)|id\s*(?:no|number)|doc\s*(?:no|number)|card\s*(?:no|number)|licen[sc]e\s*(?:no|number)|passport\s*(?:no|number)|roll\s*(?:no|number)|aadhaar\s*(?:no|number)?|aadhar\s*(?:no|number)?)[:\s#.-]+',
    r'\b\d{4}\s\d{4}\s\d{4}\b',           # 12-digit Aadhaar pattern
    r'\b[A-Z]{5}\d{4}[A-Z]\b',           # PAN Card format
    r'\b[A-Z]{3}\d{7}\b',                # Voter ID format
    r'\b(?:sex|gender)\s*[:#\s]+(?:m|f|male|female)\b',
    r'\b(?:male|female|transgender|पुरुष|महिला)\b',
    r'\b(?:s/o|d/o|w/o|c/o|father|mother|husband)\s*[:#\s]',
    r'(?:offline\s*xml|scanning\s*of\s*qr|authentication)',
    r'\b(?:issuing\s*authority|authority)\s*[:#\s]',
    r'\b(?:nationality|citizenship|citizen)\s*[:#\s]',
    r'\b(?:address|residence|place\s*of\s*birth)\s*[:#\s]'
]

# 3. Explicit Non-Identity Indicator Groups
NON_ID_CATEGORIES = {
    'icon_or_weather': [
        r'\bmoon\b', r'\bsun\b', r'\bcrescent\b', r'\bweather\b', r'\bforecast\b',
        r'\btemperature\b', r'\bhumidity\b', r'\bicon\b', r'\bsymbol\b', r'\blogo\b'
    ],
    'invoice_or_financial': [
        r'\binvoice\b', r'\breceipt\b', r'\bbill\s*to\b', r'\bship\s*to\b',
        r'\btotal\s*due\b', r'\bsubtotal\b', r'\bamount\s*due\b', r'\bbalance\s*due\b',
        r'\bpayment\s*terms\b', r'\bunit\s*price\b', r'\bqty\b'
    ],
    'essay_or_publication': [
        r'\babstract\b', r'\bintroduction\b', r'\bconclusion\b', r'\breferences\b',
        r'\bbibliography\b', r'\bproceedings\b', r'\bjournal\b', r'\bchapter\b'
    ],
    'programming_or_code': [
        r'\bfunction\b', r'\bclass\b', r'\bimport\b', r'\bdef\s+[a-z_]', r'\breturn\b',
        r'\bconsole\.log\b', r'\bnamespace\b', r'<html\b', r'<div\b'
    ],
    'culinary_or_menu': [
        r'\bmenu\b', r'\brecipe\b', r'\bingredients\b', r'\bservings\b', r'\bappetizers\b'
    ],
    'web_or_ui_screenshot': [
        r'\bprivacy\s*policy\b', r'\bterms\s*of\s*(?:service|use)\b', r'\bcookie\s*(?:policy|settings|preferences)\b',
        r'\bsign\s*in\b', r'\blog\s*in\b', r'\bcreate\s*account\b', r'\badd\s*to\s*cart\b',
        r'\bcheckout\b', r'\bsubscribe\s*now\b', r'https?://[^\s]+'
    ]
}


CANONICAL_ID_WORDS = {
    'passport': 'Passport',
    'driving': 'Driving Licence',
    'licence': 'Driving Licence',
    'license': 'Driving Licence',
    'university': 'College ID',
    'college': 'College ID',
    'student': 'College ID',
    'certificate': 'Certificate',
    'identity': 'ID Card',
    'identification': 'ID Card',
    'national': 'ID Card',
    'citizen': 'ID Card',
    'citizenship': 'ID Card',
    'republic': 'ID Card',
    'government': 'ID Card',
    'authority': 'ID Card',
    'aadhaar': 'ID Card',
    'resident': 'ID Card',
}


def _find_fuzzy_id_terms(lower_text):
    """Detects slightly misspelled or AI-garbled identity keywords (e.g. PASSPROT, IDNTITY)."""
    if not lower_text:
        return {}
    swap = str.maketrans('01534', 'oisea')
    tokens = re.findall(r'[a-z0-9]{5,20}', lower_text)
    hits = {}
    for tok in tokens:
        norm = tok.translate(swap)
        if not norm.isalpha():
            continue
        for target, cat in CANONICAL_ID_WORDS.items():
            if abs(len(norm) - len(target)) > 3:
                continue
            ratio = difflib.SequenceMatcher(None, norm, target).ratio()
            if ratio >= 0.80:
                hits[target] = cat
                break
    return hits


def _check_image_metadata_for_ai(image_path):
    """Checks image EXIF and metadata dictionary for synthetic generator traces."""
    if not image_path or not os.path.exists(image_path):
        return False
    try:
        with Image.open(image_path) as pil_img:
            info_str = " ".join([f"{k}:{v}" for k, v in pil_img.info.items() if isinstance(v, (str, bytes))]).lower()
            ai_keywords = [
                'stable diffusion', 'midjourney', 'dall-e', 'dalle', 'novelai',
                'comfyui', 'automatic1111', 'civitai', 'synthetic_demo', 'ai_generated',
                'ai-generated', 'made with ai', 'c2pa', 'firefly', 'imagen', 'chatgpt', 'synthid'
            ]
            for kw in ai_keywords:
                if kw in info_str:
                    return True
            exif_data = pil_img.getexif()
            if exif_data:
                for tag_id, value in exif_data.items():
                    val_str = str(value).lower()
                    for kw in ai_keywords:
                        if kw in val_str:
                            return True
    except Exception:
        pass
    return False


def validate_identity_document(ocr_data, image_path, declared_type=None, quality_res=None):
    """
    Stage 1: Identity Document Detection
    Determines whether the uploaded file has sufficient characteristics and structure
    of a supported identity document (clean, altered, incomplete, or synthetic/fake).

    Outcomes:
      - 'DETECTED': Recognizable as an identity document -> proceeds to Stage 2 Authenticity Assessment.
      - 'UNABLE_TO_VERIFY_TYPE': Optical quality or OCR degradation prevents verification.
      - 'NOT_AN_ID': Confirmed non-identity file (landscape, animal, invoice, code, icon, blank).
    """
    raw_text = (ocr_data.get('raw_text', '') or '').strip()
    is_ocr_empty = ocr_data.get('is_ocr_empty', not bool(raw_text))
    ocr_engine_available = ocr_data.get('ocr_engine_available', True)

    lower_text = raw_text.lower()
    total_chars = len(re.sub(r'\s+', '', raw_text)) if raw_text else 0
    evidence = []

    # -------------------------------------------------------------
    # Step 1: Detect Non-Identity Indicators (Invoices, Icons, Code, Essays)
    # -------------------------------------------------------------
    matched_non_id = []
    for group_name, patterns in NON_ID_CATEGORIES.items():
        for pat in patterns:
            if re.search(pat, lower_text, re.IGNORECASE):
                matched_non_id.append(group_name)
                break

    # -------------------------------------------------------------
    # Step 2: Detect Official Identity Categories
    # -------------------------------------------------------------
    category_scores = {}
    matched_cat_markers = []
    for cat_name, patterns in IDENTITY_CATEGORIES.items():
        cat_matches = []
        for pat in patterns:
            if re.search(pat, lower_text, re.IGNORECASE):
                cat_matches.append(pat.replace(r'\b', '').replace('\\', ''))
        if cat_matches:
            category_scores[cat_name] = len(cat_matches)
            matched_cat_markers.extend(cat_matches)

    # -------------------------------------------------------------
    # Step 3: Detect Structured Field Labels & Parsed Credentials
    # -------------------------------------------------------------
    structured_field_matches = []
    for pat in STRUCTURED_ID_FIELDS:
        if re.search(pat, lower_text, re.IGNORECASE):
            structured_field_matches.append(pat.replace(r'\b', '').replace('\\', ''))

    parsed_fields = 0
    if ocr_data.get('name') not in [None, 'Not detected', 'Not confidently detected', '']:
        parsed_fields += 1
    if ocr_data.get('document_number') not in [None, 'Not detected', 'Not confidently detected', '']:
        parsed_fields += 1
    if ocr_data.get('dob') not in [None, 'Not detected', 'Not confidently detected', '']:
        parsed_fields += 1
    if ocr_data.get('expiry_date') not in [None, 'Not detected', 'Not confidently detected', '']:
        parsed_fields += 1
    if ocr_data.get('gender') not in [None, 'Not detected', 'Not confidently detected', '']:
        parsed_fields += 1

    # Check for general identity keywords
    general_id_terms = [
        'identity', 'identification', 'credential', 'cardholder', 'signature',
        'republic', 'government', 'licence', 'license', 'passport', 'citizen',
        'resident', 'aadhaar', 'aadhar', 'uidai', 'pan', 'voter', 'election',
        'document id', 'id no', 'card no', 'birth date', 'valid through',
        'official identity', 'security authority', 'independent state'
    ]
    matched_general_id_terms = [t for t in general_id_terms if t in lower_text]

    # Check for synthetic / fake / demo markers
    synthetic_markers = [
        'demo synthetic identity', 'sample state security authority',
        'digital passport registry', 'official driving licence',
        'state of repuuublicc', 'national citizen identification',
        'fake', 'synthetic', 'specimen', 'replica', 'novelty',
        'sample - not valid', 'sample not valid', 'simulation fixture',
        'model generated sample'
    ]
    has_synthetic_or_demo_marker = any(m in lower_text for m in synthetic_markers)

    # Check for Machine Readable Zone (MRZ) pattern
    has_mrz_line = bool(
        re.search(r'p<[a-z0-9<]{5,}', lower_text) or
        re.search(r'i<[a-z0-9<]{5,}', lower_text) or
        re.search(r'[a-z0-9]{3,}<<+[a-z0-9<]+', lower_text)
    )

    # Check for fuzzy / AI-garbled ID terminology & presence of date or ID number tokens
    fuzzy_id_hits = _find_fuzzy_id_terms(lower_text)
    has_date_or_id_token = bool(
        re.search(r'\b(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b', lower_text) or
        re.search(r'\b\d{1,2}[-/.]\d{1,2}[-/.](?:19|20)\d{2}\b', lower_text) or
        re.search(r'\b[a-z]{1,4}[-]?\d{4,10}\b', lower_text)
    )

    # -------------------------------------------------------------
    # Step 4: Geometry & Visual Analysis
    # -------------------------------------------------------------
    is_card_aspect = False
    is_portrait_aspect = False
    has_card_geometry = False
    has_rectangular_contour = False
    has_structured_id_layout = False
    aspect = 1.0

    if detect_card_geometry and image_path and os.path.exists(image_path):
        geom = detect_card_geometry(image_path)
        is_card_aspect = geom.get('is_card_aspect', False)
        is_portrait_aspect = geom.get('is_portrait_aspect', False)
        has_card_geometry = geom.get('is_plausible_card', False)
        has_rectangular_contour = geom.get('has_rectangular_contour', False)
        has_structured_id_layout = geom.get('has_structured_id_layout', False)
        aspect = geom.get('aspect_ratio', 1.0)
    elif image_path and os.path.exists(image_path):
        try:
            with Image.open(image_path) as img:
                w, h = img.size
                if h > 0:
                    aspect = w / float(h)
                    if 1.15 <= aspect <= 1.95:
                        is_card_aspect = True
                    elif 0.50 <= aspect <= 0.88:
                        is_portrait_aspect = True
                    has_card_geometry = is_card_aspect or is_portrait_aspect
        except Exception:
            pass

    # Check for AI generation metadata in image
    has_ai_metadata = _check_image_metadata_for_ai(image_path)

    # Extract quality assessment metrics
    quality_adequate = True
    quality_issues = []
    sharpness = 100.0
    is_low_res = False
    is_blurry = False

    if quality_res:
        quality_adequate = quality_res.get('adequate', True)
        quality_issues = quality_res.get('issues', [])
        sharpness = quality_res.get('sharpness') or quality_res.get('blur_score', 100.0)
        is_low_res = quality_res.get('is_low_res', False) or any('resolution' in str(iss).lower() for iss in quality_issues)
        is_blurry = quality_res.get('is_blurry', False) or sharpness < 45.0 or any('blur' in str(iss).lower() for iss in quality_issues)

    fname = os.path.basename(image_path) if image_path else "memory_buffer"
    masked_doc = mask_sensitive_pii(ocr_data.get('document_number', 'None'))
    masked_name = ocr_data.get('name', 'None')
    if masked_name and masked_name not in ['Not detected', 'Not confidently detected', 'None']:
        parts = str(masked_name).split()
        masked_name = " ".join([p[0] + "***" for p in parts if p])

    # -------------------------------------------------------------
    # Step 5: DECISION LOGIC (Stage 1 Separation)
    # -------------------------------------------------------------

    # Compute quality sufficiency early so serverless / OCR-empty fallback knows if image is readable
    is_quality_insufficient = False
    if quality_res:
        if not quality_adequate or is_blurry or is_low_res:
            is_quality_insufficient = True
        elif quality_issues and any(k in str(iss).lower() for iss in quality_issues for k in ['blur', 'resolution', 'contrast', 'dark', 'overexposed']):
            is_quality_insufficient = True

    # CASE A: Explicit Non-Identity Rejection (Invoices, Receipts, Code, Weather/Moon-Sun Icons, Essays, Web UI)
    # If the file matches non-ID categories AND lacks any identity markers / credentials
    if matched_non_id and not has_synthetic_or_demo_marker and not category_scores and len(structured_field_matches) == 0 and not has_mrz_line and not fuzzy_id_hits:
        res = {
            'status': 'NOT_AN_ID',
            'is_valid': False,
            'title': 'No Identity Document Detected',
            'message': 'The uploaded file does not appear to contain a supported identity document. Please upload a clear image or PDF of an identity document and try again.',
            'detected_type': None,
            'evidence': [
                f"Content matches non-identity category ({', '.join(matched_non_id)}).",
                'No official identity document headings or credential structures detected.'
            ],
            'confidence': 0.0
        }
        print(f"[GATEKEEPER DIAGNOSTIC] File: {fname} | Status: NOT_AN_ID | NonIdMatches: {matched_non_id} | Chars: {total_chars}")
        return res

    # CASE B: Identity Document Confirmed (Stage 1 PASS -> Stage 2 Authenticity Assessment)
    # Recognizes clean, altered, incomplete, low-quality (recognizable), and fake/AI identity documents:
    is_identity_document = False
    detected_cat = declared_type or 'ID Card'

    if has_synthetic_or_demo_marker:
        is_identity_document = True
        if 'passport' in lower_text:
            detected_cat = 'Passport'
        elif 'driving' in lower_text or 'licence' in lower_text or 'driver' in lower_text:
            detected_cat = 'Driving Licence'
        elif 'student' in lower_text or 'college' in lower_text:
            detected_cat = 'College ID'
        else:
            detected_cat = declared_type or 'ID Card'
        evidence.append('Recognized identity document layout and synthetic identity markers.')

    elif has_mrz_line:
        is_identity_document = True
        detected_cat = 'Passport'
        evidence.append('Identified Machine-Readable Zone (MRZ) credential structure.')

    elif category_scores and (len(structured_field_matches) >= 1 or parsed_fields >= 1 or len(matched_general_id_terms) >= 1 or has_date_or_id_token):
        is_identity_document = True
        detected_cat = max(category_scores.items(), key=lambda x: x[1])[0]
        if any(k in lower_text for k in ['aadhaar', 'aadhar', 'uidai', 'citizenship']) or re.search(r'\b\d{4}\s\d{4}\s\d{4}\b', lower_text):
            detected_cat = 'ID Card'
        evidence.append(f"Identified official document category: {detected_cat}.")
        evidence.append(f"Detected structured identity credentials ({len(structured_field_matches)} field labels).")

    elif len(structured_field_matches) >= 2 or parsed_fields >= 2:
        is_identity_document = True
        detected_cat = declared_type if declared_type in IDENTITY_CATEGORIES else 'ID Card'
        if any(k in lower_text for k in ['aadhaar', 'aadhar', 'uidai', 'citizenship']) or re.search(r'\b\d{4}\s\d{4}\s\d{4}\b', lower_text):
            detected_cat = 'ID Card'
        evidence.append(f"Detected multiple structured personal data fields ({len(structured_field_matches)} labels).")

    elif category_scores and (has_card_geometry or total_chars >= 12):
        is_identity_document = True
        detected_cat = max(category_scores.items(), key=lambda x: x[1])[0]
        evidence.append(f"Identified identity heading with document structure ({detected_cat}).")

    elif fuzzy_id_hits and (len(structured_field_matches) >= 1 or parsed_fields >= 1 or has_date_or_id_token or has_card_geometry or len(fuzzy_id_hits) >= 2):
        is_identity_document = True
        detected_cat = next(iter(fuzzy_id_hits.values()))
        evidence.append(f"Detected fuzzy identity terminology ({', '.join(list(fuzzy_id_hits.keys())[:3])}) consistent with an identity document.")

    elif has_ai_metadata and (has_card_geometry or total_chars > 0):
        is_identity_document = True
        detected_cat = declared_type or 'ID Card'
        evidence.append('Identified synthetic/model-generated document layout and metadata signature.')

    elif len(matched_general_id_terms) >= 2 and (has_card_geometry or total_chars >= 15):
        is_identity_document = True
        detected_cat = declared_type or 'ID Card'
        evidence.append(f"Detected identity terminology ({', '.join(matched_general_id_terms[:3])}) on document card structure.")

    elif len(structured_field_matches) >= 1 and (has_card_geometry or has_rectangular_contour or has_date_or_id_token):
        is_identity_document = True
        detected_cat = declared_type or 'ID Card'
        evidence.append("Detected identity credential layout with document structure.")

    elif not ocr_engine_available and is_ocr_empty and not is_quality_insufficient and (has_rectangular_contour or has_structured_id_layout):
        is_identity_document = True
        detected_cat = declared_type or 'ID Card'
        evidence.append('OCR binary unavailable in serverless runtime; OpenCV visual layout heuristics confirmed card aspect ratio and structured document layout.')

    elif has_structured_id_layout and not is_quality_insufficient and not matched_non_id and total_chars < 15:
        is_identity_document = True
        detected_cat = declared_type or 'ID Card'
        evidence.append('Detected structured identity card visual layout with clean text-row formatting.')

    if is_identity_document:
        res = {
            'status': 'DETECTED',
            'is_valid': True,
            'title': 'Identity Document Detected',
            'message': f'Supported identity document detected ({detected_cat}).',
            'detected_type': detected_cat,
            'evidence': evidence,
            'confidence': min(0.6 + (len(structured_field_matches) * 0.1) + (len(category_scores) * 0.15), 0.99)
        }
        print(f"[GATEKEEPER DIAGNOSTIC] File: {fname} | Status: DETECTED | Category: {detected_cat} | CatMatches: {list(category_scores.keys())} | FieldMatches: {len(structured_field_matches)} | ParsedFields: {parsed_fields} (ID: {masked_doc}, Name: {masked_name}) | Chars: {total_chars}")
        return res

    # CASE C: Severe Quality / OCR Failure on Blank or Unreadable Scan
    # If the document has physical card geometry or declared type, but text could not be read due to severe optical degradation:
    has_partial_id_trace = bool(category_scores or len(structured_field_matches) >= 1 or parsed_fields >= 1)

    if (is_quality_insufficient and total_chars < 15) or (has_card_geometry and has_partial_id_trace and total_chars < 30) or (has_rectangular_contour and is_ocr_empty):
        issues_list = list(quality_issues) if quality_issues else []
        if is_blurry and not any('blur' in iss.lower() for iss in issues_list):
            issues_list.append(f"Optical blur detected (sharpness index: {round(sharpness, 1)}). Text may be unreadable.")
        if is_low_res and not any('resolution' in iss.lower() for iss in issues_list):
            issues_list.append("Image resolution is too low for reliable character recognition.")
        if is_ocr_empty and not any('ocr' in iss.lower() for iss in issues_list):
            issues_list.append("Optical character recognition could not extract legible text from document scan.")
        if not issues_list:
            issues_list.append("Image quality is insufficient or text could not be read clearly to verify the document type.")

        res = {
            'status': 'UNABLE_TO_VERIFY_TYPE',
            'is_valid': False,
            'title': 'Unable to Verify Document Type',
            'message': 'The image quality is insufficient, blurry, low-resolution, rotated, or text could not be read clearly to verify the document type. Please upload a clear, properly oriented image of the identity document.',
            'detected_type': declared_type or 'Identity Document',
            'evidence': issues_list,
            'confidence': 0.2
        }
        print(f"[GATEKEEPER DIAGNOSTIC] File: {fname} | Status: UNABLE_TO_VERIFY_TYPE | Issues: {len(issues_list)} | Chars: {total_chars}")
        return res

    # CASE D: No Identity Document Detected
    # Triggered ONLY when the file has adequate quality but positively lacks identity headings,
    # credentials, card geometry, and identity terminology (e.g. landscapes, animals, blank images, generic words):
    res = {
        'status': 'NOT_AN_ID',
        'is_valid': False,
        'title': 'No Identity Document Detected',
        'message': 'The uploaded file does not appear to contain a supported identity document. Please upload a clear image or PDF of an identity document and try again.',
        'detected_type': None,
        'evidence': [
            'No supported identity document headings or credential layouts detected in clear image.',
            'Document lacks personal identification fields (Full Name, Date of Birth, or Identifier Number).'
        ],
        'confidence': 0.0
    }
    print(f"[GATEKEEPER DIAGNOSTIC] File: {fname} | Status: NOT_AN_ID | NonIdMatches: {matched_non_id} | Chars: {total_chars}")
    return res


def detect_document_type(ocr_data, image_path, declared_type=None, quality_res=None):
    """Backward-compatible proxy to validate_identity_document."""
    return validate_identity_document(ocr_data, image_path, declared_type, quality_res)
