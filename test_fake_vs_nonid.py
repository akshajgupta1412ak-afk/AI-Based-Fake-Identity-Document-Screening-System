"""
====================================================================
Comprehensive Test Suite: Fake Identity Detection vs Non-Identity Rejection
Tests Stage 1 (Identity Document Detection) and Stage 2 (Authenticity & Risk Assessment)
using neutral filenames (NO filename-based hardcoding) and synthetic test fixtures.

Covers all 8 required scenarios plus Stage 1/Stage 2 separation & serverless parity:
  1. Synthetic AI-generated fake identity document -> Fake Identity Detected
  2. Synthetic altered/tampered identity document -> Fake Identity Detected
  3. Incomplete identity document -> Identity Document Detected - Requires Verification
  4. Random photograph (landscape/nature) -> No Identity Document Detected
  5. Random unrelated screenshot (web/code UI) -> No Identity Document Detected
  6. Unrelated PDF (essay/invoice) -> No Identity Document Detected
  7. Complete valid-structure identity document -> Identity Document Detected - Likely Genuine
  8. Low-quality identity document with recognizable structure -> Identity Document Detected - Requires Verification
====================================================================
"""

import io
import os
import re
import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter, PngImagePlugin
from pypdf import PdfWriter
from app import app
from utils.doc_type_detection import validate_identity_document
from utils.ocr import extract_document_fields
from utils.image_analysis import check_image_quality, screen_image_tampering
from utils.ai_detection import detect_ai_synthetic_indicators
from utils.validation import validate_document_data
from utils.risk_score import calculate_risk_score


def _get_font(size=20):
    try:
        return ImageFont.truetype("arial.ttf", size)
    except Exception:
        return ImageFont.load_default()


def _extract_score(html):
    m = re.search(r'(\d+)\s*<span[^>]*>\s*/\s*100</span>', html)
    return int(m.group(1)) if m else -1


def _build_card_image(lines, size=(850, 540), bg_color=(244, 246, 250), border_color=(30, 58, 138),
                      wobbly=False, add_noise=False, add_spliced_patch=False, metadata=None,
                      blur_radius=0.0, darken=1.0):
    """Renders a realistic neutral synthetic identity card image in memory."""
    img = Image.new("RGB", size, color=(20, 24, 34))
    draw = ImageDraw.Draw(img)

    # Outer card body
    margin = 20
    draw.rectangle([margin, margin, size[0] - margin, size[1] - margin],
                   fill=bg_color, outline=border_color, width=3)
    # Header banner
    draw.rectangle([margin, margin, size[0] - margin, margin + 62], fill=border_color)
    # Left portrait placeholder box
    draw.rectangle([42, 110, 205, 315], fill=(215, 222, 232), outline=(100, 116, 139), width=2)
    # Draw simple neutral silhouette inside portrait box
    draw.ellipse([95, 145, 152, 202], fill=(148, 163, 184))
    draw.rectangle([78, 212, 169, 295], fill=(148, 163, 184))

    font_title = _get_font(22)
    font_body = _get_font(19)

    if lines:
        draw.text((42, margin + 18), lines[0], fill=(255, 255, 255), font=font_title)

    y = 115
    for idx, line in enumerate(lines[1:], start=1):
        if wobbly:
            # Render character-by-character with vertical wobble simulating AI glyph drift
            cx = 230
            for ch_i, ch in enumerate(line):
                dy = int(6 * np.sin(ch_i * 0.9 + idx))
                draw.text((cx, y + dy), ch, fill=(15, 23, 42), font=font_body)
                cx += 11
        else:
            draw.text((230, y), line, fill=(15, 23, 42), font=font_body)
        y += 42

    if add_spliced_patch:
        # Simulate genuine copy-paste tampering: compress base card to JPEG Q=70,
        # then paste an uncompressed high-contrast patch with sharp edit border over ID zone
        tmp_jpg = io.BytesIO()
        img.save(tmp_jpg, format="JPEG", quality=70)
        tmp_jpg.seek(0)
        img = Image.open(tmp_jpg).convert("RGB")
        draw = ImageDraw.Draw(img)
        draw.rectangle([225, 190, 595, 248], fill=(255, 255, 255), outline=(45, 55, 72), width=2)
        draw.text((235, 206), "Document ID: ALTERED-998811", fill=(185, 28, 28), font=font_body)

    if add_noise:
        arr = np.array(img, dtype=np.int16)
        rng = np.random.default_rng(77)
        noise = rng.normal(0, 18, arr.shape).astype(np.int16)
        arr = np.clip(arr + noise, 0, 255).astype(np.uint8)
        img = Image.fromarray(arr)

    if blur_radius > 0:
        img = img.filter(ImageFilter.GaussianBlur(radius=blur_radius))

    if darken < 1.0:
        arr = np.array(img, dtype=np.float32) * darken
        img = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))

    buf = io.BytesIO()
    if metadata:
        pnginfo = PngImagePlugin.PngInfo()
        for k, v in metadata.items():
            pnginfo.add_text(k, v)
        img.save(buf, format="PNG", pnginfo=pnginfo)
    else:
        img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def _create_unrelated_pdf(text_lines):
    """Creates a searchable PDF with non-identity text."""
    body = " ".join(text_lines).replace("(", "").replace(")", "")
    pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
        b"4 0 obj << /Length " + str(len(body) + 50).encode("utf-8") + b" >> stream\n"
        b"BT /F1 12 Tf 50 700 Td (" + body.encode("utf-8") + b") Tj ET\nendstream\nendobj\n"
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000244 00000 n \n0000000350 00000 n \n"
        b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n430\n%%EOF\n"
    )
    return io.BytesIO(pdf)


def run_suite():
    print("=" * 72)
    print("RUNNING FAKE IDENTITY VS NON-IDENTITY CLASSIFICATION SUITE")
    print("=" * 72)

    client = app.test_client()

    # ------------------------------------------------------------------
    # CASE 1: Synthetic AI-generated fake identity document (neutral filename!)
    # ------------------------------------------------------------------
    ai_buf = _build_card_image(
        lines=[
            "PASSPROT // REPUBLIC OF DEMO",
            "Full Name: Jordan Vance",
            "Document ID: 77777777",
            "Date of Birth: 1994-03-18",
            "Issue Date: 2022-05-01",
            "Expiry Date: 2032-05-01",
            "Authority: Gvvvernment Rrreeepubliccc"
        ],
        wobbly=True,
        add_noise=True,
        metadata={"Software": "Stable Diffusion AI Generator"}
    )
    ai_bytes = ai_buf.getvalue()
    res1 = client.post("/upload", data={
        "document_type": "Passport",
        "document_file": (ai_buf, "upload_doc_alpha.png")
    }, follow_redirects=True)
    html1 = res1.data.decode("utf-8", errors="ignore")
    score1 = _extract_score(html1)
    assert "No Identity Document Detected" not in html1, "Case 1 FAIL: AI fake ID was wrongly rejected as 'No Identity Document Detected'!"
    assert "Fake Identity Document Detected" in html1, f"Case 1 FAIL: Expected 'Fake Identity Document Detected', got score={score1}"
    assert score1 >= 56, f"Case 1 FAIL: Expected score >= 56, got {score1}"
    print(f"[PASS] Case 1: Synthetic AI-generated fake ID -> Fake Identity Document Detected ({score1}/100)")

    # ------------------------------------------------------------------
    # CASE 2: Synthetic altered / tampered identity document (neutral filename!)
    # ------------------------------------------------------------------
    alt_buf = _build_card_image(
        lines=[
            "NATIONAL IDENTITY CARD // SAMPLE ONLY",
            "Full Name: Elena Rostova",
            "Document ID: ID901234",
            "Date of Birth: 1991-07-11",
            "Issue Date: 2020-02-14",
            "Expiry Date: 2030-02-14",
        ],
        add_spliced_patch=True
    )
    res2 = client.post("/upload", data={
        "document_type": "ID Card",
        "document_file": (alt_buf, "upload_doc_beta.png")
    }, follow_redirects=True)
    html2 = res2.data.decode("utf-8", errors="ignore")
    score2 = _extract_score(html2)
    assert "No Identity Document Detected" not in html2, "Case 2 FAIL: Altered ID wrongly rejected as No ID!"
    assert "Fake Identity Document Detected" in html2, f"Case 2 FAIL: Expected 'Fake Identity Document Detected', got score={score2}"
    assert score2 >= 56, f"Case 2 FAIL: Expected score >= 56, got {score2}"
    print(f"[PASS] Case 2: Synthetic altered identity document -> Fake Identity Document Detected ({score2}/100)")

    # ------------------------------------------------------------------
    # CASE 3: Incomplete identity document (missing DOB / ID No)
    # ------------------------------------------------------------------
    inc_buf = _build_card_image(
        lines=[
            "NATIONAL IDENTITY CARD // SAMPLE ONLY",
            "Full Name: Priya Sharma",
            "Issuing Authority: Regional Civil Registry",
            "Nationality: Demo Citizen"
        ]
    )
    res3 = client.post("/upload", data={
        "document_type": "ID Card",
        "document_file": (inc_buf, "upload_doc_gamma.png")
    }, follow_redirects=True)
    html3 = res3.data.decode("utf-8", errors="ignore")
    score3 = _extract_score(html3)
    assert "No Identity Document Detected" not in html3, "Case 3 FAIL: Incomplete ID wrongly rejected as No ID!"
    assert "Fake Identity Document Detected" not in html3, f"Case 3 FAIL: Incomplete ID falsely labeled Fake! (score={score3})"
    assert "Identity Document Detected – Requires Verification" in html3, "Case 3 FAIL: Expected 'Identity Document Detected – Requires Verification'"
    assert 26 <= score3 <= 55, f"Case 3 FAIL: Expected score 26-55, got {score3}"
    print(f"[PASS] Case 3: Incomplete identity document -> Identity Document Detected – Requires Verification ({score3}/100)")

    # ------------------------------------------------------------------
    # CASE 4: Random photograph (landscape / outdoor photo)
    # ------------------------------------------------------------------
    arr_photo = np.zeros((600, 900, 3), dtype=np.uint8)
    for y in range(320):
        arr_photo[y, :, 0] = 90 + (y // 4)
        arr_photo[y, :, 1] = 160 + (y // 5)
        arr_photo[y, :, 2] = 240
    rng = np.random.default_rng(11)
    arr_photo[320:, :, :] = rng.integers(35, 125, (280, 900, 3), dtype=np.uint8)
    photo_buf = io.BytesIO()
    Image.fromarray(arr_photo).save(photo_buf, format="JPEG", quality=85)
    photo_buf.seek(0)
    res4 = client.post("/upload", data={
        "document_type": "ID Card",
        "document_file": (photo_buf, "random_upload_4.jpg")
    }, follow_redirects=True)
    html4 = res4.data.decode("utf-8", errors="ignore")
    assert "No Identity Document Detected" in html4, "Case 4 FAIL: Random landscape photo was NOT rejected!"
    assert "Fake Identity Document Detected" not in html4
    print("[PASS] Case 4: Random photograph -> No Identity Document Detected")

    # ------------------------------------------------------------------
    # CASE 5: Random unrelated screenshot (web UI / software code)
    # ------------------------------------------------------------------
    ui_img = Image.new("RGB", (1024, 640), color=(248, 250, 252))
    d_ui = ImageDraw.Draw(ui_img)
    f_ui = _get_font(18)
    d_ui.rectangle([0, 0, 1024, 52], fill=(15, 23, 42))
    d_ui.text((24, 16), "https://example-shop.com/dashboard   Sign In   Create Account   Cart", fill=(255, 255, 255), font=f_ui)
    d_ui.text((40, 100), "Welcome back! Manage your cookie settings, privacy policy, and terms of service.", fill=(30, 41, 59), font=f_ui)
    d_ui.text((40, 145), "Add to Cart | Checkout | Subscribe Now for weekly product alerts.", fill=(30, 41, 59), font=f_ui)
    ui_buf = io.BytesIO()
    ui_img.save(ui_buf, format="PNG")
    ui_buf.seek(0)
    res5 = client.post("/upload", data={
        "document_type": "ID Card",
        "document_file": (ui_buf, "random_upload_5.png")
    }, follow_redirects=True)
    html5 = res5.data.decode("utf-8", errors="ignore")
    assert "No Identity Document Detected" in html5, "Case 5 FAIL: Website screenshot was NOT rejected!"
    print("[PASS] Case 5: Random website screenshot -> No Identity Document Detected")

    # ------------------------------------------------------------------
    # CASE 6: Unrelated PDF (research essay / invoice)
    # ------------------------------------------------------------------
    pdf_buf = _create_unrelated_pdf([
        "Abstract: A Comprehensive Review of Renewable Solar Microgrids.",
        "Introduction: In this journal article we evaluate battery storage.",
        "Conclusion: Further bibliography and references are listed below."
    ])
    res6 = client.post("/upload", data={
        "document_type": "Certificate",
        "document_file": (pdf_buf, "random_upload_6.pdf")
    }, follow_redirects=True)
    html6 = res6.data.decode("utf-8", errors="ignore")
    assert "No Identity Document Detected" in html6, "Case 6 FAIL: Unrelated essay PDF was NOT rejected!"
    print("[PASS] Case 6: Unrelated PDF -> No Identity Document Detected")

    # ------------------------------------------------------------------
    # CASE 7: Supported identity-document sample with complete fields
    #         (including JPEG compression check -> must NOT trigger AI false positive!)
    # ------------------------------------------------------------------
    clean_buf = _build_card_image(
        lines=[
            "REPUBLIC OF DEMO // NATIONAL IDENTITY CARD",
            "Full Name: Lucas Bennett",
            "Document ID: BEN994821",
            "Date of Birth: 1993-11-04",
            "Issue Date: 2021-06-12",
            "Expiry Date: 2031-06-12",
            "Gender: Male"
        ]
    )
    # Save as JPEG Q=85 to confirm normal compression doesn't trigger AI/tampering flags
    clean_jpg = io.BytesIO()
    Image.open(clean_buf).convert("RGB").save(clean_jpg, format="JPEG", quality=85)
    clean_jpg.seek(0)
    res7 = client.post("/upload", data={
        "document_type": "ID Card",
        "document_file": (clean_jpg, "upload_doc_delta.jpg")
    }, follow_redirects=True)
    html7 = res7.data.decode("utf-8", errors="ignore")
    score7 = _extract_score(html7)
    assert "No Identity Document Detected" not in html7
    assert "Identity Document Detected – Likely Genuine" in html7, f"Case 7 FAIL: Expected Likely Genuine, got score={score7}"
    assert score7 <= 25, f"Case 7 FAIL: Complete clean compressed ID scored {score7} (>25)"
    print(f"[PASS] Case 7: Complete clean compressed ID -> Identity Document Detected – Likely Genuine ({score7}/100)")

    # ------------------------------------------------------------------
    # CASE 8: Low-quality identity-document sample with recognizable structure
    # ------------------------------------------------------------------
    lowq_buf = _build_card_image(
        lines=[
            "PASSPORT // DEMO TRAVEL DOCUMENT",
            "Full Name: Maya Lin",
            "Passport No: P8839201",
            "Date of Birth: 1997-09-22",
            "Expiry Date: 2029-09-22"
        ],
        blur_radius=1.2,
        darken=0.38
    )
    res8 = client.post("/upload", data={
        "document_type": "Passport",
        "document_file": (lowq_buf, "upload_doc_epsilon.png")
    }, follow_redirects=True)
    html8 = res8.data.decode("utf-8", errors="ignore")
    score8 = _extract_score(html8)
    assert "No Identity Document Detected" not in html8, "Case 8 FAIL: Recognizable low-quality ID rejected as No ID!"
    assert "Fake Identity Document Detected" not in html8, f"Case 8 FAIL: Low-quality ID falsely labeled Fake! (score={score8})"
    assert "Identity Document Detected – Requires Verification" in html8, f"Case 8 FAIL: Expected Requires Verification, got score={score8}"
    assert 26 <= score8 <= 55, f"Case 8 FAIL: Expected score 26-55, got {score8}"
    print(f"[PASS] Case 8: Recognizable low-quality ID -> Identity Document Detected – Requires Verification ({score8}/100)")

    # ------------------------------------------------------------------
    # BONUS CHECK: Stage 1 & Stage 2 unit check in Serverless (no-OCR) mode
    # ------------------------------------------------------------------
    tmp_serverless_ai = "tmp_serverless_ai_test.png"
    with open(tmp_serverless_ai, "wb") as f:
        f.write(ai_bytes)
    try:
        # Simulate Vercel environment where OCR binary is absent (raw_text='', ocr_engine_available=False)
        sim_ocr = {
            "raw_text": "",
            "is_ocr_empty": True,
            "ocr_engine_available": False,
            "ocr_status": "NOT VERIFIED",
            "ocr_penalty": 5,
            "name": "Not confidently detected",
            "document_number": "Not confidently detected",
            "dob": "Not confidently detected",
            "issue_date": "Not confidently detected",
            "expiry_date": "Not confidently detected",
            "gender": "Not confidently detected"
        }
        q_res = check_image_quality(tmp_serverless_ai)
        gk = validate_identity_document(sim_ocr, tmp_serverless_ai, declared_type="Passport", quality_res=q_res)
        assert gk["status"] == "DETECTED" and gk["is_valid"] is True, f"Serverless Stage 1 failed: {gk}"
        val_res = validate_document_data(sim_ocr, "Passport")
        img_res = screen_image_tampering(tmp_serverless_ai)
        ai_res = detect_ai_synthetic_indicators(tmp_serverless_ai, sim_ocr)
        risk_res = calculate_risk_score(sim_ocr, val_res, img_res, ai_res, {"status": "NEW"}, q_res)
        assert risk_res["status_label"] == "Fake Identity Document Detected" and risk_res["score"] >= 56, f"Serverless Stage 2 failed: {risk_res['status_label']} ({risk_res['score']})"
        print(f"[PASS] Case 9 (Serverless No-OCR Simulation): AI fake ID -> Stage 1 DETECTED -> Stage 2 Fake Identity Document Detected ({risk_res['score']}/100)")
    finally:
        if os.path.exists(tmp_serverless_ai):
            os.remove(tmp_serverless_ai)

    # ------------------------------------------------------------------
    # CASE 10: Edge-to-Edge Driving Licence JPEG in Serverless (No-OCR) Mode
    #          vs Random Landscape JPEG in Serverless (No-OCR) Mode
    # ------------------------------------------------------------------
    tmp_edge_dl = "tmp_edge_to_edge_dl.jpg"
    tmp_edge_land = "tmp_serverless_landscape.jpg"
    try:
        edge_img = Image.new("RGB", (850, 540), color=(238, 244, 248))
        edraw = ImageDraw.Draw(edge_img)
        edraw.rectangle([0, 0, 850, 58], fill=(28, 64, 128))
        edraw.text((28, 16), "INDIAN UNION DRIVING LICENCE", fill=(255, 255, 255), font=_get_font(22))
        edraw.rectangle([28, 86, 185, 285], fill=(205, 214, 226), outline=(90, 105, 125), width=2)
        edraw.ellipse([75, 115, 138, 178], fill=(170, 145, 130))
        edraw.rectangle([58, 185, 155, 275], fill=(70, 90, 120))
        dl_rows = [
            "DL No : MH12 20210049182",
            "Name  : ROHAN SHARMA",
            "DOB   : 14/08/1995",
            "Issue : 10/03/2021",
            "Valid : 09/03/2041",
            "Class : LMV / MCWG",
        ]
        for idx, line_txt in enumerate(dl_rows):
            edraw.text((215, 92 + idx * 42), line_txt, fill=(18, 24, 34), font=_get_font(20))
        # High-contrast spliced patch on the DL number to simulate tampering
        edraw.rectangle([295, 86, 560, 124], fill=(255, 255, 255), outline=(220, 38, 38), width=1)
        edraw.text((302, 92), "DL99 99990011223", fill=(0, 0, 0), font=_get_font(21))
        exif = edge_img.getexif()
        exif[0x0131] = "Stable Diffusion Forge"
        edge_img.save(tmp_edge_dl, format="JPEG", quality=92, exif=exif)

        sim_no_ocr = {
            "raw_text": "",
            "is_ocr_empty": True,
            "ocr_engine_available": False,
            "ocr_status": "NOT VERIFIED",
            "ocr_penalty": 5,
            "name": "Not confidently detected",
            "document_number": "Not confidently detected",
            "dob": "Not confidently detected",
            "issue_date": "Not confidently detected",
            "expiry_date": "Not confidently detected",
            "gender": "Not confidently detected",
        }
        q_edge = check_image_quality(tmp_edge_dl)
        gk_edge = validate_identity_document(sim_no_ocr, tmp_edge_dl, declared_type="Driving Licence", quality_res=q_edge)
        assert gk_edge["status"] == "DETECTED" and gk_edge["is_valid"] is True, f"Case 10 FAIL: Edge-to-edge DL blocked at Stage 1: {gk_edge}"
        val_edge = validate_document_data(sim_no_ocr, "Driving Licence")
        img_edge = screen_image_tampering(tmp_edge_dl)
        ai_edge = detect_ai_synthetic_indicators(tmp_edge_dl, sim_no_ocr)
        risk_edge = calculate_risk_score(sim_no_ocr, val_edge, img_edge, ai_edge, {"status": "NEW"}, q_edge)
        assert risk_edge["status_label"] == "Fake Identity Document Detected" and risk_edge["score"] >= 56, (
            f"Case 10 FAIL: Expected Fake Identity Document Detected, got {risk_edge['status_label']} ({risk_edge['score']})"
        )

        # Confirm random landscape stays rejected in serverless no-OCR mode
        arr_land = np.zeros((540, 850, 3), dtype=np.uint8)
        for y in range(270):
            arr_land[y, :, 0] = 90 + (y // 4)
            arr_land[y, :, 1] = 160 + (y // 5)
            arr_land[y, :, 2] = 240
        rng_land = np.random.default_rng(19)
        arr_land[270:, :, :] = rng_land.integers(35, 130, (270, 850, 3), dtype=np.uint8)
        Image.fromarray(arr_land).save(tmp_edge_land, format="JPEG", quality=90)
        q_land = check_image_quality(tmp_edge_land)
        gk_land = validate_identity_document(sim_no_ocr, tmp_edge_land, declared_type="Driving Licence", quality_res=q_land)
        assert gk_land["status"] == "NOT_AN_ID" and gk_land["is_valid"] is False, f"Case 10 FAIL: Landscape falsely passed Stage 1: {gk_land}"
        print(f"[PASS] Case 10 (Edge-to-Edge DL Serverless): DL -> DETECTED -> Fake Identity Document Detected ({risk_edge['score']}/100); Landscape -> NOT_AN_ID")
    finally:
        for p in (tmp_edge_dl, tmp_edge_land):
            if os.path.exists(p):
                os.remove(p)

    # ------------------------------------------------------------------
    # CASE 11: Compact Textured 516x327 RGBA Driving Licence in Serverless Mode
    # ------------------------------------------------------------------
    tmp_small_dl = "tmp_small_textured_dl.png"
    try:
        arr_bg = np.zeros((327, 516, 4), dtype=np.uint8)
        for y in range(327):
            arr_bg[y, :, 0] = 225 + (y % 18) // 2
            arr_bg[y, :, 1] = 232 + ((y * 2) % 14) // 2
            arr_bg[y, :, 2] = 240
            arr_bg[y, :, 3] = 255
        small_dl = Image.fromarray(arr_bg, mode="RGBA")
        sdraw = ImageDraw.Draw(small_dl)
        sdraw.rectangle([0, 0, 516, 38], fill=(32, 68, 128, 255))
        sdraw.text((16, 10), "INDIAN UNION DRIVING LICENCE", fill=(255, 255, 255, 255), font=_get_font(15))
        sdraw.rectangle([16, 58, 118, 190], fill=(195, 206, 222, 255), outline=(85, 100, 120, 255), width=2)
        small_rows = [
            "DL No : MH14 20200012345",
            "Name  : VIKRAM PATEL",
            "DOB   : 19/05/1994",
            "Issue : 04/02/2020",
            "Valid : 03/02/2040",
            "Class : LMV / MCWG",
            "Auth  : RTO PUNE MH14",
        ]
        for idx, line_txt in enumerate(small_rows):
            sdraw.text((134, 54 + idx * 32), line_txt, fill=(18, 24, 34, 255), font=_get_font(13))
        pnginfo = PngImagePlugin.PngInfo()
        pnginfo.add_text("Software", "ComfyUI AI Generator")
        small_dl.save(tmp_small_dl, format="PNG", pnginfo=pnginfo)

        sim_serverless = {
            "raw_text": "",
            "is_ocr_empty": True,
            "ocr_engine_available": False,
            "ocr_status": "NOT VERIFIED",
            "ocr_penalty": 5,
            "ocr_details": "OCR engine unavailable in serverless environment. Document visual structure analyzed via OpenCV.",
            "name": "Not confidently detected",
            "document_number": "Not confidently detected",
            "dob": "Not confidently detected",
            "issue_date": "Not confidently detected",
            "expiry_date": "Not confidently detected",
            "gender": "Not confidently detected",
        }
        q_small = check_image_quality(tmp_small_dl)
        gk_small = validate_identity_document(sim_serverless, tmp_small_dl, declared_type="Driving Licence", quality_res=q_small)
        assert gk_small["status"] == "DETECTED" and gk_small["is_valid"] is True, f"Case 11 FAIL: Compact DL blocked at Stage 1: {gk_small}"
        val_small = validate_document_data(sim_serverless, "Driving Licence")
        img_small = screen_image_tampering(tmp_small_dl)
        ai_small = detect_ai_synthetic_indicators(tmp_small_dl, sim_serverless)
        risk_small = calculate_risk_score(sim_serverless, val_small, img_small, ai_small, {"status": "NEW"}, q_small)
        assert risk_small["status_label"] == "Fake Identity Document Detected" and risk_small["score"] >= 56, (
            f"Case 11 FAIL: Expected Fake Identity Document Detected, got {risk_small['status_label']} ({risk_small['score']})"
        )
        print(f"[PASS] Case 11 (Compact 516x327 Textured DL Serverless): Stage 1 DETECTED -> Fake Identity Document Detected ({risk_small['score']}/100)")
    finally:
        if os.path.exists(tmp_small_dl):
            os.remove(tmp_small_dl)

    print("\n" + "=" * 72)
    print("ALL 11 FAKE-VS-NONID & SEPARATION TESTS PASSED WITH ZERO ERRORS!")
    print("=" * 72)


if __name__ == "__main__":
    run_suite()
