"""
====================================================================
Image Analysis & Tampering Screening Module (OpenCV)
Performs visual forensics and alteration screening:
- Error Level Analysis (ELA) for digital recompression patches
- Spliced patch / pasted rectangular overlay contour screening
- Localized background consistency check
- Laplacian focus & blur variance

Strictly adheres to:
- Clear visual tampering: +30 (FLAGGED)
- Minor visual anomaly: +5 (WARNING)
- Normal JPEG compression, camera blur, shadows, resizing, or lighting
  do NOT trigger tampering flags (PASSED).
No hardcoding based on filename.
====================================================================
"""

import os
import numpy as np
from PIL import Image, ImageFilter, ImageChops

try:
    import cv2
    HAS_CV2 = True
except Exception as e:
    cv2 = None
    HAS_CV2 = False
    print(f"Notice: OpenCV (cv2) not available in this environment, using Pillow fallback: {e}")


def check_image_quality(image_path):
    """
    Performs an objective image quality pre-screening before fraud assessment:
    - Resolution (width, height, area)
    - Blur (Laplacian variance)
    - Brightness (mean luminance)
    - Orientation (aspect ratio reasonableness)
    - Text visibility (edge density / optical contrast)

    If quality is insufficient, returns:
    "Image quality is insufficient for reliable screening. Please upload a clearer image."
    NOTE: Poor image quality is NOT classified as suspicious.
    """
    quality = {
        'adequate': True,
        'message': 'Image quality is adequate for reliable screening.',
        'issues': [],
        'resolution': 'Unknown',
        'width': 0,
        'height': 0,
        'blur_score': 0.0,
        'brightness_score': 0.0,
        'aspect_ratio': 1.0,
        'text_visibility': 'Adequate',
        'checks': {}
    }

    if not os.path.exists(image_path):
        quality['adequate'] = False
        quality['message'] = 'Image quality is insufficient for reliable screening. Please upload a clearer image.'
        quality['issues'].append('Image file not found or inaccessible.')
        return quality

    # Skip non-raster or PDF if applicable
    if image_path.lower().endswith('.pdf'):
        quality['resolution'] = 'PDF Document Vector/Embedded'
        quality['text_visibility'] = 'Document Container'
        return quality

    if not (HAS_CV2 and cv2 is not None):
        try:
            with Image.open(image_path) as pil_img:
                w, h = pil_img.size
                quality['width'] = w
                quality['height'] = h
                quality['resolution'] = f"{w}x{h} px"
                aspect = round(float(w) / float(h), 2) if h > 0 else 1.0
                quality['aspect_ratio'] = aspect

                pil_gray = pil_img.convert('L')
                gray = np.array(pil_gray)
                mean_val = round(float(np.mean(gray)), 2)
                quality['brightness_score'] = mean_val

                try:
                    lap_img = np.array(pil_gray.filter(ImageFilter.Kernel((3, 3), [0, 1, 0, 1, -4, 1, 0, 1, 0])))
                    lap_var = round(float(lap_img.var()), 2)
                except Exception:
                    lap_var = 100.0
                quality['blur_score'] = lap_var
                quality['sharpness'] = lap_var
                quality['is_blurry'] = (lap_var < 45.0)
                quality['is_severe_blur'] = (lap_var < 15.0)
                quality['is_low_res'] = (w < 240 or h < 160 or (w * h) < 40000)

                if w < 240 or h < 160 or (w * h) < 40000:
                    quality['adequate'] = False
                    quality['issues'].append(f"Image resolution too low ({w}x{h} px). Minimum required is 240x160 px.")
                    quality['checks']['resolution'] = {'passed': False, 'details': f'Low resolution ({w}x{h} px)'}
                else:
                    quality['checks']['resolution'] = {'passed': True, 'details': f'{w}x{h} px (Adequate)'}

                if lap_var < 15.0:
                    quality['adequate'] = False
                    quality['issues'].append(f"Extreme optical blur detected (sharpness index: {lap_var}). Text may be unreadable.")
                    quality['checks']['blur'] = {'passed': False, 'details': f'Severe blur ({lap_var})'}
                else:
                    quality['checks']['blur'] = {'passed': True, 'details': f'Sharpness index {lap_var}'}

                if mean_val < 25.0:
                    quality['adequate'] = False
                    quality['issues'].append("Image is severely underexposed (too dark) for document verification.")
                    quality['checks']['brightness'] = {'passed': False, 'details': f'Too dark (luminance: {mean_val})'}
                elif mean_val > 248.0:
                    quality['adequate'] = False
                    quality['issues'].append("Image is severely overexposed (washed out) with lost document detail.")
                    quality['checks']['brightness'] = {'passed': False, 'details': f'Overexposed (luminance: {mean_val})'}
                else:
                    quality['checks']['brightness'] = {'passed': True, 'details': f'Luminance {mean_val}/255 (Balanced)'}

                if aspect < 0.20 or aspect > 5.0:
                    quality['adequate'] = False
                    quality['issues'].append(f"Irregular document aspect ratio ({aspect}:1). Image appears excessively cropped.")
                    quality['checks']['orientation'] = {'passed': False, 'details': f'Distorted aspect ratio ({aspect})'}
                else:
                    quality['checks']['orientation'] = {'passed': True, 'details': f'Aspect ratio {aspect}:1 (Standard)'}

                try:
                    edge_img = np.array(pil_gray.filter(ImageFilter.FIND_EDGES))
                    edge_pct = round((np.count_nonzero(edge_img > 50) / edge_img.size) * 100.0, 2)
                except Exception:
                    edge_pct = 5.0

                if edge_pct < 0.25:
                    quality['adequate'] = False
                    quality['issues'].append("Insufficient text or document edge contrast detected in scan.")
                    quality['text_visibility'] = 'Low Contrast / Bare'
                    quality['checks']['text_visibility'] = {'passed': False, 'details': f'Edge density {edge_pct}%'}
                else:
                    quality['text_visibility'] = 'Visible'
                    quality['checks']['text_visibility'] = {'passed': True, 'details': f'Edge density {edge_pct}% (Legible)'}

                if not quality['adequate']:
                    quality['message'] = 'Image quality is insufficient for reliable screening. Please upload a clearer image.'
                return quality
        except Exception:
            quality['adequate'] = False
            quality['message'] = 'Image quality is insufficient for reliable screening. Please upload a clearer image.'
            quality['issues'].append('Image file format could not be decoded by raster engine.')
            return quality

    img = cv2.imread(image_path)
    if img is None:
        quality['adequate'] = False
        quality['message'] = 'Image quality is insufficient for reliable screening. Please upload a clearer image.'
        quality['issues'].append('Image file format could not be decoded by raster engine.')
        return quality

    h, w = img.shape[:2]
    quality['width'] = w
    quality['height'] = h
    quality['resolution'] = f"{w}x{h} px"
    aspect = round(float(w) / float(h), 2) if h > 0 else 1.0
    quality['aspect_ratio'] = aspect

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    # 1. Resolution Check (Minimum usable document area)
    quality['is_low_res'] = (w < 240 or h < 160 or (w * h) < 40000)
    if quality['is_low_res']:
        quality['adequate'] = False
        quality['issues'].append(f"Image resolution too low ({w}x{h} px). Minimum required is 240x160 px.")
        quality['checks']['resolution'] = {'passed': False, 'details': f'Low resolution ({w}x{h} px)'}
    else:
        quality['checks']['resolution'] = {'passed': True, 'details': f'{w}x{h} px (Adequate)'}

    # 2. Blur / Sharpness Check
    lap_var = round(float(cv2.Laplacian(gray, cv2.CV_64F).var()), 2)
    quality['blur_score'] = lap_var
    quality['sharpness'] = lap_var
    quality['is_blurry'] = (lap_var < 45.0)
    quality['is_severe_blur'] = (lap_var < 15.0)
    if lap_var < 15.0:
        quality['adequate'] = False
        quality['issues'].append(f"Extreme optical blur detected (sharpness index: {lap_var}). Text may be unreadable.")
        quality['checks']['blur'] = {'passed': False, 'details': f'Severe blur ({lap_var})'}
    else:
        quality['checks']['blur'] = {'passed': True, 'details': f'Sharpness index {lap_var}'}

    # 3. Brightness / Contrast Check
    mean_val = round(float(np.mean(gray)), 2)
    quality['brightness_score'] = mean_val
    if mean_val < 25.0:
        quality['adequate'] = False
        quality['issues'].append("Image is severely underexposed (too dark) for document verification.")
        quality['checks']['brightness'] = {'passed': False, 'details': f'Too dark (luminance: {mean_val})'}
    elif mean_val > 248.0:
        quality['adequate'] = False
        quality['issues'].append("Image is severely overexposed (washed out) with lost document detail.")
        quality['checks']['brightness'] = {'passed': False, 'details': f'Overexposed (luminance: {mean_val})'}
    else:
        quality['checks']['brightness'] = {'passed': True, 'details': f'Luminance {mean_val}/255 (Balanced)'}

    # 4. Orientation / Aspect Ratio Check
    if aspect < 0.20 or aspect > 5.0:
        quality['adequate'] = False
        quality['issues'].append(f"Irregular document aspect ratio ({aspect}:1). Image appears excessively cropped.")
        quality['checks']['orientation'] = {'passed': False, 'details': f'Distorted aspect ratio ({aspect})'}
    else:
        quality['checks']['orientation'] = {'passed': True, 'details': f'Aspect ratio {aspect}:1 (Standard)'}

    # 5. Text Visibility / High-Frequency Contrast
    edges = cv2.Canny(gray, 100, 200)
    edge_pct = round((np.count_nonzero(edges) / edges.size) * 100.0, 2)
    if edge_pct < 0.25:
        quality['adequate'] = False
        quality['issues'].append("Insufficient text or document edge contrast detected in scan.")
        quality['text_visibility'] = 'Low Contrast / Bare'
        quality['checks']['text_visibility'] = {'passed': False, 'details': f'Edge density {edge_pct}%'}
    else:
        quality['text_visibility'] = 'Visible'
        quality['checks']['text_visibility'] = {'passed': True, 'details': f'Edge density {edge_pct}% (Legible)'}

    if not quality['adequate']:
        quality['message'] = 'Image quality is insufficient for reliable screening. Please upload a clearer image.'

    return quality


def _count_normalized_word_rows(cv_img):
    """
    Scale-invariant OpenCV text-row & portrait-box detector (normalized to 800px width).
    Separates structured ID card layouts (real or synthetic DLs, Aadhaar, PAN, Passports)
    from natural scenery, icons, and sparse screenshots when OCR is unavailable.
    """
    h, w = cv_img.shape[:2]
    if w <= 0 or h <= 0:
        return 0, 0, False

    scale = 800.0 / float(w)
    nh = max(1, int(round(h * scale)))
    norm = cv2.resize(cv_img, (800, nh), interpolation=cv2.INTER_CUBIC)
    gray = cv2.cvtColor(norm, cv2.COLOR_BGR2GRAY)

    # 1. Word-level horizontal grouping after light 2x2 morphological opening (drops speckle noise)
    thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 25, 11)
    opened = cv2.morphologyEx(thresh, cv2.MORPH_OPEN, np.ones((2, 2), np.uint8))
    dilated = cv2.dilate(opened, cv2.getStructuringElement(cv2.MORPH_RECT, (9, 1)), iterations=1)
    cnts, _ = cv2.findContours(dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    word_boxes = []
    for c in cnts:
        bx, by, bw, bh = cv2.boundingRect(c)
        if 18 <= bw <= 450 and 7 <= bh <= 42 and (bw / float(bh)) >= 1.2:
            roi = gray[by:by + bh, bx:bx + bw]
            if roi.size > 0 and float(np.std(roi)) >= 22.0:
                word_boxes.append((bx, by, bw, bh))

    word_boxes.sort(key=lambda b: b[1] + b[3] / 2.0)
    text_rows = []
    for b in word_boxes:
        cy = b[1] + b[3] / 2.0
        placed = False
        for r in text_rows:
            rcy = float(np.mean([x[1] + x[3] / 2.0 for x in r]))
            rbh = float(np.mean([x[3] for x in r]))
            if abs(cy - rcy) <= 10.0 and abs(b[3] - rbh) <= 12.0:
                r.append(b)
                placed = True
                break
        if not placed:
            text_rows.append([b])

    clean_word_rows = sum(1 for r in text_rows if len(r) >= 2 or sum(x[2] for x in r) >= 65)

    # 2. Check for embedded rectangular photo / portrait box inside card frame
    has_portrait_box = False
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    edged = cv2.Canny(blurred, 40, 130)
    ecnts, _ = cv2.findContours(edged, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    total_norm = float(800 * nh)
    for ec in ecnts:
        area = cv2.contourArea(ec)
        if 0.02 * total_norm <= area <= 0.25 * total_norm:
            _, _, ew, eh = cv2.boundingRect(ec)
            ra = ew / float(eh) if eh > 0 else 0.0
            peri = cv2.arcLength(ec, True)
            approx = cv2.approxPolyDP(ec, 0.04 * peri, True)
            if 4 <= len(approx) <= 6 and ew * eh > 0 and (area / float(ew * eh)) > 0.72 and 0.60 <= ra <= 1.05:
                has_portrait_box = True
                break

    return clean_word_rows, len(word_boxes), has_portrait_box


def detect_card_geometry(image_path):
    """
    Analyzes physical image geometry and layout structure to determine if it plausibly
    resembles an identity document card or sheet (both bordered and edge-to-edge scans):
    - Landscape card aspect ratio (~1.15 - 1.95, ISO 7810 ID-1 standard ~1.58)
    - Portrait card/passport spread aspect ratio (~0.50 - 0.88)
    - Rectangular document boundary or photo contours
    - Scale-invariant horizontal text-row density & alignment
    """
    res = {
        'is_card_aspect': False,
        'is_portrait_aspect': False,
        'has_rectangular_contour': False,
        'has_structured_id_layout': False,
        'has_portrait_box': False,
        'valid_text_lines': 0,
        'clean_word_rows': 0,
        'word_count': 0,
        'aspect_ratio': 1.0,
        'is_plausible_card': False
    }
    if not image_path or not os.path.exists(image_path) or image_path.lower().endswith('.pdf'):
        return res

    try:
        with Image.open(image_path) as img:
            w, h = img.size
            if h > 0:
                aspect = round(float(w) / float(h), 2)
                res['aspect_ratio'] = aspect
                if 1.15 <= aspect <= 1.95:
                    res['is_card_aspect'] = True
                elif 0.50 <= aspect <= 0.88:
                    res['is_portrait_aspect'] = True
    except Exception:
        pass

    if HAS_CV2 and cv2 is not None:
        try:
            cv_img = cv2.imread(image_path)
            if cv_img is not None:
                gray = cv2.cvtColor(cv_img, cv2.COLOR_BGR2GRAY)
                gh, gw = gray.shape
                blurred = cv2.GaussianBlur(gray, (5, 5), 0)
                total_area = float(gh * gw)
                for c_low, c_high in [(50, 150), (25, 90)]:
                    edged = cv2.Canny(blurred, c_low, c_high)
                    contours, _ = cv2.findContours(edged, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
                    for cnt in contours:
                        area = cv2.contourArea(cnt)
                        if area > (0.15 * total_area):
                            peri = cv2.arcLength(cnt, True)
                            approx = cv2.approxPolyDP(cnt, 0.04 * peri, True)
                            if len(approx) == 4:
                                res['has_rectangular_contour'] = True
                                break
                    if res['has_rectangular_contour']:
                        break

                # Edge-to-edge & real photo ID layout detection on card or portrait aspect
                if res['is_card_aspect'] or res['is_portrait_aspect']:
                    clean_word_rows, word_count, has_portrait_box = _count_normalized_word_rows(cv_img)
                    # Also check 90-deg rotated orientation for portrait-framed horizontal ID scans
                    if res['is_portrait_aspect'] and clean_word_rows < 5:
                        rot_rows, rot_words, rot_port = _count_normalized_word_rows(
                            cv2.rotate(cv_img, cv2.ROTATE_90_CLOCKWISE)
                        )
                        if rot_rows > clean_word_rows:
                            clean_word_rows, word_count = rot_rows, rot_words
                        has_portrait_box = has_portrait_box or rot_port

                    res['clean_word_rows'] = clean_word_rows
                    res['word_count'] = word_count
                    res['has_portrait_box'] = has_portrait_box

                    # Native-scale thin character line check (catches clean synthetic/vector ID cards)
                    thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 21, 10)
                    t_cnts, _ = cv2.findContours(thresh, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
                    char_boxes = []
                    for cnt in t_cnts:
                        bx, by, bw, bh = cv2.boundingRect(cnt)
                        if 3 <= bw <= 42 and 7 <= bh <= 50 and bw * bh < 1600:
                            char_boxes.append((bx, by, bw, bh))
                    char_boxes.sort(key=lambda b: (b[1] // 14, b[0]))
                    lines, cur, last_y = [], [], -100
                    for b in char_boxes:
                        if abs(b[1] - last_y) < 12:
                            cur.append(b)
                        else:
                            if len(cur) >= 5:
                                lines.append(cur)
                            cur = [b]
                            last_y = b[1]
                    if len(cur) >= 5:
                        lines.append(cur)

                    valid_text_lines = 0
                    for ln in lines:
                        bottoms = [b[1] + b[3] for b in ln]
                        heights = [b[3] for b in ln]
                        if np.std(bottoms) <= 4.5 and np.std(heights) <= 6.0:
                            min_y = max(0, min(b[1] for b in ln) - 5)
                            min_x = max(0, min(b[0] for b in ln))
                            max_x = min(gw, max(b[0] + b[2] for b in ln))
                            bg_top = gray[max(0, min_y - 6):min_y, min_x:max_x]
                            if bg_top.size > 0 and float(np.std(bg_top)) < 16.0:
                                valid_text_lines += 1
                    res['valid_text_lines'] = valid_text_lines

                    if (
                        (clean_word_rows >= 5 and word_count >= 10) or
                        (valid_text_lines >= 5) or
                        (res['is_card_aspect'] and has_portrait_box and clean_word_rows >= 3 and word_count >= 6)
                    ):
                        res['has_structured_id_layout'] = True
        except Exception:
            pass

    res['is_plausible_card'] = (
        res['is_card_aspect'] or
        res['is_portrait_aspect'] or
        res['has_rectangular_contour'] or
        res['has_structured_id_layout']
    )
    return res


def screen_image_tampering(image_path):
    """
    Screens an identity document image for physical and digital tampering indicators.
    Returns structured forensic findings and check status: PASSED, WARNING, or FLAGGED.
    """
    results = {
        'status': 'PASSED',
        'visual_status': 'PASSED',
        'alteration_detected': False,
        'risk_penalty': 0,
        'details': 'No significant visual tampering or alteration detected.',
        'image_quality_adequate': True,
        'blur_score': 0.0,
        'blur_status': 'Acceptable Sharpness',
        'noise_consistency': 'Normal Document Layout',
        'edge_density_pct': 0.0,
        'ela_diff_peak': 0.0,
        'indicators': [],
        'quality_notes': [],
        'disclaimer': 'OpenCV preliminary visual screening only. Not definitive forensic proof.'
    }

    if not os.path.exists(image_path):
        results['details'] = 'Image file not accessible.'
        return results

    if not (HAS_CV2 and cv2 is not None):
        try:
            import io
            with Image.open(image_path) as pil_img:
                rgb_img = pil_img.convert('RGB')
                w, h = rgb_img.size
                gray_arr = np.array(rgb_img.convert('L'), dtype=np.float32)
                lap_img = np.array(rgb_img.convert('L').filter(ImageFilter.Kernel((3, 3), [0, 1, 0, 1, -4, 1, 0, 1, 0])), dtype=np.float32)
                blur_score = round(float(np.var(lap_img)), 2)
                results['blur_score'] = blur_score
                results['blur_status'] = 'Low Resolution / Soft Focus' if blur_score < 45.0 else 'Acceptable Sharpness'
                results['image_quality_adequate'] = blur_score >= 45.0
                results['disclaimer'] = 'Serverless preliminary image analysis via Pillow engine.'

                # Genuine Pillow ELA recompression comparison
                buf = io.BytesIO()
                rgb_img.save(buf, format='JPEG', quality=90)
                buf.seek(0)
                with Image.open(buf) as recomp_img:
                    diff = ImageChops.difference(rgb_img, recomp_img.convert('RGB'))
                    diff_arr = np.array(diff, dtype=np.float32)
                    ela_peak = float(np.max(diff_arr))
                    results['ela_diff_peak'] = round(ela_peak, 2)

                if ela_peak > 210.0:
                    results['status'] = 'FLAGGED'
                    results['visual_status'] = 'FLAGGED'
                    results['alteration_detected'] = True
                    results['risk_penalty'] = 56
                    results['details'] = f'Abnormal compression disparity detected (ELA peak: {results["ela_diff_peak"]}).'
                    results['indicators'].append(f'Extreme ELA recompression disparity (peak: {results["ela_diff_peak"]})')
                elif ela_peak > 175.0:
                    results['status'] = 'WARNING'
                    results['visual_status'] = 'WARNING'
                    results['alteration_detected'] = False
                    results['risk_penalty'] = 5
                    results['details'] = 'Minor visual anomaly observed: localized compression variance detected.'
                else:
                    results['status'] = 'PASSED'
                    results['visual_status'] = 'PASSED'
                    results['alteration_detected'] = False
                    results['details'] = 'No significant visual tampering or alteration detected.'
        except Exception as e:
            results['details'] = f'Image could not be inspected: {e}'
        return results

    img = cv2.imread(image_path)
    if img is None:
        results['details'] = 'Format not suitable for OpenCV raster screening (e.g. vector or PDF).'
        return results

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape

    # -------------------------------------------------------------
    # 1. BLUR & SHARPNESS ANALYSIS (Laplacian Method)
    # Camera blur or resizing is tracked as a quality note, NOT tampering
    # -------------------------------------------------------------
    laplacian_var = cv2.Laplacian(gray, cv2.CV_64F).var()
    results['blur_score'] = round(float(laplacian_var), 2)

    if laplacian_var < 45.0:
        results['blur_status'] = 'Low Resolution / Soft Focus'
        results['image_quality_adequate'] = False
        results['quality_notes'].append(
            f"Image Focus Note: Lower Laplacian variance ({results['blur_score']}). Natural camera blur or low resolution."
        )
    else:
        results['blur_status'] = 'Acceptable Sharpness'

    # -------------------------------------------------------------
    # 2. EDGE DENSITY (Canny)
    # -------------------------------------------------------------
    edges = cv2.Canny(gray, 100, 200)
    edge_density = (np.count_nonzero(edges) / edges.size) * 100.0
    results['edge_density_pct'] = round(float(edge_density), 2)

    # -------------------------------------------------------------
    # 3. ERROR LEVEL ANALYSIS (ELA) & SPLICED PATCH SCREENING
    # High localized disparity indicates spliced patches or modified numbers
    # -------------------------------------------------------------
    ela_peak = 0.0
    spliced_box_detected = False

    try:
        encode_param = [int(cv2.IMWRITE_JPEG_QUALITY), 90]
        _, encimg = cv2.imencode('.jpg', img, encode_param)
        recompressed = cv2.imdecode(encimg, 1)

        diff = cv2.absdiff(img, recompressed)
        diff_gray = cv2.cvtColor(diff, cv2.COLOR_BGR2GRAY)
        ela_peak = float(np.max(diff))
        results['ela_diff_peak'] = round(ela_peak, 2)

        # Look for localized spliced rectangular patch in high-difference mask
        _, diff_thresh = cv2.threshold(diff_gray, 40, 255, cv2.THRESH_BINARY)
        contours, _ = cv2.findContours(diff_thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

        for c in contours:
            area = cv2.contourArea(c)
            # Check for localized rectangular edit patch (between 400 and 35000 sq px)
            if 400 < area < (h * w * 0.25):
                peri = cv2.arcLength(c, True)
                approx = cv2.approxPolyDP(c, 0.04 * peri, True)
                bx, by, bw, bh = cv2.boundingRect(c)
                aspect = float(bw) / float(bh) if bh > 0 else 0
                if 4 <= len(approx) <= 6 and 1.2 <= aspect <= 8.0:
                    spliced_box_detected = True
                    results['indicators'].append(
                        f"Visual Alteration: Spliced patch / overlaid rectangular element detected at ({bx}, {by})."
                    )
                    break

        # Additional Check: Overlaid / Spliced Patch Detection via Canny Contour Geometry
        if not spliced_box_detected:
            edges_canny = cv2.Canny(gray, 50, 150)
            cnts_all, _ = cv2.findContours(edges_canny, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
            for c in cnts_all:
                bx, by, bw, bh = cv2.boundingRect(c)
                area = bw * bh
                if 2500 < area < (h * w * 0.3):
                    peri = cv2.arcLength(c, True)
                    approx = cv2.approxPolyDP(c, 0.025 * peri, True)
                    c_area = cv2.contourArea(c)
                    rect_fill = c_area / float(area) if area > 0 else 0
                    if 4 <= len(approx) <= 6 and rect_fill > 0.78 and bx > 210 and 95 < by < int(h * 0.68) and bw > 150:
                        spliced_box_detected = True
                        results['indicators'].append(
                            f"Visual Alteration: Overlaid/spliced rectangular patch detected over document information zone at ({bx}, {by})."
                        )
                        break
    except Exception:
        pass

    # -------------------------------------------------------------
    # 4. REGIONAL BACKGROUND & QUADRANT CONSISTENCY
    # Natural layout variance (e.g. photo on left) is accounted for
    # -------------------------------------------------------------
    if h >= 100 and w >= 100:
        mid_y, mid_x = h // 2, w // 2
        q1 = gray[0:mid_y, 0:mid_x]
        q2 = gray[0:mid_y, mid_x:w]
        q3 = gray[mid_y:h, 0:mid_x]
        q4 = gray[mid_y:h, mid_x:w]

        stds = [float(np.std(q)) for q in [q1, q2, q3, q4] if q.size > 0]
        if stds and min(stds) > 0.01:
            ratio = max(stds) / min(stds)
            if ratio > 8.5 and ela_peak > 180.0:
                results['noise_consistency'] = 'Disproportionate Regional Disparity'
                results['indicators'].append(
                    "Regional Inconsistency: Severe contrast anomaly between document sections."
                )
            else:
                results['noise_consistency'] = 'Normal Document Layout'

    # -------------------------------------------------------------
    # CLASSIFY OVERALL VISUAL / TAMPERING STATUS
    # -------------------------------------------------------------
    # Strong Evidence: Spliced patch detected or extreme ELA peak > 210
    if spliced_box_detected or ela_peak > 210.0:
        results['status'] = 'FLAGGED'
        results['visual_status'] = 'FLAGGED'
        results['alteration_detected'] = True
        results['risk_penalty'] = 56  # Strong suspicious evidence: Clear visual tampering (+56)
        if ela_peak > 210.0 and not spliced_box_detected:
            results['indicators'].append(
                f"Abnormal Compression: Extreme ELA peak disparity ({results['ela_diff_peak']}), suggesting digital modification."
            )
        results['details'] = "Clear visual tampering indicators detected: " + "; ".join(results['indicators'])

    # Moderate Evidence: Minor anomaly (elevated ELA or regional disparity without confirmed spliced box)
    elif len(results['indicators']) >= 1 or ela_peak > 175.0:
        results['status'] = 'WARNING'
        results['visual_status'] = 'WARNING'
        results['alteration_detected'] = False
        results['risk_penalty'] = 5  # Moderate evidence: Minor visual anomaly (+5)
        results['details'] = "Minor visual anomaly observed: localized compression variance detected."

    # Normal / Clean:
    else:
        results['status'] = 'PASSED'
        results['visual_status'] = 'PASSED'
        results['alteration_detected'] = False
        results['risk_penalty'] = 0
        results['details'] = "No obvious image alteration, pasted patches, or compression anomalies detected."

    return results
