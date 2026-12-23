"""Bounded local extraction; uploaded content is never executed or fetched."""
import hashlib
import io
import os
import re
import zipfile
from pathlib import Path

MAX_BYTES = int(os.environ.get('MAX_UPLOAD_MB', '12')) * 1024 * 1024
MAX_PIXELS = 25_000_000
IMAGE_EXT = {'.png', '.jpg', '.jpeg', '.webp'}
DOC_EXT = {'.pdf', '.docx', '.txt'}


def configure_ocr(pytesseract):
    executable = os.environ.get('TESSERACT_CMD')
    if not executable and os.name == 'nt':
        default = Path(r'C:\Program Files\Tesseract-OCR\tesseract.exe')
        if default.exists(): executable = str(default)
    if executable: pytesseract.pytesseract.tesseract_cmd = executable


def ocr_options():
    directory = Path(__file__).parent / 'tessdata'
    if (directory / 'eng.traineddata').exists() and (directory / 'tel.traineddata').exists():
        os.environ['TESSDATA_PREFIX'] = str(directory)
        return {'lang': 'eng+tel', 'config': '--oem 1'}
    return {'lang': 'eng'}


def extract_image(data, extension, ocr=True):
    from PIL import Image, ImageFile, ImageOps, UnidentifiedImageError
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    ImageFile.LOAD_TRUNCATED_IMAGES = False
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as error:
        raise ValueError('The image cannot be decoded.') from error
    if image.width * image.height > MAX_PIXELS:
        raise ValueError('Image dimensions exceed the safety limit.')
    expected = {'.png': 'PNG', '.jpg': 'JPEG', '.jpeg': 'JPEG', '.webp': 'WEBP'}[extension]
    if image.format != expected:
        raise ValueError('Image content does not match the filename extension.')
    details = {'format': image.format, 'width': image.width, 'height': image.height,
               'exif_tags': len(image.getexif()), 'ai_generation_detector': 'Unavailable; no validated model'}
    exif = image.getexif()
    details['metadata'] = {name: str(exif.get(tag))[:100] for tag, name in ((271, 'camera_make'), (272, 'camera_model'), (305, 'software'), (306, 'modified_at')) if exif.get(tag)}
    text, qr = '', []
    if ocr:
        try:
            import pytesseract
            configure_ocr(pytesseract)
            prepared = ImageOps.autocontrast(image.convert('L'))
            if prepared.width < 1200:
                scale = min(2, 1200 / max(1, prepared.width))
                prepared = prepared.resize((int(prepared.width * scale), int(prepared.height * scale)))
            text = pytesseract.image_to_string(prepared, timeout=7, **ocr_options())[:12000]
            details['ocr'] = 'Available'
            details['ocr_languages'] = ocr_options()['lang']
        except Exception:
            details['ocr'] = 'Unavailable: Tesseract not installed or failed'
    try:
        import cv2
        import numpy as np
        rgb = np.asarray(image.convert('RGB'))
        detector = cv2.QRCodeDetector()
        _, decoded, _, _ = detector.detectAndDecodeMulti(rgb)
        qr = [item[:1000] for item in decoded if item][:5]
        if not qr:
            item, _, _ = detector.detectAndDecode(rgb)
            if item: qr = [item[:1000]]
    except Exception:
        details['qr'] = 'Unavailable'
    return {'text': text[:20000], 'qr': qr[:5], 'details': details, 'frames': []}


def extract_document(data, extension):
    details, text, qr = {}, '', []
    if extension == '.txt':
        if b'\x00' in data[:1000]: raise ValueError('The TXT file appears to be binary.')
        text = data.decode('utf-8-sig', errors='replace')[:20000]
    elif extension == '.pdf':
        if not data.startswith(b'%PDF-'): raise ValueError('PDF signature does not match.')
        from pypdf import PdfReader
        try:
            reader = PdfReader(io.BytesIO(data), strict=False)
            if reader.is_encrypted: raise ValueError('Encrypted PDFs are unsupported.')
            details['pages'] = len(reader.pages)
            if len(reader.pages) > 30: raise ValueError('PDF exceeds 30 pages.')
            chunks = []
            remaining = 20000
            for page in reader.pages:
                if remaining <= 0: break
                chunk = (page.extract_text() or '')[:remaining]
                chunks.append(chunk); remaining -= len(chunk)
            text = '\n'.join(chunks)[:20000]
            details['metadata'] = {str(key): str(value)[:120] for key, value in (reader.metadata or {}).items() if key in ('/Author', '/Creator', '/Producer', '/CreationDate')}
            details['digital_signature'] = 'Not cryptographically verified'
        except ValueError: raise
        except Exception as error: raise ValueError('The PDF cannot be read.') from error
        try:
            import pypdfium2
            rendered = pypdfium2.PdfDocument(data)
            page_text = []
            limit = min(len(rendered), 5 if not text.strip() else 3)
            for number in range(limit):
                if rendered[number].get_width() * rendered[number].get_height() * 1.3 * 1.3 > MAX_PIXELS:
                    details['render_limit'] = 'Page too large to render safely'
                    continue
                image = rendered[number].render(scale=1.3).to_pil()
                buffer = io.BytesIO(); image.save(buffer, format='PNG')
                visual = extract_image(buffer.getvalue(), '.png', ocr=not bool(text.strip()))
                if not text.strip() and visual['text'].strip(): page_text.append(f'[Page {number+1}] {visual["text"]}')
                qr.extend(visual['qr'])
            if page_text: text = '\n'.join(page_text)[:20000]
            details['rendered_pages'] = limit
            if not reader.pages[0].extract_text(): details['ocr'] = f'Attempted on {limit} rendered pages'
        except Exception:
            if not text.strip(): details['ocr'] = 'Unavailable for scanned pages'
    elif extension == '.docx':
        if not data.startswith(b'PK'): raise ValueError('DOCX signature does not match.')
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            if sum(item.file_size for item in archive.infolist()) > 50_000_000 or len(archive.infolist()) > 1000:
                raise ValueError('DOCX expands beyond the safety limit.')
        except zipfile.BadZipFile as error: raise ValueError('The DOCX archive is invalid.') from error
        from docx import Document
        try:
            doc = Document(io.BytesIO(data))
            text = '\n'.join(p.text for p in doc.paragraphs)[:20000]
            details['paragraphs'] = len(doc.paragraphs)
            details['digital_signature'] = 'Not cryptographically verified'
            media = [item for item in archive.infolist() if item.filename.startswith('word/media/') and Path(item.filename).suffix.lower() in IMAGE_EXT][:5]
            for item in media:
                if item.file_size > 5_000_000: continue
                try:
                    visual = extract_image(archive.read(item), Path(item.filename).suffix.lower())
                    if visual['text'].strip(): text += '\n[Embedded image] ' + visual['text'][:2000]
                    qr.extend(visual['qr'])
                except ValueError: continue
            details['embedded_images_checked'] = len(media)
        except Exception as error: raise ValueError('The DOCX cannot be read.') from error
    return {'text': text[:20000], 'qr': qr[:5], 'details': details, 'frames': []}


def extract_upload(upload):
    name = Path(upload.filename or '').name
    extension = Path(name).suffix.lower()
    data = upload.stream.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES: raise ValueError('File is empty or exceeds the upload limit.')
    if extension in IMAGE_EXT: result = extract_image(data, extension); category = 'image'
    elif extension in DOC_EXT: result = extract_document(data, extension); category = 'document'
    else: raise ValueError('Supported files: PNG, JPEG, WebP, PDF, DOCX and TXT.')
    result.update({'category': category, 'filename': name[:120], 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return result
