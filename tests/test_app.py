import io
import re

import pytest
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from pypdf import PdfReader
from docx import Document

import trustlens_core
import forensic
from app import app, hits, qr_payload, recruitment_context


@pytest.fixture
def guest_client(tmp_path, monkeypatch):
    monkeypatch.setenv('DATABASE_URL', '')
    monkeypatch.setattr(trustlens_core, 'DB_PATH', tmp_path / 'test.db')
    hits.clear()
    app.config['TESTING'] = True
    with app.test_client() as test_client:
        page = test_client.get('/login')
        token = re.search(rb'data-csrf="([^"]+)', page.data).group(1).decode()
        yield test_client, {'X-CSRF-Token': token}


@pytest.fixture
def client(guest_client):
    c, headers = guest_client
    token = headers['X-CSRF-Token']
    registered = c.post('/register', data={'csrf': token, 'name': 'Fixture User', 'email': 'fixture@example.invalid', 'password': 'fixture-password', 'confirm_password': 'fixture-password'})
    assert registered.status_code == 302 and registered.location.endswith('/login')
    signed_in = c.post('/login', data={'csrf': token, 'email': 'fixture@example.invalid', 'password': 'fixture-password'})
    assert signed_in.status_code == 302 and signed_in.location.endswith('/dashboard')
    page = c.get('/dashboard')
    new_token = re.search(rb'data-csrf="([^"]+)', page.data).group(1).decode()
    yield c, {'X-CSRF-Token': new_token}


def test_pages_and_health(client):
    c, _ = client
    for route in ('dashboard', 'scanner', 'url-scanner', 'message-scanner', 'job-scanner',
                  'image-forensics', 'document-forensics', 'history', 'model-performance'):
        response = c.get('/' + route)
        assert response.status_code == 200
        assert b'assets/trustlens-logo.png' in response.data
    assert c.get('/health').json['status'] == 'ok'
    assert c.get('/api/dashboard').json['total'] == 0


def test_login_first_and_protected_routes(guest_client):
    c, headers = guest_client
    assert c.get('/').location.endswith('/login')
    assert c.get('/login').status_code == 200
    assert c.get('/register').status_code == 200
    for route in ('dashboard', 'scanner', 'url-scanner', 'message-scanner', 'job-scanner',
                  'image-forensics', 'document-forensics', 'history', 'model-performance'):
        response = c.get('/' + route)
        assert response.status_code == 302 and response.location.endswith('/login'), route
    for route in ('/api/dashboard', '/api/scans', '/api/models', '/api/scans/1', '/api/scans/1/report'):
        assert c.get(route).status_code == 401, route
    assert c.post('/api/scan', data={'content': 'test'}, headers=headers).status_code == 401
    assert c.get('/static/assets/trustlens-logo.png').status_code == 200
    assert c.get('/static/app.js').status_code == 200
    assert c.get('/health').status_code == 200 and c.get('/ready').status_code == 200


def test_scanners_history_report_and_delete(client):
    c, headers = client
    assert c.post('/api/scan', data={'content': 'hello'}, headers=headers).json['risk'] == 'Low Risk'
    suspicious = c.post('/api/scan', data={'content': 'Pay a registration fee for a guaranteed job', 'category': 'job'}, headers=headers).json
    assert suspicious['score'] >= 25
    url = c.post('/api/scan', data={'content': 'http://127.0.0.1/login', 'category': 'url'}, headers=headers).json
    assert url['risk'] in ('Needs Verification', 'Medium Risk', 'High Risk')
    assert c.get('/api/dashboard').json['total'] == 3
    scan_id = suspicious['id']
    assert c.get(f'/api/scans/{scan_id}').status_code == 200
    report = c.get(f'/api/scans/{scan_id}/report')
    assert report.status_code == 200 and report.data.startswith(b'%PDF')
    assert PdfReader(io.BytesIO(report.data)).pages[0].images
    assert c.delete(f'/api/scans/{scan_id}').status_code == 403
    assert c.delete(f'/api/scans/{scan_id}', headers=headers).json['deleted']
    assert c.get(f'/api/scans/{scan_id}').status_code == 404


def test_image_and_document_upload(client):
    c, headers = client
    image = Image.new('RGB', (80, 60), 'white')
    buffer = io.BytesIO(); image.save(buffer, format='PNG'); buffer.seek(0)
    response = c.post('/api/scan', data={'files': (buffer, 'sample.png'), 'category': 'image'}, headers=headers)
    assert response.status_code == 200
    assert response.json['risk'] == 'Inconclusive'
    assert response.json['details']['width'] == 80
    response = c.post('/api/scan', data={'files': (io.BytesIO(b'Pay a registration fee'), 'offer.txt'), 'category': 'document'}, headers=headers)
    assert response.status_code == 200
    assert any(f['id'] == 'fee' for f in response.json['findings'])
    pdf_bytes = io.BytesIO(); pdf = canvas.Canvas(pdf_bytes); pdf.drawString(50, 700, 'Pay registration fee'); pdf.save(); pdf_bytes.seek(0)
    response = c.post('/api/scan', data={'files': (pdf_bytes, 'offer.pdf'), 'category': 'document'}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['pages'] == 1
    doc = Document(); doc.add_paragraph('Send OTP now')
    doc_bytes = io.BytesIO(); doc.save(doc_bytes); doc_bytes.seek(0)
    response = c.post('/api/scan', data={'files': (doc_bytes, 'offer.docx'), 'category': 'document'}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['paragraphs'] == 1
    qr_doc = Document(); qr = cv2.QRCodeEncoder.create().encode('http://127.0.0.1/login')
    qr = cv2.resize(cv2.copyMakeBorder(qr, 10, 10, 10, 10, cv2.BORDER_CONSTANT, value=255), None, fx=5, fy=5, interpolation=cv2.INTER_NEAREST)
    qr_bytes = io.BytesIO(); Image.fromarray(qr).save(qr_bytes, 'PNG'); qr_bytes.seek(0)
    qr_doc.add_picture(qr_bytes); qr_doc_bytes = io.BytesIO(); qr_doc.save(qr_doc_bytes); qr_doc_bytes.seek(0)
    response = c.post('/api/scan', data={'files': (qr_doc_bytes, 'qr.docx'), 'category': 'document'}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['qr']


def test_qr_upload_and_video_rejection(client):
    c, headers = client
    qr = cv2.QRCodeEncoder.create().encode('http://127.0.0.1/login')
    qr = cv2.copyMakeBorder(qr, 10, 10, 10, 10, cv2.BORDER_CONSTANT, value=255)
    qr = cv2.resize(qr, None, fx=5, fy=5, interpolation=cv2.INTER_NEAREST)
    _, encoded = cv2.imencode('.png', qr)
    response = c.post('/api/scan', data={'files': (io.BytesIO(encoded.tobytes()), 'qr.png'), 'category': 'image'}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['qr']
    assert c.get('/video-forensics').status_code == 404
    assert c.post('/api/scan/video', data={'content': 'test'}, headers=headers).status_code == 404
    rejected = c.post('/api/scan', data={'files': (io.BytesIO(b'fake video'), 'short.mp4')}, headers=headers)
    assert rejected.status_code == 400


def test_image_ocr_and_scanned_pdf(client):
    c, headers = client
    image = Image.new('RGB', (700, 160), 'white')
    font = ImageFont.truetype('C:/Windows/Fonts/arial.ttf' if __import__('os').name == 'nt' else '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', 46)
    ImageDraw.Draw(image).text((20, 35), 'PAY REGISTRATION FEE', fill='black', font=font)
    buffer = io.BytesIO(); image.save(buffer, 'PNG'); buffer.seek(0)
    response = c.post('/api/scan', data={'files': (io.BytesIO(buffer.getvalue()), 'screenshot.png'), 'category': 'image'}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['ocr'] == 'Available'
    assert 'REGISTRATION' in response.json['details']['extracted_text'].upper()
    screenshot = c.post('/api/scan/message', data={'files': (io.BytesIO(buffer.getvalue()), 'message.png')}, headers=headers)
    assert screenshot.status_code == 200
    assert screenshot.json['category'] == 'message'
    pdf_bytes = io.BytesIO(); pdf = canvas.Canvas(pdf_bytes, pagesize=(700, 160)); pdf.drawImage(ImageReader(image), 0, 0, 700, 160); pdf.save(); pdf_bytes.seek(0)
    response = c.post('/api/scan', data={'files': (pdf_bytes, 'scan.pdf'), 'category': 'document'}, headers=headers)
    assert response.status_code == 200
    assert 'REGISTRATION' in response.json['details']['extracted_text'].upper()


def test_rejects_invalid_input(client):
    c, headers = client
    assert c.post('/api/scan', data={}, headers=headers).status_code == 400
    assert c.post('/api/scan', data={'content': 'ftp://example.com', 'category': 'url'}, headers=headers).status_code == 400
    assert c.post('/api/scan', data={'files': (io.BytesIO(b'not an image'), 'fake.png')}, headers=headers).status_code == 400
    assert c.post('/api/scan', data={'content': 'hello'}).status_code == 403


def test_cross_evidence(client):
    c, headers = client
    response = c.post('/api/scan', data={'content': 'Contact hr@alpha.example', 'extra_content': 'Visit https://beta.example/apply'}, headers=headers)
    assert response.status_code == 200
    assert response.json['evidence_count'] == 2
    assert 'domain_mismatch' in {f['id'] for f in response.json['findings']}
    linked = c.post('/api/scan', data={'content': 'Pay a registration fee', 'extra_content': 'Use upi://pay?pa=fictional@upi'}, headers=headers)
    assert linked.status_code == 200
    assert 'payment_linkage' in {f['id'] for f in linked.json['findings']}


def test_owner_isolation(client):
    first, headers = client
    scan_id = first.post('/api/scan', data={'content': 'hello'}, headers=headers).json['id']
    with app.test_client() as other:
        assert other.get('/dashboard').status_code == 302
        assert other.get('/api/dashboard').status_code == 401
        login_page = other.get('/login')
        token = re.search(rb'data-csrf="([^"]+)', login_page.data).group(1).decode()
        other.post('/register', data={'csrf': token, 'name': 'Other User', 'email': 'other@example.invalid', 'password': 'another-password', 'confirm_password': 'another-password'})
        other.post('/login', data={'csrf': token, 'email': 'other@example.invalid', 'password': 'another-password'})
        assert other.get(f'/api/scans/{scan_id}').status_code == 404
        assert other.get(f'/api/scans/{scan_id}/report').status_code == 404
        assert other.get('/api/dashboard').json['total'] == 0


def test_model_and_gemini_fallback(client, monkeypatch):
    import app as application
    c, headers = client
    monkeypatch.delenv('GEMINI_API_KEY', raising=False)
    monkeypatch.setattr(application, 'local_gemini_settings', lambda: {})
    metrics = c.get('/api/models').json
    assert metrics['models'][0]['test_size'] == 774
    response = c.post('/api/scan', data={'content': 'Congratulations! You have won a free prize. Claim now.', 'category': 'message'}, headers=headers)
    assert response.status_code == 200
    assert response.json['ai_explanation']['status'] == 'not_configured'
    assert response.json['details']['sms_model']['scope'] == 'English SMS spam classification only'


def test_gemini_ignored_file_and_environment_precedence(tmp_path, monkeypatch):
    import app as application
    (tmp_path / '.env').write_text('GEMINI_API_KEY="test-placeholder"\nGEMINI_MODEL=gemini-test\nOTHER_SECRET=ignored\n', encoding='utf-8')
    monkeypatch.setattr(application, 'ROOT', tmp_path)
    monkeypatch.delenv('GEMINI_API_KEY', raising=False)
    monkeypatch.delenv('GEMINI_MODEL', raising=False)
    application.local_gemini_settings.cache_clear()
    assert application.gemini_setting('GEMINI_API_KEY') == 'test-placeholder'
    assert application.gemini_setting('GEMINI_MODEL') == 'gemini-test'
    assert 'OTHER_SECRET' not in application.local_gemini_settings()
    monkeypatch.setenv('GEMINI_API_KEY', 'environment-wins')
    assert application.gemini_setting('GEMINI_API_KEY') == 'environment-wins'
    application.local_gemini_settings.cache_clear()


def test_image_gemini_payload_is_redacted_and_isolated(monkeypatch):
    import app as application
    captured = {}
    monkeypatch.setattr(application, 'gemini_setting', lambda name, default='': 'test-key' if name == 'GEMINI_API_KEY' else 'gemini-3.1-flash-lite')
    def fake_urlopen(request, timeout):
        captured['url'] = request.full_url
        captured['body'] = request.data.decode('utf-8')
        answer = 'Assessment: Needs verification.\nMain Reasons: A fee request was detected.\nVerify: Check the source.\nSafe Action: Do not pay before verification.'
        return io.BytesIO(__import__('json').dumps({'candidates': [{'content': {'parts': [{'text': answer}]}}]}).encode())
    monkeypatch.setattr(application, 'urlopen', fake_urlopen)
    result = application.image_explanation({'category': 'image', 'risk': 'Needs Verification', 'score': 20,
                                            'findings': [{'title': 'Fee request', 'evidence': 'password: secret-value'}],
                                            'details': {'ai_generation_detector': {'status': 'No AI-generation signal'}}}, 'en')
    assert result['status'] == 'available'
    assert 'secret-value' not in captured['body'] and '[REDACTED]' in captured['body']
    assert 'No AI-generation signal' in captured['body']
    assert captured['url'].endswith('/gemini-3.1-flash-lite:generateContent')


def test_image_gemini_rejects_false_no_checks_claim(monkeypatch):
    import app as application
    monkeypatch.setattr(application, 'gemini_setting', lambda name, default='': 'test-key' if name == 'GEMINI_API_KEY' else 'gemini-3.1-flash-lite')
    def fake_urlopen(request, timeout):
        answer = 'Assessment: Inconclusive.\nMain Reasons: No automated image checks were completed.\nVerify: Check the source.\nSafe Action: Verify independently.'
        return io.BytesIO(__import__('json').dumps({'candidates': [{'content': {'parts': [{'text': answer}]}}]}).encode())
    monkeypatch.setattr(application, 'urlopen', fake_urlopen)
    result = application.image_explanation({'category': 'image', 'risk': 'Inconclusive', 'score': None, 'findings': [],
                                            'details': {'ai_generation_detector': {'status': 'No AI-generation signal'}}}, 'en')
    assert result['status'] == 'unavailable'


def test_image_gemini_missing_key_fallback(monkeypatch):
    import app as application
    monkeypatch.setattr(application, 'gemini_setting', lambda name, default='': '')
    result = application.image_explanation({'category': 'image', 'risk': 'Inconclusive', 'score': None, 'findings': []})
    assert result['status'] == 'not_configured' and result['text'] is None


def test_image_scan_routes_to_image_only_gemini(client, monkeypatch):
    import app as application
    c, headers = client
    observed = []
    def explain(result, language):
        observed.append((result['category'], language))
        return {'status': 'available', 'text': 'Controlled image explanation', 'language': language}
    monkeypatch.setattr(application, 'image_explanation', explain)
    image = Image.new('RGB', (80, 60), 'white')
    buffer = io.BytesIO(); image.save(buffer, 'PNG'); buffer.seek(0)
    response = c.post('/api/scan/image', data={'files': (buffer, 'blank.png'), 'language': 'te'}, headers=headers)
    assert response.status_code == 200
    assert observed == [('image', 'te')]
    assert response.json['ai_explanation']['status'] == 'available'


def test_category_api_and_oversize(client):
    c, headers = client
    assert c.post('/api/scan/url', data={'content': 'https://example.com'}, headers=headers).status_code == 200
    assert c.post('/api/scan/image', data={'files': (io.BytesIO(b'not an image'), 'fake.png')}, headers=headers).status_code == 400
    too_large = b'x' * (12 * 1024 * 1024 + 1)
    response = c.post('/api/scan/document', data={'files': (io.BytesIO(too_large), 'oversize.txt')}, headers=headers)
    assert response.status_code == 400


def test_ocr_missing_fallback(monkeypatch):
    import pytesseract
    monkeypatch.setattr(forensic, 'configure_ocr', lambda _: None)
    monkeypatch.setattr(pytesseract.pytesseract, 'tesseract_cmd', 'missing-tesseract-command')
    image = Image.new('RGB', (40, 40), 'white')
    buffer = io.BytesIO(); image.save(buffer, 'PNG')
    result = forensic.extract_image(buffer.getvalue(), '.png')
    assert result['details']['ocr'].startswith('Unavailable')


def test_risk_labels_and_thresholds():
    assert [trustlens_core.risk_level(value) for value in (0, 14, 15, 34, 35, 69, 70, None)] == [
        'Low Risk', 'Low Risk', 'Needs Verification', 'Needs Verification',
        'Medium Risk', 'Medium Risk', 'High Risk', 'Inconclusive'
    ]


def test_reported_url_message_and_recruitment_regressions():
    reserved = trustlens_core.assess('http://192.0.2.10/login', 'url')
    assert reserved['score'] < 35
    assert 'documentation_ip' in {item['id'] for item in reserved['findings']}
    assert 'private' not in {item['id'] for item in reserved['findings']}
    assert 'shortener' in {item['id'] for item in trustlens_core.assess('https://qrco.de/bh8rBB', 'url')['findings']}
    phishing = trustlens_core.assess('Send your OTP, password, debit card details and ATM PIN immediately. Your account is suspended.', 'message')
    assert phishing['risk'] == 'High Risk'
    assert trustlens_core.assess('Never share your OTP with anyone.', 'message')['score'] == 0
    job = trustlens_core.assess('Pay a refundable ₹999 registration fee today. No interview, guaranteed selection.', 'job')
    assert job['score'] >= 35
    assert recruitment_context('Python Developer internship with a stipend') == 'internship'


def test_qr_payload_types():
    assert qr_payload('https://qrco.de/bh8rBB')['type'] == 'website_url'
    payment = qr_payload('upi://pay?pa=fictional@upi&am=999&cu=INR')
    assert payment['type'] == 'upi_payment' and payment['amount'] == '999' and payment['identity_verified'] is False
    assert qr_payload('WIFI:T:WPA;S:Example;P:example;')['type'] == 'wifi_configuration'
    assert qr_payload('mailto:person@example.com')['type'] == 'email_link'


def test_image_ocr_recruitment_context(client):
    c, headers = client
    image = Image.new('RGB', (1100, 170), 'white')
    font = ImageFont.truetype('C:/Windows/Fonts/arial.ttf' if __import__('os').name == 'nt' else '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', 47)
    ImageDraw.Draw(image).text((15, 40), 'INTERNSHIP: PAY RS 999 REGISTRATION FEE, NO INTERVIEW', fill='black', font=font)
    buffer = io.BytesIO(); image.save(buffer, 'PNG'); buffer.seek(0)
    response = c.post('/api/scan/image', data={'files': (buffer, 'internship.png')}, headers=headers)
    assert response.status_code == 200
    assert response.json['category'] == 'image'
    assert response.json['details']['content_context'] == 'internship'
    assert response.json['score'] >= 35


def test_repeated_qr_evidence_is_counted_once(monkeypatch):
    import app as application
    from werkzeug.datastructures import FileStorage
    monkeypatch.setattr(application, 'extract_upload', lambda _: {
        'category': 'image', 'text': '', 'qr': ['https://qrco.de/bh8rBB'] * 3,
        'details': {'ocr': 'Available'}, 'filename': 'qr.png', 'size': 100,
        'sha256': '0' * 64, 'frames': []})
    result = application.analyze_evidence(upload=FileStorage(filename='qr.png'), category='image')
    assert sum(item['id'] == 'qr_url' for item in result['findings']) == 1
    assert result['score'] == 15
    assert result['details']['analysis_coverage']['authenticity'].startswith('Not established')


def test_general_image_text_is_not_recruitment(monkeypatch):
    import app as application
    from werkzeug.datastructures import FileStorage
    monkeypatch.setattr(application, 'extract_upload', lambda _: {
        'category': 'image', 'text': 'A sunset over a lake', 'qr': [],
        'details': {'ocr': 'Available'}, 'filename': 'photo.png', 'size': 100,
        'sha256': '0' * 64, 'frames': []})
    result = application.analyze_evidence(upload=FileStorage(filename='photo.png'), category='image')
    assert result['details']['content_context'] == 'general'
    assert result['details']['image_assessment']['authenticity']['status'] == 'Inconclusive'


def test_media_without_content_has_no_authenticity_claim(client):
    c, headers = client
    image = Image.new('RGB', (80, 60), 'white')
    buffer = io.BytesIO(); image.save(buffer, 'PNG'); buffer.seek(0)
    response = c.post('/api/scan/image', data={'files': (buffer, 'blank.png')}, headers=headers).json
    assert response['risk'] == 'Inconclusive'
    assert response['score'] is None
    assert response['details']['content_context'] == 'none'
    assessment = response['details']['image_assessment']
    detector = response['details']['ai_generation_detector']
    assert detector['status'] in ('AI-generation signal detected', 'No AI-generation signal', 'Unavailable')
    if detector['status'] != 'Unavailable':
        assert 0 <= detector['model_output'] <= 1
    assert assessment['origin']['status'] == 'Unverified'
    assert assessment['manipulation']['status'] == 'Inconclusive'
    assert assessment['authenticity']['status'] == 'Inconclusive'
    assert assessment['content_fraud_risk']['status'] == 'Inconclusive'
    assert response['details']['analysis_coverage']['authenticity'] == 'Not established by available local checks'
    saved = c.get(f'/api/scans/{response["id"]}').json
    assert saved['details']['analysis_coverage']['authenticity'] == 'Not established by available local checks'
    report = PdfReader(io.BytesIO(c.get(f'/api/scans/{response["id"]}/report').data)).pages[0].extract_text()
    assert 'Analysis Coverage' in report
    assert all(label in report for label in ('Image origin', 'Manipulation indicators', 'Authenticity', 'Content fraud risk'))


def test_telugu_and_romanized_telugu_rules_and_pdf(client):
    c, headers = client
    suspicious = trustlens_core.assess('మీ OTP పంపండి. ఖాతా నిలిపివేయబడుతుంది.', 'message')
    assert any(item['id'] == 'otp_request' for item in suspicious['findings'])
    assert trustlens_core.assess('మీ OTP ఎవరితోనూ పంచుకోకండి.', 'message')['score'] == 0
    assert any(item['id'] == 'otp_request' for item in trustlens_core.assess('OTP pampandi', 'message')['findings'])
    offer = trustlens_core.assess('ఇంటర్న్‌షిప్ registration fee రూ 999 kattandi', 'internship')
    assert any(item['id'] == 'fee' for item in offer['findings'])
    result = c.post('/api/scan/message', data={'content': 'మీ OTP పంపండి'}, headers=headers).json
    assert 'sms_model' not in result['details']
    romanized = c.post('/api/scan/message', data={'content': 'OTP pampandi'}, headers=headers).json
    assert 'sms_model' not in romanized['details']
    assert result['score'] == suspicious['score']
    pdf = c.get(f'/api/scans/{result["id"]}/report?lang=te')
    assert pdf.status_code == 200
    assert 'హెచ్చరిక' in PdfReader(io.BytesIO(pdf.data)).pages[0].extract_text()


def test_account_language_and_login_session(guest_client):
    c, headers = guest_client
    token = headers['X-CSRF-Token']
    registered = c.post('/register', data={'csrf': token, 'name': 'Raj Test', 'email': 'test@example.invalid', 'password': 'a-long-test-password', 'confirm_password': 'a-long-test-password', 'language': 'te'})
    assert registered.status_code == 302 and registered.location.endswith('/login')
    assert c.get('/dashboard').status_code == 302
    assert c.post('/login', data={'csrf': token, 'email': 'test@example.invalid', 'password': 'a-long-test-password'}).location.endswith('/dashboard')
    assert c.get('/dashboard').data.find(b'data-user-language="te"') >= 0
    new_token = re.search(rb'data-csrf="([^"]+)', c.get('/dashboard').data).group(1).decode()
    scan = c.post('/api/scan/message', data={'content': 'A normal college message'}, headers={'X-CSRF-Token': new_token}).json
    assert c.get(f'/api/scans/{scan["id"]}').status_code == 200
    assert c.post('/api/preferences/language', json={'language': 'en'}, headers={'X-CSRF-Token': new_token}).json['language'] == 'en'
    logout = c.post('/logout', data={'csrf': new_token})
    assert logout.status_code == 302 and logout.location.endswith('/login')
    assert c.get(f'/api/scans/{scan["id"]}').status_code == 401
    anonymous = c.get('/login')
    login_token = re.search(rb'data-csrf="([^"]+)', anonymous.data).group(1).decode()
    assert c.post('/login', data={'csrf': login_token, 'email': 'test@example.invalid', 'password': 'wrong-password-123'}).status_code == 200
    assert c.post('/login', data={'csrf': login_token, 'email': 'test@example.invalid', 'password': 'a-long-test-password'}).status_code == 302
    assert c.get(f'/api/scans/{scan["id"]}').status_code == 200
    assert b'data-user-language="en"' in c.get('/dashboard').data


def test_eight_character_password_and_confirmation(guest_client):
    c, headers = guest_client
    token = headers['X-CSRF-Token']
    base = {'csrf': token, 'name': 'Test User', 'email': 'eight@example.invalid', 'language': 'en'}
    mismatch = c.post('/register', data={**base, 'password': 'abcdefgh', 'confirm_password': 'different'})
    assert b'Passwords do not match' in mismatch.data
    short = c.post('/register', data={**base, 'password': 'abcdefg', 'confirm_password': 'abcdefg'})
    assert b'at least 8 characters' in short.data
    success = c.post('/register', data={**base, 'password': 'abcdefgh', 'confirm_password': 'abcdefgh'})
    assert success.status_code == 302 and success.location.endswith('/login')
    assert c.get('/dashboard').status_code == 302
    assert c.post('/login', data={'csrf': token, 'email': 'eight@example.invalid', 'password': 'abcdefgh'}).location.endswith('/dashboard')
    assert b'Test User' in c.get('/dashboard').data
    connection = trustlens_core.db()
    stored = connection.execute('SELECT password_hash FROM users WHERE email=?', ('eight@example.invalid',)).fetchone()['password_hash']
    connection.close()
    assert stored != 'abcdefgh' and stored.startswith('scrypt:')
    page = c.get('/dashboard').data
    assert b'class="account-menu"' in page and b'Test User' in page
    assert b'class="account-popover"' in page and b'eight@example.invalid' in page


def test_existing_account_schema_migrates_without_losing_password(tmp_path, monkeypatch):
    monkeypatch.setenv('DATABASE_URL', '')
    import sqlite3
    from werkzeug.security import generate_password_hash, check_password_hash
    path = tmp_path / 'previous.db'
    original_hash = generate_password_hash('previous-password')
    connection = sqlite3.connect(path)
    connection.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, language TEXT NOT NULL DEFAULT "en", created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)')
    connection.execute('INSERT INTO users(email,password_hash) VALUES(?,?)', ('existing@example.invalid', original_hash))
    connection.commit(); connection.close()
    monkeypatch.setattr(trustlens_core, 'DB_PATH', path)
    migrated = trustlens_core.db()
    row = migrated.execute('SELECT password_hash,name FROM users WHERE email=?', ('existing@example.invalid',)).fetchone()
    migrated.close()
    assert row['name'] is None and check_password_hash(row['password_hash'], 'previous-password')


def test_ip_address_classes_are_reported_separately():
    cases = {
        'http://192.0.2.10/login': 'documentation_ip',
        'https://198.51.100.4/': 'documentation_ip',
        'https://[2001:db8::1]/': 'documentation_ip',
        'http://127.0.0.1/': 'loopback',
        'http://[::1]/': 'loopback',
        'http://169.254.1.2/': 'link_local',
        'http://10.1.2.3/': 'private',
        'https://8.8.8.8/': 'ip',
    }
    for address, expected in cases.items():
        ids = {finding['id'] for finding in trustlens_core.assess(address, 'url')['findings']}
        assert expected in ids, address
        if expected == 'documentation_ip': assert 'private' not in ids and 'ip' not in ids


def test_banking_headers_and_account_suspension_evidence():
    message = ('From: Bank <notice@bank.example>\nReply-To: Help <claims@verify.example>\n\n'
               'Your account is suspended. Send your OTP and debit card details immediately.')
    result = trustlens_core.assess(message, 'message')
    ids = {finding['id'] for finding in result['findings']}
    assert {'threat', 'otp_request', 'card_request', 'reply_domain'} <= ids
    assert result['risk'] == 'High Risk'


def test_telugu_image_ocr_reaches_shared_rules(client):
    from pathlib import Path
    c, headers = client
    image = Image.new('RGB', (1300, 200), 'white')
    font = ImageFont.truetype(str(Path(__file__).parents[1] / 'static/assets/NotoSansTelugu.ttf'), 60)
    ImageDraw.Draw(image).text((30, 50), 'మీ OTP పంపండి', font=font, fill='black')
    buffer = io.BytesIO(); image.save(buffer, 'PNG'); buffer.seek(0)
    response = c.post('/api/scan/image', data={'files': (buffer, 'telugu-message.png')}, headers=headers)
    assert response.status_code == 200
    assert response.json['details']['ocr_languages'] == 'eng+tel'
    assert any(item['id'] == 'otp_request' for item in response.json['findings'])
