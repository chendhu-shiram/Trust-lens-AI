# TrustLens AI 2.0

**Think Before You Trust.** TrustLens AI combines local rules, a measured SMS spam classifier, OCR, QR decoding, file metadata and cross-evidence comparison. It supports nine routes: dashboard, universal scanner, URL, message, recruitment, image, document, history and model performance.

The homepage presents six analyzers: Universal, Message, Job & Internship, Website & URL, Image and Document. History and Model Performance are separate links beneath them. The Job & Internship page detects the offer type from the text or accepts an optional choice.

The site opens at login. Registration collects a name, email and password of at least eight characters, then returns to sign-in. All scanners, history and reports require an authenticated session. A signed-in account keeps its scans and language preference. Email ownership and account recovery are not implemented.

## Local setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000/ to sign in or register. On this machine, `python` is an unavailable Windows alias; the project virtual environment was created with `C:\Program Files\Odoo 20.0.20261028\python\python.exe`.

Tesseract OCR must be installed separately; Windows can use `winget install --id UB-Mannheim.TesseractOCR --exact`. Linux/Docker uses the `tesseract-ocr` package. Set `TESSERACT_CMD` if its executable is outside PATH and the standard Windows installation location. OCR errors produce an explicit unavailable status.

`GEMINI_API_KEY` is optional. Image Forensics reads it from a process environment variable or the ignored local `.env` file; process environment takes precedence. Only redacted findings are sent for explanations, and the deterministic risk score remains unchanged. Image Forensics uses `GEMINI_IMAGE_MODEL` (default `gemini-3.1-flash-lite`) through the Gemini REST API. Other analyzers retain their existing process-environment `GEMINI_MODEL` setting and Gemini behavior. `DATABASE_URL` selects Neon PostgreSQL from the environment or ignored local `.env` file; local SQLite remains available when it is absent. Render requires `DATABASE_URL`, a stable `SECRET_KEY`, and `COOKIE_SECURE=1`. See [DEPLOYMENT.md](DEPLOYMENT.md) for backup and migration steps.

## What the results mean

Scores are weighted local indicators, not probabilities or proof. URLs are parsed without visiting them. Image metadata cannot confirm manipulation or identify a generator. A low score means configured checks found no strong signal in the available evidence. Unreadable evidence is marked inconclusive.

The evaluated model classifies **English SMS spam**, not fraud or Telugu content. A limited set of local Telugu and Romanized Telugu request patterns is available; this has no measured detection accuracy. The language selector changes the display language without changing risk scores. See [MODEL_CARD.md](MODEL_CARD.md). For architecture, API, privacy, deployment and demo instructions, see the matching documents in this repository.

Telugu UI and PDF text use the bundled [Noto Sans Telugu](https://github.com/google/fonts/tree/main/ofl/notosanstelugu) font under the SIL Open Font License; the license is in `static/assets/NotoSansTelugu-OFL.txt`.
Image OCR uses bundled English and Telugu [Tesseract fast language data](https://github.com/tesseract-ocr/tessdata_fast), licensed under Apache 2.0 (`tessdata/LICENSE`). OCR accuracy on screenshots has not been measured. The bundle works with the local Tesseract executable and the Docker image.

## Verify

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --check static/app.js
```

See [DEVELOPMENT_PROGRESS.md](DEVELOPMENT_PROGRESS.md) for tested capabilities and remaining limits.

Run `.\.venv\Scripts\python.exe generate_testing_files.py` to create fictional local examples in `TESTING_FILES/`. These samples include messages, offers, images, QR codes, PDFs; the folder is excluded from Git.
