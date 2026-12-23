# Fictional demo workflow

1. Open Dashboard; observe actual zero or stored counts.
2. In Job Scanner paste: `Fictional recruiter: pay a registration fee today for a guaranteed job.`
3. In URL Scanner test `http://127.0.0.1/login` to show passive local-address analysis. Do not open it.
4. Upload a fictional offer-letter TXT or PDF containing an advance fee request.
5. Upload a screenshot with text or a QR image and inspect OCR/decoded findings.
6. In Universal Scanner add a message referencing `hr@alpha.example` and a link to `https://beta.example/apply`; inspect the domain relationship.
7. Download the PDF report and inspect History.
8. Open Model Performance and explain that the measured F1 describes SMS spam only.

The original prototype included message, URL, job and internship keyword analyzers plus an optional Gemini explanation. New work in this branch adds the nine-page UI, file extraction, QR, SQLite histories and reports, cross-evidence comparison and trained SMS classifier.
