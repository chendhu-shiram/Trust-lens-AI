# API

All application APIs require a signed-in session; unauthenticated API requests return 401. JSON scanning POST requests also require `X-CSRF-Token`, available as `data-csrf` on each rendered page. Send multipart form data with `content`, optional `extra_content` values and up to three `files`; `category` may be `auto`, `url`, `message`, `job`, `internship`, `image`, `document`. Set `language` to `en` or `te` for the explanation language. The PDF route accepts `?lang=en|te` without changing stored scores.

| Endpoint | Method | Purpose |
|---|---|---|
| `/health`, `/ready` | GET | Process status |
| `/api/scan` | POST | Universal or selected-category analysis |
| `/api/scan/<category>` | POST | Forced category, including `investigation` |
| `/api/dashboard` | GET | Real totals and activity for signed-in account |
| `/api/scans` | GET | `q`, `risk`, `sort` (`newest`, `oldest`, `risk`) and 20-row `page` |
| `/api/scans/<id>` | GET, DELETE | Owned scan detail or deletion |
| `/api/scans/<id>/report` | GET | Owned PDF report |
| `/api/models` | GET | Measured model evaluation |
| `/register`, `/login` | GET, POST | Account access; form CSRF required |
| `/logout` | POST | End account session |
| `/api/preferences/language` | POST | Save `en` or `te` for the signed-in account |

Errors use JSON `{ "error": "..." }` and appropriate 400, 403, 404, 413 or 429 status codes. The original `/`, `/url`, `/job`, `/internship` POST paths accept their previous form field names and now return JSON analysis.

Risk bands: Low Risk 0–14, Needs Verification 15–34, Medium Risk 35–69, High Risk 70–100, Inconclusive when no score is justified. Scores are local heuristics, not probabilities.
