# Privacy

Uploaded files are processed in memory. Original uploads and extracted full text are not stored. The SQLite history stores redacted findings, hashes and selected metadata. Account passwords are hashed; scans and language preferences are bound to signed-in accounts. Older anonymous scan rows remain in the database and can be transferred when their original browser session signs in. The browser cookie lasts up to 30 days.

When `GEMINI_API_KEY` is configured, redacted finding summaries are sent to Gemini for explanation. The risk score is calculated locally. The app makes no automatic request to a scanned website or QR destination. Delete an individual scan from History. For sensitive or shared deployments, use durable storage and operational account controls before production use.
