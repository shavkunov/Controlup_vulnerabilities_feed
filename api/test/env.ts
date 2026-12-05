// Loaded before any src module (see .mocharc.json): tests run against their own database.
const url = new URL(process.env.DATABASE_URL ?? 'postgresql://app:app@localhost:5432/exposure');
process.env.ADMIN_DATABASE_URL = url.toString();
url.pathname = '/exposure_test';
process.env.DATABASE_URL = url.toString();
process.env.NEWS_REFRESH_MINUTES = '0';
delete process.env.OPENAI_API_KEY;
delete process.env.NEWS_SOURCES;
