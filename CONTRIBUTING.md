# Contributing

Thanks for improving Browser Storage Inspector.

## Local Setup

```bash
npm test
node --check app.js
node --check storage-audit.js
node --check sw.js
node --check tests/smoke.test.js
```

## Guidelines

- Keep the tool offline and dependency-free.
- Put audit logic in `storage-audit.js` and cover behavior with Node tests.
- Keep the first screen as the actual tool.
- Avoid committing local exports, browser session data, or generated caches.

## Pull Requests

Include the storage export shapes you tested and screenshots when UI changes.
