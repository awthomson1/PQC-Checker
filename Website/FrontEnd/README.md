# PQC Check frontend (React + Vite + TypeScript)

    npm install
    npm run dev          # http://localhost:5173, proxies /check to the API
    npm run build        # static site in dist/

The API sends no CORS headers, so the browser must reach `/check` same-origin:
- dev / `vite preview`: proxied to `API_URL` (default `http://127.0.0.1:8080`)
- production: serve `dist/` and route `/check` to the API from the same host
  (e.g. CloudFront with an S3 origin plus an API origin for `/check*`, or nginx),
  or set `VITE_API_BASE` at build time and add CORS to the API.
