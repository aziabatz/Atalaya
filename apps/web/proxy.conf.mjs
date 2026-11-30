// `ng serve` proxy to the API. In compose.dev.yaml, API_URL points to the `api` service.
export default {
  '/api': { target: process.env.API_URL ?? 'http://localhost:8000' },
};
