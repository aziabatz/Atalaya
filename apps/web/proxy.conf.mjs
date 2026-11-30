// `ng serve` proxy to the API. In compose.dev.yml, API_URL points to the `atalaya` service.
export default {
  '/api': { target: process.env.API_URL ?? 'http://localhost:8000' },
};
