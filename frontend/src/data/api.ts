/**
 * Public facade for feature-level live API modules.
 *
 * Only real backend endpoints implemented in `src/udas/api/app.py` are exported here.
 * Fictional CRUD operations are intentionally NOT defined.
 */

export { checkBackendReadiness } from "./health";
export { ApiClientError } from "./client";
