# GGX Backend — Phase 3C Catalogue API Reference

**Status:** Verified against live Flask `create_app('testing').url_map` and backend route/service source files  
**Alembic Schema Revision:** `d8b4e2a19f03` (single head)  
**Total Endpoints:** **55** (7 Public Discovery + 48 RBAC-Protected Admin Endpoints, 0 duplicate `(method, rule)` pairs)

---

## Table of Contents

1. [Global Conventions & Envelopes](#1-global-conventions--envelopes)
2. [A. Public Catalogue Discovery Endpoints (`/api`)](#2-a-public-catalogue-discovery-endpoints-api)
3. [B. Admin Core Catalogue Endpoints (`/api/admin`)](#3-b-admin-core-catalogue-endpoints-apiadmin)
4. [C. Admin Listing Fields & Options Endpoints (`/api/admin`)](#4-c-admin-listing-fields--options-endpoints-apiadmin)
5. [D. Admin Overrides, Draft Preview, Publication & Version History Endpoints (`/api/admin`)](#5-d-admin-overrides-draft-preview-publication--version-history-endpoints-apiadmin)
6. [E. Authorization & RBAC Matrix](#6-e-authorization--rbac-matrix)
7. [F. Error Envelope, HTTP Status Codes & Validation Rules](#7-f-error-envelope-http-status-codes--validation-rules)

---

## 1. Global Conventions & Envelopes

### Response Envelopes

All JSON responses follow the shared envelope defined in [app/routes/_catalogue_http.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/_catalogue_http.py):

- **Success (Single Resource / Mutation)**
  ```json
  {
    "status": "success",
    "message": "Optional human-readable confirmation",
    "data": {
      "<resource_key>": { ... }
    }
  }
  ```
- **Success (Paginated Collection)**
  ```json
  {
    "status": "success",
    "data": {
      "<items_key>": [ ... ],
      "pagination": {
        "total": 0,
        "page": 1,
        "per_page": 20,
        "total_pages": 0
      }
    }
  }
  ```
- **Error Envelope**
  ```json
  {
    "status": "error",
    "error": "<machine_error_code>",
    "message": "<human_readable_message>"
  }
  ```
  - Optional extra keys inside `details` are merged at top level on two specific errors:
    - `PublicationValidationError` (`400`, `validation_error`): adds `"issues": [{"code", "severity", "message", "field_id", "field_key"}, ...]` when `exc.issues` is non-empty.
    - `PublicationRevisionMismatchError` (`409`, `catalogue_conflict`): adds `"expected_draft_revision": int` and `"actual_draft_revision": int`.

### Common HTTP Boundary Rules

- **UUID Path & Query Parameters:** Validated with `validate_uuid_path_param` / `parse_optional_uuid_query_param` using `coerce_domain_uuid`; malformed or blank supplied UUIDs return `400 validation_error`.
- **Pagination Query Parameters:** `page` defaults to `1` (`>= 1`), `per_page` defaults to `20` (`1 <= per_page <= 100`). Parsed strictly by `parse_int_query_param` (base-10 integer string with optional `+`/`-`, rejecting underscores/blanks/non-digits); out-of-range values return `400 validation_error`.
- **Boolean Query Parameters:** Parsed by `parse_optional_bool_query_param`, accepting case-insensitive `true`, `1`, `false`, `0`; invalid strings return `400 validation_error`.
- **JSON Request Bodies:** Non-publish mutation endpoints require `Content-Type: application/json` and a JSON object (`dict`) via `parse_json_object()`, returning `400 invalid_request` otherwise. All mutation endpoints enforce `validate_json_fields` allowlists (`Unsupported fields: ...`), rejecting unknown properties with `400 validation_error`. Partial `PATCH` endpoints require `require_non_empty=True` (`{}` -> `400 validation_error`).
- **Actor Identity Attribution:** All 31 Admin `POST`/`PATCH`/`DELETE` catalogue routes pass `actor_user_id=get_jwt_identity()` to the service layer, which records atomic `AuditLog` entries in the same SQLAlchemy transaction.
- **Public vs Admin Serialization Boundaries:**
  - Public `GamePlatform` responses omit internal revision tracking (`draft_revision`, `published_revision`, `has_unpublished_changes`).
  - Public `PublishedListingSchema` responses omit internal administrative fields (`created_by`, `draft_revision_at_publish`).
  - Decimal validation bounds (`min_value`, `max_value`, `min_value_override`, `max_value_override`) serialize as strings (`str(val)`) or `null`. Dates (`min_date`, `max_date`, `min_date_override`, `max_date_override`) expect `YYYY-MM-DD` strings (validated by `parse_optional_iso_date_value`) and serialize as ISO date strings or `null`. Timestamps serialize in UTC ISO-8601 format.

---

## 2. A. Public Catalogue Discovery Endpoints (`/api`)

Registered by blueprint `catalogue_public` (`url_prefix='/api'`) in [app/routes/catalogue_public.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/catalogue_public.py). All 7 endpoints are unauthenticated (`PUBLIC`), read-only (`GET`), and enforce active/published gating.

| Method | Path | Purpose | Service Function | Notes |
| --- | --- | --- | --- | --- |
| `GET` | `/api/games` | List active catalogue games | `list_games(..., is_active=True)` | Public whitelist; search by name/slug |
| `GET` | `/api/games/<game_id>` | Get one active game | `get_game(coerced_game_id, active_only=True)` | Inactive game returns `404 game_not_found` |
| `GET` | `/api/platforms` | List active catalogue platforms | `list_platforms(..., is_active=True)` | Public whitelist; search by name/slug |
| `GET` | `/api/platforms/<platform_id>` | Get one active platform | `get_platform(coerced_platform_id, active_only=True)` | Inactive platform returns `404 platform_not_found` |
| `GET` | `/api/game-platforms` | List active published GamePlatforms with active parents | `list_game_platforms(..., is_active=True, has_published=True, require_active_parents=True)` | Uses `current_config_version > 0` as published authority |
| `GET` | `/api/game-platforms/<game_platform_id>` | Get one active published GamePlatform with active parents | `get_game_platform(coerced_gp_id, public_only=True)` | Missing/inactive/unpublished hidden behind `404 game_platform_not_found` |
| `GET` | `/api/game-platforms/<game_platform_id>/listing-schema` | Get current immutable published listing schema snapshot | `get_published_listing_schema(coerced_gp_id, version_number=None, allow_inactive_entities=False)` | Reads immutable `GamePlatformConfigVersion`; hides missing/inactive/unpublished behind `404 listing_schema_not_found` |

### Endpoint Details — Public Discovery

1. **`GET /api/games`**
   - **Query Params:** `page` (int, default `1`), `per_page` (int, default `20`, max `100`), `search` (str, optional, wildcard-escaped `ILIKE` on `name`/`slug`).
   - **Response (`200 OK`):** `data.games[]` (`id`, `name`, `slug`, `description`, `icon_url`, `is_active`, `display_order`, `created_at`, `updated_at`) + `data.pagination`.

2. **`GET /api/games/<game_id>`**
   - **Path Param:** `game_id` (UUID).
   - **Response (`200 OK`):** `data.game` (same fields as list item). **Errors:** `400 validation_error`, `404 game_not_found`.

3. **`GET /api/platforms`**
   - **Query Params:** `page`, `per_page`, `search`.
   - **Response (`200 OK`):** `data.platforms[]` (`id`, `name`, `slug`, `description`, `is_active`, `display_order`, `created_at`, `updated_at`) + `data.pagination`.

4. **`GET /api/platforms/<platform_id>`**
   - **Path Param:** `platform_id` (UUID).
   - **Response (`200 OK`):** `data.platform`. **Errors:** `400 validation_error`, `404 platform_not_found`.

5. **`GET /api/game-platforms`**
   - **Query Params:** `page`, `per_page`, `game_id` (UUID, optional), `platform_id` (UUID, optional), `search` (str, optional; matches associated game/platform name or slug).
   - **Response (`200 OK`):** `data.game_platforms[]` (`id`, `game_id`, `platform_id`, `is_active`, `display_order`, `current_config_version`, `created_at`, `updated_at`) + `data.pagination`.

6. **`GET /api/game-platforms/<game_platform_id>`**
   - **Path Param:** `game_platform_id` (UUID).
   - **Response (`200 OK`):** `data.game_platform`. **Errors:** `400 validation_error`, `404 game_platform_not_found` (when missing, inactive, parent inactive, or `current_config_version == 0`).

7. **`GET /api/game-platforms/<game_platform_id>/listing-schema`**
   - **Path Param:** `game_platform_id` (UUID).
   - **Response (`200 OK`):**
     ```json
     {
       "status": "success",
       "data": {
         "listing_schema": {
           "config_version_id": "<uuid>",
           "game_platform_id": "<uuid>",
           "version_number": 1,
           "schema_hash": "<64-char-sha256>",
           "created_at": "<utc-iso8601>",
           "schema_snapshot": {
             "schema_format_version": 1,
             "game": {"id": "<uuid>", "slug": "...", "name": "..."},
             "platform": {"id": "<uuid>", "slug": "...", "name": "..."},
             "game_platform_id": "<uuid>",
             "fields": [ ... ]
           }
         }
       }
     }
     ```
   - **Errors:** `400 validation_error`, `404 listing_schema_not_found`.

---

## 3. B. Admin Core Catalogue Endpoints (`/api/admin`)

Registered by blueprint `catalogue_admin_core` (`url_prefix='/api/admin'`) in [app/routes/catalogue_admin_core.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/catalogue_admin_core.py).  
**Authorization:** `GET` -> `@require_permissions('catalogue.view_all')`; `POST`/`PATCH`/`DELETE` -> `@require_permissions('catalogue.manage')`.

### Summary Table (18 Endpoints)

| Resource | Method | Path | Service Function | Status |
| --- | --- | --- | --- | --- |
| Games | `GET` | `/api/admin/games` | `list_games` | `200` |
| Games | `POST` | `/api/admin/games` | `create_game` | `201` |
| Games | `GET` | `/api/admin/games/<game_id>` | `get_game(..., active_only=False)` | `200` |
| Games | `PATCH` | `/api/admin/games/<game_id>` | `update_game` | `200` |
| Games | `PATCH` | `/api/admin/games/<game_id>/status` | `set_game_active` | `200` |
| Games | `DELETE` | `/api/admin/games/<game_id>` | `delete_game` | `200` |
| Platforms | `GET` | `/api/admin/platforms` | `list_platforms` | `200` |
| Platforms | `POST` | `/api/admin/platforms` | `create_platform` | `201` |
| Platforms | `GET` | `/api/admin/platforms/<platform_id>` | `get_platform(..., active_only=False)` | `200` |
| Platforms | `PATCH` | `/api/admin/platforms/<platform_id>` | `update_platform` | `200` |
| Platforms | `PATCH` | `/api/admin/platforms/<platform_id>/status` | `set_platform_active` | `200` |
| Platforms | `DELETE` | `/api/admin/platforms/<platform_id>` | `delete_platform` | `200` |
| GamePlatforms | `GET` | `/api/admin/game-platforms` | `list_game_platforms(..., require_active_parents=False)` | `200` |
| GamePlatforms | `POST` | `/api/admin/game-platforms` | `create_game_platform` | `201` |
| GamePlatforms | `GET` | `/api/admin/game-platforms/<game_platform_id>` | `get_game_platform(..., public_only=False)` | `200` |
| GamePlatforms | `PATCH` | `/api/admin/game-platforms/<game_platform_id>` | `update_game_platform` | `200` |
| GamePlatforms | `PATCH` | `/api/admin/game-platforms/<game_platform_id>/status` | `set_game_platform_active` | `200` |
| GamePlatforms | `DELETE` | `/api/admin/game-platforms/<game_platform_id>` | `delete_game_platform` | `200` |

### Endpoint Contracts — Games

- **`GET /api/admin/games`**
  - Query params: `page`, `per_page`, `is_active` (bool, optional), `search` (str, optional).
  - Returns `data.games[]` (`serialize_admin_game`) + `data.pagination`.
- **`POST /api/admin/games`** (`201`)
  - Required JSON: `name` (str <= 100), `slug` (slug <= 100).
  - Optional JSON: `description` (str <= 5000 or null), `icon_url` (HTTP(S) URL <= 2048 without whitespace/control chars/credentials, or null), `display_order` (int >= 0, default `0`).
  - Response: `data.game`. **Errors:** `400`, `409 catalogue_conflict` (case-insensitive name/slug duplicate).
- **`GET /api/admin/games/<game_id>`** -> `data.game` (active or inactive). **Errors:** `400`, `404 game_not_found`.
- **`PATCH /api/admin/games/<game_id>`**
  - Allowed JSON (non-empty): `name`, `slug`, `description`, `icon_url`, `display_order` (preserves `UNSET` vs explicit `null`).
  - Response: `data.game`. **Errors:** `400`, `404 game_not_found`, `409 catalogue_conflict`.
- **`PATCH /api/admin/games/<game_id>/status`**
  - Required JSON: `is_active` (strict boolean).
  - Response: `data.game`. **Errors:** `400`, `404 game_not_found`.
- **`DELETE /api/admin/games/<game_id>`**
  - Response: `data: {"deleted_game_id": "<uuid>"}`. **Errors:** `400`, `404 game_not_found`, `409 catalogue_dependency_error` (blocked if referenced by `GamePlatform` or `GameListingField`).

### Endpoint Contracts — Platforms

- **`GET /api/admin/platforms`** -> Query params: `page`, `per_page`, `is_active`, `search`. Returns `data.platforms[]` + `data.pagination`.
- **`POST /api/admin/platforms`** (`201`)
  - Required JSON: `name` (<= 100), `slug` (<= 64).
  - Optional JSON: `description` (<= 5000 or null), `display_order` (int >= 0, default `0`).
  - Response: `data.platform`. **Errors:** `400`, `409 catalogue_conflict`.
- **`GET /api/admin/platforms/<platform_id>`** -> `data.platform`. **Errors:** `400`, `404 platform_not_found`.
- **`PATCH /api/admin/platforms/<platform_id>`** -> Allowed (non-empty): `name`, `slug`, `description`, `display_order`. Returns `data.platform`.
- **`PATCH /api/admin/platforms/<platform_id>/status`** -> Required: `is_active` (bool). Returns `data.platform`.
- **`DELETE /api/admin/platforms/<platform_id>`** -> Response: `data: {"deleted_platform_id": "<uuid>"}`. **Errors:** `409 catalogue_dependency_error` if referenced by `GamePlatform`.

### Endpoint Contracts — GamePlatforms

- **`GET /api/admin/game-platforms`**
  - Query params: `page`, `per_page`, `game_id` (UUID), `platform_id` (UUID), `is_active` (bool), `has_published` (bool; filters `current_config_version > 0` vs `== 0`), `search`.
  - Returns `data.game_platforms[]` (`serialize_admin_game_platform`, which exposes `current_config_version`, `draft_revision`, `published_revision`, `has_unpublished_changes`) + `data.pagination`.
- **`POST /api/admin/game-platforms`** (`201`)
  - Required JSON: `game_id`, `platform_id`. Optional JSON: `display_order` (int >= 0, default `0`), `is_active` (bool, default `true`). Both parents must exist and (if `is_active=True`) be active; rejects duplicates with `409`.
  - Response: `data.game_platform`. **Errors:** `400`, `404 game_not_found` / `platform_not_found`, `409 catalogue_conflict`.
- **`GET /api/admin/game-platforms/<game_platform_id>`** -> `data.game_platform`. **Errors:** `400`, `404 game_platform_not_found`.
- **`PATCH /api/admin/game-platforms/<game_platform_id>`**
  - Allowed JSON (non-empty): `display_order` only (`game_id`/`platform_id` are immutable).
- **`PATCH /api/admin/game-platforms/<game_platform_id>/status`**
  - Required JSON: `is_active` (bool). Activating (`true`) requires both parent `Game` and `Platform` to be active (`409 catalogue_conflict` otherwise).
- **`DELETE /api/admin/game-platforms/<game_platform_id>`**
  - Permanently deletes an unused, unpublished draft association (`data: {"deleted_game_platform_id": "<uuid>"}`).
  - **Errors:** `409 catalogue_dependency_error` if published (`current_config_version > 0` / `published_revision IS NOT NULL` / has config versions) or referenced by fields or overrides.

---

## 4. C. Admin Listing Fields & Options Endpoints (`/api/admin`)

Registered by blueprint `catalogue_admin_fields` (`url_prefix='/api/admin'`) in [app/routes/catalogue_admin_fields.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/catalogue_admin_fields.py).  
**Authorization:** `GET` -> `catalogue.view_all`; `POST`/`PATCH`/`DELETE` -> `catalogue.manage`.

### Summary Table (12 Endpoints)

| Method | Path | Service Function | Status |
| --- | --- | --- | --- |
| `GET` | `/api/admin/listing-fields` | `list_game_listing_fields` | `200` |
| `POST` | `/api/admin/listing-fields` | `create_game_listing_field` | `201` |
| `GET` | `/api/admin/listing-fields/<field_id>` | `get_game_listing_field` | `200` |
| `PATCH` | `/api/admin/listing-fields/<field_id>` | `update_game_listing_field` | `200` |
| `PATCH` | `/api/admin/listing-fields/<field_id>/status` | `set_game_listing_field_active` | `200` |
| `DELETE` | `/api/admin/listing-fields/<field_id>` | `delete_game_listing_field` | `200` |
| `GET` | `/api/admin/listing-fields/<field_id>/options` | `get_game_listing_field` + `list_game_listing_field_options` | `200` |
| `POST` | `/api/admin/listing-fields/<field_id>/options` | `create_game_listing_field_option` | `201` |
| `GET` | `/api/admin/listing-fields/<field_id>/options/<option_id>` | `get_game_listing_field_option(..., field_id=...)` | `200` |
| `PATCH` | `/api/admin/listing-fields/<field_id>/options/<option_id>` | `update_game_listing_field_option(..., field_id=...)` | `200` |
| `PATCH` | `/api/admin/listing-fields/<field_id>/options/<option_id>/status` | `set_game_listing_field_option_active(..., field_id=...)` | `200` |
| `DELETE` | `/api/admin/listing-fields/<field_id>/options/<option_id>` | `delete_game_listing_field_option(..., field_id=...)` | `200` |

### Endpoint Contracts — Listing Fields (`/api/admin/listing-fields`)

- **`GET /api/admin/listing-fields`**
  - Query params: `page`, `per_page`, `game_id` (UUID), `game_platform_id` (UUID), `scope` (`'game'` or `'game_platform'`), `field_type` (`text`, `long_text`, `number`, `select`, `multi_select`, `boolean`, `date`), `is_active` (bool), `is_published` (bool), `search` (matches `field_key`/`label`).
  - Returns `data.listing_fields[]` (`serialize_admin_game_listing_field`) + `data.pagination`.
- **`POST /api/admin/listing-fields`** (`201`)
  - Required JSON: `game_id`, `field_key` (snake_case), `label`, `field_type`.
  - Optional JSON: `game_platform_id` (omit/`null` for `scope='game'`; provide GP UUID belonging to `game_id` for `scope='game_platform'`), `help_text`, `placeholder`, `is_required` (default `false`), `display_order` (default `0`), `min_length`, `max_length`, `regex_pattern`, `min_value`, `max_value`, `allow_decimal`, `min_date` (`YYYY-MM-DD` or null), `max_date` (`YYYY-MM-DD` or null), `min_selections`, `max_selections`.
  - Rule enforcement: incompatible validation attrs for `field_type` rejected (`400`); increments affected `GamePlatform.draft_revision`.
  - Response: `data.listing_field` (includes `is_published`, `first_published_at`).
- **`GET /api/admin/listing-fields/<field_id>`** -> `data.listing_field`.
- **`PATCH /api/admin/listing-fields/<field_id>`**
  - Allowed JSON (non-empty): `field_key`, `field_type`, `label`, `help_text`, `placeholder`, `is_required`, `display_order`, `min_length`, `max_length`, `regex_pattern`, `min_value`, `max_value`, `allow_decimal`, `min_date`, `max_date`, `min_selections`, `max_selections`.
  - Ownership (`game_id`, `game_platform_id`, `scope`) is not in `_UPDATE_FIELD_ALLOWED`. Published fields (`first_published_at IS NOT NULL`) cannot mutate `field_key` or `field_type` (`409 catalogue_conflict`).
- **`PATCH /api/admin/listing-fields/<field_id>/status`** -> Required: `is_active` (bool).
- **`DELETE /api/admin/listing-fields/<field_id>`** -> Returns `data: {"deleted_listing_field_id": "<uuid>"}`. Blocks with `409 catalogue_dependency_error` if published (`first_published_at IS NOT NULL`) or referenced by options/overrides.

### Endpoint Contracts — Listing Field Options (`/api/admin/listing-fields/<field_id>/options`)

- Only valid on option-capable fields (`field_type` in `{'select', 'multi_select'}`). Nested routes strictly enforce that `option.field_id == <field_id>` (mismatched field returns `404 game_listing_field_option_not_found`).
- **`GET /api/admin/listing-fields/<field_id>/options`**
  - Verifies parent field exists (`404 game_listing_field_not_found` otherwise).
  - Query params: `page`, `per_page`, `is_active` (bool), `is_published` (bool), `search`. Sorted by `display_order ASC, option_value ASC, id ASC`.
  - Returns `data.options[]` (`serialize_admin_game_listing_field_option`) + `data.pagination`.
- **`POST /api/admin/listing-fields/<field_id>/options`** (`201`)
  - Required JSON: `option_value`, `option_label`. Optional JSON: `display_order` (default `0`).
  - Also enforces uniqueness against Mode B `added_option_value` on affected GamePlatforms (`409 catalogue_conflict`).
  - Returns `data.option`.
- **`GET /api/admin/listing-fields/<field_id>/options/<option_id>`** -> `data.option`.
- **`PATCH /api/admin/listing-fields/<field_id>/options/<option_id>`**
  - Allowed JSON (non-empty): `option_value`, `option_label`, `display_order`. Published options cannot change `option_value` (`409 catalogue_conflict`).
- **`PATCH /api/admin/listing-fields/<field_id>/options/<option_id>/status`** -> Required: `is_active` (bool).
- **`DELETE /api/admin/listing-fields/<field_id>/options/<option_id>`** -> `data: {"deleted_option_id": "<uuid>"}`. Blocks with `409 catalogue_dependency_error` if published or referenced by Mode A overrides.

---

## 5. D. Admin Overrides, Draft Preview, Publication & Version History Endpoints (`/api/admin`)

Registered by blueprint `catalogue_admin_config` (`url_prefix='/api/admin'`) in [app/routes/catalogue_admin_config.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/catalogue_admin_config.py).  
**Authorization:** `GET` -> `catalogue.view_all`; `POST`/`PATCH`/`DELETE` -> `catalogue.manage`.

### Summary Table (18 Endpoints)

| Group | Method | Path | Service Function | Status |
| --- | --- | --- | --- | --- |
| Field Overrides | `GET` | `/api/admin/field-overrides` | `list_game_platform_field_overrides` | `200` |
| Field Overrides | `POST` | `/api/admin/field-overrides` | `create_game_platform_field_override` | `201` |
| Field Overrides | `GET` | `/api/admin/field-overrides/<override_id>` | `get_game_platform_field_override` | `200` |
| Field Overrides | `PATCH` | `/api/admin/field-overrides/<override_id>` | `update_game_platform_field_override` | `200` |
| Field Overrides | `DELETE` | `/api/admin/field-overrides/<override_id>` | `delete_game_platform_field_override` | `200` |
| Option Overrides (Shared Read) | `GET` | `/api/admin/option-overrides` | `list_game_platform_field_option_overrides` | `200` |
| Option Overrides (Shared Read) | `GET` | `/api/admin/option-overrides/<override_id>` | `get_game_platform_field_option_override` | `200` |
| Option Overrides (Mode A) | `POST` | `/api/admin/option-overrides/inherited` | `create_inherited_option_override` | `201` |
| Option Overrides (Mode A) | `PATCH` | `/api/admin/option-overrides/inherited/<override_id>` | `update_inherited_option_override` | `200` |
| Option Overrides (Mode A) | `DELETE` | `/api/admin/option-overrides/inherited/<override_id>` | `delete_inherited_option_override` | `200` |
| Option Overrides (Mode B) | `POST` | `/api/admin/option-overrides/platform-added` | `create_platform_added_option` | `201` |
| Option Overrides (Mode B) | `PATCH` | `/api/admin/option-overrides/platform-added/<override_id>` | `update_platform_added_option` | `200` |
| Option Overrides (Mode B) | `PATCH` | `/api/admin/option-overrides/platform-added/<override_id>/status` | `set_platform_added_option_active` | `200` |
| Option Overrides (Mode B) | `DELETE` | `/api/admin/option-overrides/platform-added/<override_id>` | `delete_platform_added_option` | `200` |
| Schema & Publish | `GET` | `/api/admin/game-platforms/<game_platform_id>/draft-schema` | `resolve_draft_listing_schema` | `200` |
| Schema & Publish | `POST` | `/api/admin/game-platforms/<game_platform_id>/publish` | `publish_game_platform_config` | `200` |
| Config Versions | `GET` | `/api/admin/game-platforms/<game_platform_id>/config-versions` | `list_game_platform_config_versions` | `200` |
| Config Versions | `GET` | `/api/admin/game-platforms/<game_platform_id>/config-versions/<version_number>` | `get_published_listing_schema(..., allow_inactive_entities=True)` | `200` |

### Endpoint Contracts — Field Overrides (`/api/admin/field-overrides`)

Only valid for common (`scope='game'`) fields belonging to the same `game_id` as the `GamePlatform`. Tri-state `is_active_override` (`true`, `false`, or `null` to inherit) is updated via `PATCH /field-overrides/<override_id>` (no separate `/status` route).

- **`GET /api/admin/field-overrides`**
  - Query params: `page`, `per_page`, `game_id`, `game_platform_id`, `field_id`, `is_active_override`, `is_required_override`, `is_published`, `search`.
  - Returns `data.field_overrides[]` (`serialize_admin_field_override`) + `data.pagination`.
- **`POST /api/admin/field-overrides`** (`201`)
  - Required JSON: `game_platform_id`, `field_id`.
  - Optional JSON: `label_override`, `help_text_override`, `clear_help_text` (bool, default `false`), `placeholder_override`, `clear_placeholder` (bool, default `false`), `is_required_override` (bool/null), `is_active_override` (bool/null), `display_order_override` (int >= 0/null), `min_length_override`, `max_length_override`, `regex_pattern_override`, `min_value_override`, `max_value_override`, `allow_decimal_override`, `min_date_override` (`YYYY-MM-DD`/null), `max_date_override` (`YYYY-MM-DD`/null), `min_selections_override`, `max_selections_override`.
  - Returns `data.field_override`. **Errors:** `400`, `404 game_platform_not_found` / `game_listing_field_not_found`, `409 catalogue_conflict` (duplicate pair, cross-game, platform-scoped field).
- **`GET /api/admin/field-overrides/<override_id>`** -> `data.field_override`.
- **`PATCH /api/admin/field-overrides/<override_id>`** -> Same optional override fields (`UNSET` vs explicit `null` preserved, non-empty required); ownership fields rejected by allowlist. Returns `data.field_override`.
- **`DELETE /api/admin/field-overrides/<override_id>`** -> `data: {"deleted_field_override_id": "<uuid>"}`. Blocks with `409 catalogue_dependency_error` if published (`first_published_at IS NOT NULL`).

### Endpoint Contracts — Option Overrides (`/api/admin/option-overrides`)

- **`GET /api/admin/option-overrides`**
  - Query params: `page`, `per_page`, `game_id`, `game_platform_id`, `field_id`, `option_id` (Mode A only), `mode` (`'inherited_override'` or `'platform_added'`), `is_excluded` (Mode A only), `added_is_active` (Mode B only), `is_published` (only valid when `mode='platform_added'`), `search`.
  - Mode-contradictory filters return `400 validation_error`.
  - Returns `data.option_overrides[]` (`serialize_admin_option_override`; note `is_published` is `null` for Mode A rows) + `data.pagination`.
- **`GET /api/admin/option-overrides/<override_id>`** -> `data.option_override`.
- **Mode A (`/api/admin/option-overrides/inherited`):**
  - `POST` (`201`): Required `game_platform_id`, `option_id`; optional `is_excluded` (bool, default `false`), `label_override`, `display_order_override`.
  - `PATCH /inherited/<override_id>`: Allowed (non-empty) `is_excluded`, `label_override`, `display_order_override`. Resetting to `{"is_excluded": false, "label_override": null, "display_order_override": null}` retains the row.
  - `DELETE /inherited/<override_id>`: Returns `data: {"deleted_option_override_id": "<uuid>"}`. Blocked (`409 catalogue_dependency_error`) if the `GamePlatform` has publication history (`is_game_platform_published`).
- **Mode B (`/api/admin/option-overrides/platform-added`):**
  - `POST` (`201`): Required `game_platform_id`, `field_id`, `added_option_value`, `added_option_label`; optional `added_display_order` (int >= 0, default `0`), `added_is_active` (bool, default `true`).
  - `PATCH /platform-added/<override_id>`: Allowed (non-empty) `added_option_value`, `added_option_label`, `added_display_order`. Published Mode B rows cannot change `added_option_value` (`409 catalogue_conflict`).
  - `PATCH /platform-added/<override_id>/status`: Required `added_is_active` (bool).
  - `DELETE /platform-added/<override_id>`: Returns `data: {"deleted_option_override_id": "<uuid>"}`. Blocked (`409 catalogue_dependency_error`) if `first_published_at IS NOT NULL`.

### Endpoint Contracts — Draft Preview, Publication & Version History

- **`GET /api/admin/game-platforms/<game_platform_id>/draft-schema`**
  - Query params: `include_inactive` (bool, default `false`), `include_excluded` (bool, default `false`).
  - Strictly read-only (`no_autoflush`, no revision increments, no audit logs).
  - Returns `data.draft_schema` (`serialize_admin_draft_schema`): `game_*`, `platform_*`, `game_platform_id`, `game_platform_is_active`, `draft_revision`, `published_revision`, `current_config_version`, `has_unpublished_changes`, `include_inactive`, `include_excluded`, `has_blocking_errors`, `fields[]`, `validation_issues[]`.

- **`POST /api/admin/game-platforms/<game_platform_id>/publish`**
  - Body: Optional JSON object (`parse_optional_json_object()`, empty body defaults to `{}`). Allowed field: `expected_draft_revision` (`null`, omitted, or positive integer `>= 1`; strictly rejects booleans/strings/floats/`<= 0` with `400 validation_error`).
  - **Response (`200 OK`):** Returns `data.publication` (`serialize_publish_result`): `game_platform_id`, `game_id`, `platform_id`, `published`, `version_created`, `unchanged`, `config_version_id`, `version_number`, `draft_revision`, `published_revision`, `has_unpublished_changes`, `schema_hash`, `created_at`, `created_by`, `first_published_entities_stamped`, and embedded `published_schema`.
  - **Errors:**
    - `400 validation_error` (invalid `expected_draft_revision` or blocking schema readiness `issues[]` attached under `"issues"`).
    - `404 game_platform_not_found`.
    - `409 catalogue_conflict` (`PublicationRevisionMismatchError` adds `expected_draft_revision` & `actual_draft_revision`, or inactive Game/Platform/GamePlatform `PublicationConflictError`).

- **`GET /api/admin/game-platforms/<game_platform_id>/config-versions`**
  - Query params: `page`, `per_page`.
  - Returns `data.config_versions[]` (lightweight summaries ordered `version_number DESC, id DESC`: `id`, `game_platform_id`, `version_number`, `draft_revision_at_publish`, `schema_hash`, `created_at`, `created_by`) + `data.pagination`. Does **not** return `schema_snapshot`.

- **`GET /api/admin/game-platforms/<game_platform_id>/config-versions/<version_number>`**
  - Path params: `game_platform_id` (UUID), `version_number` (positive base-10 integer `>= 1`; invalid returns `400 validation_error`).
  - Uses `allow_inactive_entities=True` so historical snapshots remain inspectable even after Game, Platform, or GamePlatform deactivation.
  - Returns `data.config_version` (`serialize_admin_published_schema`, including `created_by`, `draft_revision_at_publish`, and `schema_snapshot`).
  - **Errors:** `400 validation_error`, `404 game_platform_not_found`, `404 published_schema_not_found`.

---

## 6. E. Authorization & RBAC Matrix

Verified against [app/seed.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/seed.py) and `@require_permissions` decorators in all four catalogue blueprints ([app/services/authorization/decorators.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/services/authorization/decorators.py)):

| Blueprint / Group | Endpoints | Required Permission | `buyer` | `seller` | `operations_staff` | `super_admin` |
| --- | --- | --- | --- | --- | --- | --- |
| `catalogue_public` (7 `GET`) | `/api/games*`, `/api/platforms*`, `/api/game-platforms*`, `.../listing-schema` | Public (unauthenticated) | Allowed | Allowed | Allowed | Allowed |
| Admin Read (`17 GET` across `catalogue_admin_core`, `catalogue_admin_fields`, `catalogue_admin_config`) | `/api/admin/**` (`GET`) | `catalogue.view_all` | `403` | `403` | Allowed (`200`/`404`/`400`) | Allowed (`200`/`404`/`400`) |
| Admin Write (`31 POST`/`PATCH`/`DELETE` across all 3 admin blueprints) | `/api/admin/**` (`POST`/`PATCH`/`DELETE`) | `catalogue.manage` | `403` | `403` | `403` | Allowed (`200`/`201`/`400`/`404`/`409`) |

- **Unauthenticated / Revoked / Suspended Token Requests on `/api/admin/**`:** Rejected with HTTP `401` by `Flask-JWT-Extended` / [app/services/authentication/jwt_callbacks.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/services/authentication/jwt_callbacks.py) before route handlers execute.
- **Permission Resolution:** `@require_permissions(...)` verifies JWT, loads the live `User` from PostgreSQL, and queries effective `RolePermission` rows on every request. Insufficient permissions return HTTP `403` with `{"status": "error", "error": "insufficient_permissions", ...}`.

---

## 7. F. Error Envelope, HTTP Status Codes & Validation Rules

All catalogue endpoints translate domain and request exceptions through `handle_catalogue_error()` in [app/routes/_catalogue_http.py](file:///c:/Users/USER/Desktop/GOOD%20GAMING%20EXCHANGE/ggx_backend/app/routes/_catalogue_http.py#L724-L860):

| Exception Type(s) | HTTP Status | Error Code (`"error"`) | Extra Envelope Keys |
| --- | --- | --- | --- |
| `CatalogueInvalidRequestError` | `400` | `invalid_request` | None |
| `PublicationValidationError` | `400` | `validation_error` | `issues` (when non-empty) |
| `CatalogueRequestValidationError`, all `*ValidationError` subclasses (`Game*`, `Platform*`, `GamePlatform*`, `GameListingField*`, `GameListingFieldOption*`, `GamePlatformFieldOverride*`, `GamePlatformFieldOptionOverride*`, `SchemaResolver*`) | `400` | `validation_error` | None |
| `GameNotFoundError` | `404` | `game_not_found` | None |
| `PlatformNotFoundError` | `404` | `platform_not_found` | None |
| `GameListingFieldNotFoundError` | `404` | `game_listing_field_not_found` | None |
| `GameListingFieldOptionNotFoundError` | `404` | `game_listing_field_option_not_found` | None |
| `GamePlatformFieldOverrideNotFoundError` | `404` | `game_platform_field_override_not_found` | None |
| `GamePlatformFieldOptionOverrideNotFoundError` | `404` | `game_platform_field_option_override_not_found` | None |
| `GamePlatformNotFoundError`, `PublishedSchemaNotFoundError`, `GamePlatformConflictError` when `public=True` | `404` | `game_platform_not_found` or `listing_schema_not_found` | None (masks inactive/unpublished status publicly) |
| `GamePlatformNotFoundError` (`public=False`) | `404` | `game_platform_not_found` | None |
| `PublishedSchemaNotFoundError` (`public=False`) | `404` | `published_schema_not_found` | None |
| `PublicationRevisionMismatchError` | `409` | `catalogue_conflict` | `expected_draft_revision`, `actual_draft_revision` |
| All other `*ConflictError` subclasses | `409` | `catalogue_conflict` | None |
| All `*DependencyError` subclasses | `409` | `catalogue_dependency_error` | None |
| All `*PersistenceError` and remaining `*ServiceError` base exceptions | `500` | `<route failure_error_code>` | Safe generic message (internal SQL/DB trace never leaked) |
