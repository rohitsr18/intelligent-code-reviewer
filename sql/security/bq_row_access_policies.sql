-- BigQuery Row-Level Access Policies for Code Sarathi telemetry.
-- Replace {{project_id}}, {{dataset_id}}, and group emails before running in GCP.
-- NOTE: Row-level access policies enforce default-deny for principals NOT matched
-- by any grantee policy once at least one policy exists on the table.

-- 1. Analytics microservice & platform admins can access all rows for processing/GDPR erasure.
CREATE OR REPLACE ROW ACCESS POLICY review_events_backend_admin
ON `{{project_id}}.{{dataset_id}}.review_events`
GRANT TO (
  'serviceAccount:sa-code-reviewer@{{project_id}}.iam.gserviceaccount.com',
  'serviceAccount:sa-cs-analytics-rules@{{project_id}}.iam.gserviceaccount.com',
  'group:code-sarathi-admins@company.com'
)
FILTER USING (TRUE);

-- 2. Individual Looker/BI viewers can only read rows matching their own pseudonymous user_id.
-- (For anonymous org-wide dashboards, grant access ONLY to the aggregated views
-- vw_code_quality_trends and vw_recurring_anti_patterns via an Authorized Dataset.)
CREATE OR REPLACE ROW ACCESS POLICY review_events_self_only
ON `{{project_id}}.{{dataset_id}}.review_events`
GRANT TO ('group:code-sarathi-engineers@company.com')
FILTER USING (user_id = SESSION_USER());
