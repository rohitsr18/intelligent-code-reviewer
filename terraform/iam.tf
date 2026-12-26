# Service Account for Cloud Run Intelligent Code Reviewer
resource "google_service_account" "reviewer_sa" {
  account_id   = "sa-code-reviewer"
  display_name = "Intelligent Code Reviewer Microservice Service Account"
}

# Least-privilege: dataset-scoped BigQuery Data Editor (NOT project-wide)
resource "google_bigquery_dataset_iam_member" "bq_dataset_editor" {
  project    = var.project_id
  dataset_id = google_bigquery_dataset.analytics.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:${google_service_account.reviewer_sa.email}"
}

# IAM Role: BigQuery Job User (required to run query jobs)
resource "google_project_iam_member" "bq_job_user" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.reviewer_sa.email}"
}

# IAM Role: Vertex AI User (required for Gemini generateContent on Vertex AI).
# For stricter least-privilege, replace with a custom role containing only aiplatform.endpoints.predict.
resource "google_project_iam_member" "vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.reviewer_sa.email}"
}

# IAM Role: Cloud Datastore User (Firestore reads and writes)
resource "google_project_iam_member" "firestore_user" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.reviewer_sa.email}"
}

# Provision the Google-managed IAP service identity when this module provisions the LB.
resource "google_project_service_identity" "iap_sa" {
  count    = var.iap_enabled && var.provision_load_balancer ? 1 : 0
  provider = google-beta
  project  = var.project_id
  service  = "iap.googleapis.com"

  depends_on = [google_project_service.enabled_apis]
}

# Grant IAP service agent Cloud Run invoker permission when IAP is enabled.
resource "google_cloud_run_v2_service_iam_member" "iap_invoker" {
  count    = var.iap_enabled && (var.provision_load_balancer || length(trimspace(var.lb_iap_service_account_email)) > 0) ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.code_reviewer_api.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${length(trimspace(var.lb_iap_service_account_email)) > 0 ? trimspace(var.lb_iap_service_account_email) : google_project_service_identity.iap_sa[0].email}"

  lifecycle {
    precondition {
      condition     = var.provision_load_balancer || length(trimspace(var.lb_iap_service_account_email)) > 0
      error_message = "lb_iap_service_account_email must be set when iap_enabled is true and provision_load_balancer is false."
    }
  }
}

# Grant public invoker ONLY when IAP LB is explicitly disabled (non-prod/local demos only).
resource "google_cloud_run_v2_service_iam_member" "public_invoker_non_iap" {
  count    = var.iap_enabled ? 0 : 1
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.code_reviewer_api.name
  role     = "roles/run.invoker"
  member   = "allUsers"

  lifecycle {
    precondition {
      condition     = contains(["development", "dev", "test", "testing"], lower(var.environment))
      error_message = "Refusing to grant allUsers Cloud Run invoker outside development/test; set iap_enabled = true."
    }
  }
}
