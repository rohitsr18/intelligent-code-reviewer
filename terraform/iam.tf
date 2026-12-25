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

# IAM Role: Vertex AI User (calling Gemini LLM models)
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

# Grant public invoker ONLY when IAP LB is explicitly disabled; otherwise Cloud Run ingress
# requires an authenticated HTTPS Load Balancer + IAP backend service in front of it.
resource "google_cloud_run_v2_service_iam_member" "public_invoker_non_iap" {
  count    = var.iap_enabled ? 0 : 1
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.code_reviewer_api.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
