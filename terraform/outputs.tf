output "cloud_run_service_url" {
  description = "Internal Cloud Run service URI (when IAP is enabled, access exclusively through the HTTPS Load Balancer)"
  value       = google_cloud_run_v2_service.code_reviewer_api.uri
}

output "load_balancer_ip" {
  description = "Global static IP of the optional HTTPS Load Balancer (null when provision_load_balancer is false)"
  value       = var.provision_load_balancer ? google_compute_global_address.lb_ip[0].address : null
}

output "load_balancer_url" {
  description = "HTTPS URL of the optional IAP-protected Load Balancer (null when provision_load_balancer is false)"
  value       = var.provision_load_balancer ? "https://${var.lb_domain}" : null
}

output "iap_backend_service_id" {
  description = "Backend service numeric ID for IAP JWT audience configuration (null when provision_load_balancer is false)"
  value       = var.provision_load_balancer ? google_compute_backend_service.code_reviewer_backend[0].generated_id : null
}

output "bigquery_dataset_id" {
  description = "The BigQuery dataset ID hosting analytical review events and views"
  value       = google_bigquery_dataset.analytics.dataset_id
}

output "looker_view_scorecard" {
  description = "BigQuery View ID for Looker Studio Developer Scorecard"
  value       = "${var.project_id}.${var.bq_dataset_id}.vw_developer_scorecard"
}

output "looker_view_trends" {
  description = "BigQuery View ID for Looker Studio Quality Trends"
  value       = "${var.project_id}.${var.bq_dataset_id}.vw_code_quality_trends"
}

output "looker_view_anti_patterns" {
  description = "BigQuery View ID for Looker Studio Recurring Anti-Patterns"
  value       = "${var.project_id}.${var.bq_dataset_id}.vw_recurring_anti_patterns"
}

output "service_account_email" {
  description = "Service account email assigned to Cloud Run"
  value       = google_service_account.reviewer_sa.email
}

