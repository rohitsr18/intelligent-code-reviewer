resource "google_cloud_run_v2_service" "code_reviewer_api" {
  name     = "intelligent-code-reviewer"
  location = var.region
  # Restrict direct public ingress when IAP + External HTTPS Load Balancer is enabled
  ingress  = var.iap_enabled ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.reviewer_sa.email

    scaling {
      min_instance_count = var.min_instance_count
      max_instance_count = var.max_instance_count
    }

    containers {
      image = var.container_image

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
        cpu_idle = true
      }

      ports {
        container_port = 8080
      }

      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_LOCATION"
        value = var.region
      }
      env {
        name  = "GEMINI_MODEL"
        value = "gemini-3.8-flash"
      }
      env {
        name  = "BQ_DATASET_ID"
        value = var.bq_dataset_id
      }
      env {
        name  = "IAP_ENABLED"
        value = tostring(var.iap_enabled)
      }
      env {
        name  = "IAP_AUDIENCE"
        value = var.iap_audience
      }
      env {
        name  = "ENABLE_MOCK_AUTH"
        value = "false"
      }
      env {
        name  = "ALLOW_API_KEY_IN_PROD"
        value = "false"
      }
      env {
        name  = "ADMIN_EMAILS"
        value = jsonencode(var.admin_emails)
      }
      env {
        name  = "REVIEWER_EMAILS"
        value = jsonencode(var.reviewer_emails)
      }
      env {
        name  = "ALLOWED_HOSTED_DOMAINS"
        value = jsonencode(var.allowed_hosted_domains)
      }
      env {
        name  = "ALLOWED_CORS_ORIGINS"
        value = jsonencode(var.allowed_cors_origins)
      }
      env {
        name  = "REVIEW_RETENTION_DAYS"
        value = tostring(var.review_retention_days)
      }
      env {
        name  = "TELEMETRY_RETENTION_DAYS"
        value = tostring(var.telemetry_retention_days)
      }

      startup_probe {
        initial_delay_seconds = 5
        timeout_seconds       = 3
        period_seconds        = 10
        failure_threshold     = 3
        http_get {
          path = "/health/ready"
          port = 8080
        }
      }

      liveness_probe {
        initial_delay_seconds = 10
        timeout_seconds       = 3
        period_seconds        = 15
        failure_threshold     = 3
        http_get {
          path = "/health/live"
          port = 8080
        }
      }
    }
  }

  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_bigquery_dataset.analytics,
  ]
}
