resource "google_cloud_run_v2_service" "code_reviewer_api" {
  name     = "intelligent-code-reviewer"
  location = var.region
  # Restrict direct public ingress when IAP + External HTTPS Load Balancer is enabled
  ingress  = var.iap_enabled ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account                  = google_service_account.reviewer_sa.email
    timeout                          = "60s"
    max_instance_request_concurrency = 20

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
        value = var.gemini_model
      }
      env {
        name  = "BQ_DATASET_ID"
        value = var.bq_dataset_id
      }
      env {
        name  = "IAP_ENABLED"
        value = tostring(var.iap_enabled)
      }
      # Two-phase bootstrap when provision_load_balancer=true (keeps TF graph cycle-free):
      #   Phase 1: apply with iap_audience="" to create backend_service and read output iap_backend_service_id.
      #   Phase 2: re-apply with iap_audience="/projects/PROJECT_NUMBER/global/backendServices/<ID>".
      # Also provision ANALYTICS_PSEUDONYM_KEY via Secret Manager or CI/CD env-vars-file before live traffic.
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

  lifecycle {
    # CI/CD manages container image rollouts by immutable @sha256: digest.
    ignore_changes = [
      template[0].containers[0].image,
    ]

    precondition {
      condition     = var.min_instance_count <= var.max_instance_count
      error_message = "min_instance_count must be less than or equal to max_instance_count."
    }

    precondition {
      condition     = var.iap_enabled || contains(["development", "test", "testing"], lower(trimspace(var.environment)))
      error_message = "iap_enabled must be true for all environments except development, test, and testing."
    }

    precondition {
      condition     = var.provision_load_balancer || !var.iap_enabled || length(trimspace(var.iap_audience)) > 0
      error_message = "iap_audience must be non-empty when iap_enabled is true and provision_load_balancer is false."
    }
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_bigquery_dataset.analytics,
    google_bigquery_table.historical_rules,
    google_bigquery_table.review_events,
    google_firestore_database.database,
    google_bigquery_dataset_iam_member.bq_dataset_editor,
    google_project_iam_member.bq_job_user,
    google_project_iam_member.vertex_user,
    google_project_iam_member.firestore_user,
  ]
}
