# Optional 13-service fault-isolated Cloud Run architecture (enabled via deploy_microservices = true).
# Each service owns a dedicated least-privilege service account, scaling profile, timeout, and ingress.

locals {
  microservice_specs = var.deploy_microservices ? {
    security-dlp = {
      app_module  = "services.security_dlp.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "2"
      memory      = "1Gi"
      concurrency = 16
      timeout     = "10s"
      max_scale   = 10
    }
    static-analysis = {
      app_module  = "services.static_analysis.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "2"
      memory      = "2Gi"
      concurrency = 8
      timeout     = "15s"
      max_scale   = 10
    }
    analytics-rules = {
      app_module  = "services.analytics_rules.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "1"
      memory      = "1Gi"
      concurrency = 40
      timeout     = "25s"
      max_scale   = 8
    }
    storage-privacy = {
      app_module  = "services.storage_privacy.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "1"
      memory      = "1Gi"
      concurrency = 40
      timeout     = "20s"
      max_scale   = 10
    }
    review-orchestrator = {
      app_module  = "services.review_orchestrator.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "2"
      memory      = "2Gi"
      concurrency = 20
      timeout     = "60s"
      max_scale   = 10
    }
    integrations = {
      app_module  = "services.integrations.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 40
      timeout     = "20s"
      max_scale   = 8
    }
    autofix = {
      app_module  = "services.autofix.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "1"
      memory      = "1Gi"
      concurrency = 10
      timeout     = "45s"
      max_scale   = 4
    }
    tuning-adapters = {
      app_module  = "services.tuning_adapters.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "1"
      memory      = "1Gi"
      concurrency = 10
      timeout     = "45s"
      max_scale   = 4
    }
    billing-tax = {
      app_module  = "services.billing_tax.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 40
      timeout     = "15s"
      max_scale   = 6
    }
    monitoring-alerts = {
      app_module  = "services.monitoring_alerts.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_ONLY"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 40
      timeout     = "15s"
      max_scale   = 4
    }
    public-site = {
      app_module  = "services.public_site.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 80
      timeout     = "15s"
      max_scale   = 10
    }
    admin-portal = {
      app_module  = "services.admin_portal.main:app"
      ingress     = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 40
      timeout     = "20s"
      max_scale   = 4
    }
    gateway = {
      app_module  = "services.gateway.main:app"
      ingress     = var.iap_enabled ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"
      cpu         = "1"
      memory      = "512Mi"
      concurrency = 80
      timeout     = "65s"
      max_scale   = 12
    }
  } : {}
}

resource "google_service_account" "ms_sa" {
  for_each     = local.microservice_specs
  account_id   = "sa-cs-${each.key}"
  display_name = "Code Sarathi Microservice SA (${each.key})"
}

# Least-privilege data/AI IAM strictly scoped to owning service only
resource "google_project_iam_member" "ms_vertex_user" {
  for_each = var.deploy_microservices ? toset(["review-orchestrator", "tuning-adapters"]) : toset([])
  project  = var.project_id
  role     = "roles/aiplatform.user"
  member   = "serviceAccount:${google_service_account.ms_sa[each.key].email}"
}

resource "google_project_iam_member" "ms_firestore_user" {
  count   = var.deploy_microservices ? 1 : 0
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.ms_sa["storage-privacy"].email}"
}

resource "google_bigquery_dataset_iam_member" "ms_bq_dataset_editor" {
  count      = var.deploy_microservices ? 1 : 0
  project    = var.project_id
  dataset_id = google_bigquery_dataset.analytics.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:${google_service_account.ms_sa["analytics-rules"].email}"
}

resource "google_project_iam_member" "ms_bq_job_user" {
  count   = var.deploy_microservices ? 1 : 0
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.ms_sa["analytics-rules"].email}"
}

resource "google_cloud_run_v2_service" "microservice" {
  for_each = local.microservice_specs
  name     = "cs-${each.key}"
  location = var.region
  ingress  = each.value.ingress

  template {
    service_account                  = google_service_account.ms_sa[each.key].email
    timeout                          = each.value.timeout
    max_instance_request_concurrency = each.value.concurrency

    scaling {
      min_instance_count = 0
      max_instance_count = each.value.max_scale
    }

    containers {
      image = var.container_image

      resources {
        limits = {
          cpu    = each.value.cpu
          memory = each.value.memory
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
        name  = "SERVICE_NAME"
        value = each.key
      }
      env {
        name  = "APP_MODULE"
        value = each.value.app_module
      }
      env {
        name  = "INTERNAL_AUTH_MODE"
        value = "oidc"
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
        name  = "IAP_ENABLED"
        value = tostring(var.iap_enabled)
      }
      env {
        name  = "ENABLE_MOCK_AUTH"
        value = "false"
      }
      env {
        name  = "ALLOW_API_KEY_IN_PROD"
        value = "false"
      }

      startup_probe {
        initial_delay_seconds = 3
        timeout_seconds       = 3
        period_seconds        = 10
        failure_threshold     = 3
        http_get {
          path = "/health/live"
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

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
    ]
  }

  depends_on = [google_project_service.enabled_apis]
}

# Explicit inter-service Cloud Run OIDC invoker allowlist (least privilege)
resource "google_cloud_run_v2_service_iam_member" "gateway_invokers" {
  for_each = var.deploy_microservices ? toset([
    "security-dlp",
    "static-analysis",
    "review-orchestrator",
    "storage-privacy",
    "analytics-rules",
    "integrations",
    "autofix",
    "tuning-adapters",
    "billing-tax",
    "monitoring-alerts",
    "public-site",
    "admin-portal",
  ]) : toset([])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["gateway"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "orchestrator_invokers" {
  for_each = var.deploy_microservices ? toset([
    "security-dlp",
    "static-analysis",
    "storage-privacy",
    "analytics-rules",
  ]) : toset([])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["review-orchestrator"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "storage_to_analytics" {
  count    = var.deploy_microservices ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice["analytics-rules"].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["storage-privacy"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "autofix_to_storage" {
  count    = var.deploy_microservices ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice["storage-privacy"].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["autofix"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "public_site_invokers" {
  for_each = var.deploy_microservices ? toset(["billing-tax", "monitoring-alerts"]) : toset([])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["public-site"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "admin_portal_invokers" {
  for_each = var.deploy_microservices ? toset(["billing-tax", "monitoring-alerts"]) : toset([])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["admin-portal"].email}"
}

resource "google_cloud_run_v2_service_iam_member" "monitoring_to_billing" {
  count    = var.deploy_microservices ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.microservice["billing-tax"].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ms_sa["monitoring-alerts"].email}"
}
