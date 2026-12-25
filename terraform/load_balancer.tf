# Optional Global External HTTPS Load Balancer + Serverless NEG + Managed SSL + Cloud Armor + IAP
# Disabled by default (provision_load_balancer = false) for teams deploying behind an existing LB.

resource "google_compute_global_address" "lb_ip" {
  count   = var.provision_load_balancer ? 1 : 0
  project = var.project_id
  name    = "code-reviewer-lb-ip"

  depends_on = [google_project_service.enabled_apis]
}

resource "google_compute_managed_ssl_certificate" "lb_cert" {
  count   = var.provision_load_balancer ? 1 : 0
  project = var.project_id
  name    = "code-reviewer-lb-cert"

  managed {
    domains = [var.lb_domain]
  }

  lifecycle {
    precondition {
      condition     = length(trimspace(var.lb_domain)) > 0
      error_message = "lb_domain must be set when provision_load_balancer is true."
    }
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_compute_region_network_endpoint_group" "cloud_run_neg" {
  count                 = var.provision_load_balancer ? 1 : 0
  project               = var.project_id
  name                  = "code-reviewer-serverless-neg"
  network_endpoint_type = "SERVERLESS"
  region                = var.region

  cloud_run {
    service = google_cloud_run_v2_service.code_reviewer_api.name
  }
}

resource "google_compute_security_policy" "cloud_armor" {
  count       = var.provision_load_balancer ? 1 : 0
  project     = var.project_id
  name        = "code-reviewer-armor-policy"
  description = "Edge rate limiting policy in front of Cloud Run IAP backend"

  rule {
    action   = "rate_based_ban"
    priority = 1000
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP" # Tune threshold for corporate offices sharing egress NAT IPs.
      ban_duration_sec = 300
      rate_limit_threshold {
        count        = 120
        interval_sec = 60
      }
    }
  }

  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    description = "Default allow after rate-limit check (IAP enforces auth)"
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_compute_backend_service" "code_reviewer_backend" {
  count                 = var.provision_load_balancer ? 1 : 0
  project               = var.project_id
  name                  = "code-reviewer-backend"
  protocol              = "HTTP"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  enable_cdn            = false
  security_policy       = google_compute_security_policy.cloud_armor[0].id

  backend {
    group = google_compute_region_network_endpoint_group.cloud_run_neg[0].id
  }

  dynamic "iap" {
    for_each = var.iap_enabled ? [1] : []
    content {
      enabled              = true
      oauth2_client_id     = var.iap_oauth_client_id
      oauth2_client_secret = var.iap_oauth_client_secret
    }
  }

  lifecycle {
    precondition {
      condition     = !var.iap_enabled || (length(trimspace(var.iap_oauth_client_id)) > 0 && length(trimspace(var.iap_oauth_client_secret)) > 0)
      error_message = "iap_oauth_client_id and iap_oauth_client_secret must be set when provision_load_balancer and iap_enabled are true."
    }
  }
}

resource "google_compute_url_map" "lb_url_map" {
  count           = var.provision_load_balancer ? 1 : 0
  project         = var.project_id
  name            = "code-reviewer-url-map"
  default_service = google_compute_backend_service.code_reviewer_backend[0].id
}

resource "google_compute_target_https_proxy" "lb_https_proxy" {
  count            = var.provision_load_balancer ? 1 : 0
  project          = var.project_id
  name             = "code-reviewer-https-proxy"
  url_map          = google_compute_url_map.lb_url_map[0].id
  ssl_certificates = [google_compute_managed_ssl_certificate.lb_cert[0].id]
}

resource "google_compute_global_forwarding_rule" "lb_forwarding_rule" {
  count                 = var.provision_load_balancer ? 1 : 0
  project               = var.project_id
  name                  = "code-reviewer-https-rule"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_address            = google_compute_global_address.lb_ip[0].id
  ip_protocol           = "TCP"
  port_range            = "443"
  target                = google_compute_target_https_proxy.lb_https_proxy[0].id
}

# HTTP-to-HTTPS permanent redirect on port 80 sharing the managed global IP
resource "google_compute_url_map" "lb_http_redirect" {
  count   = var.provision_load_balancer ? 1 : 0
  project = var.project_id
  name    = "code-reviewer-http-redirect"

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_target_http_proxy" "lb_http_proxy" {
  count   = var.provision_load_balancer ? 1 : 0
  project = var.project_id
  name    = "code-reviewer-http-proxy"
  url_map = google_compute_url_map.lb_http_redirect[0].id
}

resource "google_compute_global_forwarding_rule" "lb_http_forwarding_rule" {
  count                 = var.provision_load_balancer ? 1 : 0
  project               = var.project_id
  name                  = "code-reviewer-http-redirect-rule"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_address            = google_compute_global_address.lb_ip[0].id
  ip_protocol           = "TCP"
  port_range            = "80"
  target                = google_compute_target_http_proxy.lb_http_proxy[0].id
}

resource "google_iap_web_backend_service_iam_member" "iap_accessors" {
  for_each            = var.provision_load_balancer && var.iap_enabled ? toset(var.iap_allowed_members) : toset([])
  project             = var.project_id
  web_backend_service = google_compute_backend_service.code_reviewer_backend[0].name
  role                = "roles/iap.httpsResourceAccessor"
  member              = each.value
}
