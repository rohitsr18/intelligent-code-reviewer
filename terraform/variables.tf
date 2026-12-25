variable "project_id" {
  description = "Google Cloud Platform Project ID"
  type        = string
}

variable "region" {
  description = "GCP deployment region"
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment name (e.g. production, staging)"
  type        = string
  default     = "production"

  validation {
    condition     = length(trimspace(var.environment)) > 0
    error_message = "environment must be non-empty."
  }
}

variable "container_image" {
  description = "Immutable container image URL (prefer @sha256: digest) in Artifact Registry"
  type        = string

  validation {
    condition     = length(trimspace(var.container_image)) > 0 && !endswith(lower(trimspace(var.container_image)), ":latest")
    error_message = "container_image must be non-empty and must not use the mutable ':latest' tag."
  }
}

variable "gemini_model" {
  description = "Vertex AI Gemini model ID"
  type        = string
  default     = "gemini-4-neon"
}

variable "bq_dataset_id" {
  description = "BigQuery dataset ID for analytics and historical rules (letters, digits, underscores only)"
  type        = string
  default     = "code_reviewer_analytics"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_]{1,1024}$", var.bq_dataset_id))
    error_message = "bq_dataset_id must contain only ASCII letters, digits, and underscores (no hyphens)."
  }
}

variable "iap_enabled" {
  description = "Whether to enforce Google Cloud Identity-Aware Proxy JWT validation"
  type        = bool
  default     = true
}

variable "iap_audience" {
  description = "Signed IAP JWT audience string (/projects/PROJECT_NUMBER/global/backendServices/SERVICE_ID)"
  type        = string
  default     = ""

  validation {
    condition     = !var.iap_enabled || var.provision_load_balancer || length(trimspace(var.iap_audience)) > 0
    error_message = "iap_audience must be non-empty when iap_enabled is true and provision_load_balancer is false."
  }
}

variable "provision_load_balancer" {
  description = "Optionally provision Global External HTTPS Load Balancer, Serverless NEG, Managed SSL, Cloud Armor, and IAP backend service"
  type        = bool
  default     = false
}

variable "lb_domain" {
  description = "Fully qualified domain name for managed TLS certificate when provision_load_balancer is true"
  type        = string
  default     = ""
}

variable "iap_oauth_client_id" {
  description = "OAuth 2.0 client ID for IAP on the HTTPS Load Balancer (required if provision_load_balancer and iap_enabled)"
  type        = string
  default     = ""
  sensitive   = true
}

variable "iap_oauth_client_secret" {
  description = "OAuth 2.0 client secret for IAP on the HTTPS Load Balancer (required if provision_load_balancer and iap_enabled)"
  type        = string
  default     = ""
  sensitive   = true
}

variable "iap_allowed_members" {
  description = "IAM members permitted through IAP when provision_load_balancer is true (e.g. ['domain:example.com'])"
  type        = list(string)
  default     = []
}

variable "lb_iap_service_account_email" {
  description = "Existing IAP service agent email granted roles/run.invoker when using an external LB managed outside this module"
  type        = string
  default     = ""
}

variable "min_instance_count" {
  description = "Minimum Cloud Run instances (0 enables scale-to-zero)"
  type        = number
  default     = 0

  validation {
    condition     = var.min_instance_count >= 0
    error_message = "min_instance_count must be >= 0."
  }
}

variable "max_instance_count" {
  description = "Maximum Cloud Run instances"
  type        = number
  default     = 10

  validation {
    condition     = var.max_instance_count >= 1
    error_message = "max_instance_count must be >= 1."
  }
}

variable "deletion_protection" {
  description = "Protect BigQuery tables and Firestore from accidental deletion"
  type        = bool
  default     = true
}

variable "telemetry_retention_days" {
  description = "GDPR/compliance partition retention period (days) for review telemetry"
  type        = number
  default     = 365

  validation {
    condition     = var.telemetry_retention_days >= 1
    error_message = "telemetry_retention_days must be >= 1."
  }
}

variable "review_retention_days" {
  description = "Retention period (days) for stored review payloads"
  type        = number
  default     = 90

  validation {
    condition     = var.review_retention_days >= 1
    error_message = "review_retention_days must be >= 1."
  }
}

variable "admin_emails" {
  description = "Administrator emails granted system privileges (no placeholder values allowed)"
  type        = list(string)
  default     = []

  validation {
    condition     = !contains([for e in var.admin_emails : lower(trimspace(e))], "admin@company.com")
    error_message = "admin_emails must not contain the placeholder 'admin@company.com'."
  }
}

variable "reviewer_emails" {
  description = "Reviewer emails granted lead/reviewer privileges"
  type        = list(string)
  default     = []
}

variable "allowed_hosted_domains" {
  description = "Optional Google Workspace hosted domain allowlist"
  type        = list(string)
  default     = []
}

variable "allowed_cors_origins" {
  description = "Explicitly permitted CORS origins (never '*')"
  type        = list(string)
  default     = []
}

variable "deploy_microservices" {
  description = "Provision the 9 fault-isolated Cloud Run microservices alongside or instead of the monolith"
  type        = bool
  default     = false
}
