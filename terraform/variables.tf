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
}

variable "container_image" {
  description = "Immutable container image URL (prefer SHA256 digest) in Artifact Registry"
  type        = string
}

variable "bq_dataset_id" {
  description = "BigQuery dataset ID for analytics and historical rules"
  type        = string
  default     = "code_reviewer_analytics"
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
    condition     = !var.iap_enabled || length(trimspace(var.iap_audience)) > 0
    error_message = "iap_audience must be non-empty when iap_enabled is true."
  }
}

variable "min_instance_count" {
  description = "Minimum Cloud Run instances (0 enables scale-to-zero)"
  type        = number
  default     = 0
}

variable "max_instance_count" {
  description = "Maximum Cloud Run instances"
  type        = number
  default     = 10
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
}

variable "review_retention_days" {
  description = "Retention period (days) for stored review payloads"
  type        = number
  default     = 90
}

variable "admin_emails" {
  description = "Administrator emails granted system privileges"
  type        = list(string)
  default     = ["admin@company.com"]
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
