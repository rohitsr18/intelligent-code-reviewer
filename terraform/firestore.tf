resource "google_firestore_database" "database" {
  project                           = var.project_id
  name                              = "(default)"
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"

  delete_protection_state = var.deletion_protection ? "DELETE_PROTECTION_ENABLED" : "DELETE_PROTECTION_DISABLED"
  deletion_policy         = var.deletion_protection ? "ABANDON" : "DELETE"

  depends_on = [google_project_service.enabled_apis]
}

# Native Firestore TTL policies matching expires_at UTC Timestamp fields
resource "google_firestore_field" "reviews_ttl" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"
  field      = "expires_at"

  ttl_config {}
}

resource "google_firestore_field" "sessions_ttl" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "sessions"
  field      = "expires_at"

  ttl_config {}
}

# Composite indexes required by GET /api/v1/reviews queries
resource "google_firestore_index" "reviews_user_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "user_id"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_user_lang_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "user_id"
    order      = "ASCENDING"
  }
  fields {
    field_path = "language"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_user_status_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "user_id"
    order      = "ASCENDING"
  }
  fields {
    field_path = "status"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_user_lang_status_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "user_id"
    order      = "ASCENDING"
  }
  fields {
    field_path = "language"
    order      = "ASCENDING"
  }
  fields {
    field_path = "status"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_lang_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "language"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_status_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "status"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}

resource "google_firestore_index" "reviews_lang_status_submitted" {
  project    = var.project_id
  database   = google_firestore_database.database.name
  collection = "reviews"

  fields {
    field_path = "language"
    order      = "ASCENDING"
  }
  fields {
    field_path = "status"
    order      = "ASCENDING"
  }
  fields {
    field_path = "submitted_at"
    order      = "DESCENDING"
  }
}
