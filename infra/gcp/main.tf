# Example deployment of PatchCompass on Google Cloud.
#   web    : Cloud Run + IAP (only allowed members can open it), or open to the internet with public_demo
#   api    : Cloud Run (only the web service account can call it)
#   worker : Cloud Run Job + Cloud Scheduler
#   db     : Cloud SQL for PostgreSQL

terraform {
  required_version = ">= 1.9"
  required_providers {
    google      = { source = "hashicorp/google", version = ">= 7.0, < 8.0" }
    google-beta = { source = "hashicorp/google-beta", version = ">= 7.0, < 8.0" }
    random      = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

provider "google-beta" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {}

locals {
  name     = "patchcompass"
  registry = "${var.region}-docker.pkg.dev/${var.project_id}/${local.name}"
  web_url  = "https://${local.name}-web-${data.google_project.this.number}.${var.region}.run.app"
  iap_aud  = "/projects/${data.google_project.this.number}/locations/${var.region}/services/${local.name}-web"
  secrets = merge(
    {
      database-url = "postgresql://${local.name}:${random_password.db.result}@/${local.name}?host=/cloudsql/${google_sql_database_instance.db.connection_name}"
      api-token    = random_password.api.result
    },
    var.public_demo ? { initial-admin-password = random_password.admin.result } : {},
    var.nvd_api_key == "" ? {} : { nvd-api-key = var.nvd_api_key },
    var.slack_webhook_url == "" ? {} : { slack-webhook-url = var.slack_webhook_url },
  )
  secret_names = toset(concat(["database-url", "api-token"], var.public_demo ? ["initial-admin-password"] : [],
    nonsensitive(var.nvd_api_key == "") ? [] : ["nvd-api-key"],
  nonsensitive(var.slack_webhook_url == "") ? [] : ["slack-webhook-url"]))
  backend_env = { for s in local.secret_names : upper(replace(s, "-", "_")) => s }
  # Who signs in, and how: Google accounts through IAP, or IDs and passwords when the dashboard is a public demo
  api_auth_env = (var.public_demo
    ? { AUTH_MODE = "local", INITIAL_ADMIN_ID = "admin", DEMO_ACCOUNT = "demo", DEMO_PASSWORD = var.demo_password }
  : { AUTH_MODE = "iap", ADMIN_EMAIL = var.admin_email })
  web_auth_env = (var.public_demo
    ? {
      AUTH_MODE = "local", PUBLIC_URL = local.web_url, DEMO_ACCOUNT = "demo", DEMO_PASSWORD = var.demo_password
      # Cloud Run adds the client's address as the last entry of X-Forwarded-For
      TRUSTED_PROXY_HOPS = "1", RATE_LIMIT_PER_MINUTE = tostring(var.rate_limit_per_minute)
    }
  : { AUTH_MODE = "iap", IAP_AUDIENCE = local.iap_aud })
}

resource "google_project_service" "apis" {
  for_each = toset(["run", "sqladmin", "secretmanager", "artifactregistry", "cloudscheduler", "iap"])
  service  = "${each.key}.googleapis.com"

  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "images" {
  repository_id = local.name
  location      = var.region
  format        = "DOCKER"
  depends_on    = [google_project_service.apis]
}

# ---- DB ----

resource "random_password" "db" {
  length  = 40
  special = false
}

resource "random_password" "admin" {
  length  = 24
  special = false
}

resource "random_password" "api" {
  length  = 48
  special = false
}

resource "google_sql_database_instance" "db" {
  name                = local.name
  region              = var.region
  database_version    = "POSTGRES_17"
  deletion_protection = true

  settings {
    edition = "ENTERPRISE"
    tier    = var.db_tier
    ip_configuration {
      ipv4_enabled = true # No authorized networks. Connections only through the Cloud SQL connector with IAM authentication
      ssl_mode     = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_sql_database" "db" {
  name     = local.name
  instance = google_sql_database_instance.db.name
}

resource "google_sql_user" "db" {
  name     = local.name
  instance = google_sql_database_instance.db.name
  password = random_password.db.result
}

# ---- Secrets and permissions ----

resource "google_secret_manager_secret" "s" {
  for_each  = local.secret_names
  secret_id = "${local.name}-${each.key}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "s" {
  for_each    = local.secret_names
  secret      = google_secret_manager_secret.s[each.key].id
  secret_data = local.secrets[each.key]
}

resource "google_service_account" "sa" {
  for_each   = toset(["web", "backend", "scheduler"])
  account_id = "${local.name}-${each.key}"
}

resource "google_secret_manager_secret_iam_member" "backend" {
  for_each  = local.secret_names
  secret_id = google_secret_manager_secret.s[each.key].id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.sa["backend"].member
}

resource "google_secret_manager_secret_iam_member" "web" {
  secret_id = google_secret_manager_secret.s["api-token"].id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.sa["web"].member
}

resource "google_project_iam_member" "backend_sql" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = google_service_account.sa["backend"].member
}

# ---- API ----

resource "google_cloud_run_v2_service" "api" {
  name                = "${local.name}-api"
  location            = var.region
  deletion_protection = false

  template {
    service_account = google_service_account.sa["backend"].email
    scaling {
      max_instance_count = var.max_instances
    }
    containers {
      image = "${local.registry}/backend:${var.image_tag}"
      dynamic "env" {
        for_each = local.api_auth_env
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        for_each = local.backend_env
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.s[env.value].secret_id
              version = "latest"
            }
          }
        }
      }
      volume_mounts {
        name       = "cloudsql"
        mount_path = "/cloudsql"
      }
    }
    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [google_sql_database_instance.db.connection_name]
      }
    }
  }
  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.backend,
  google_project_iam_member.backend_sql, google_sql_user.db, google_sql_database.db]
}

resource "google_cloud_run_v2_service_iam_member" "web_calls_api" {
  name     = google_cloud_run_v2_service.api.name
  location = var.region
  role     = "roles/run.invoker"
  member   = google_service_account.sa["web"].member
}

# ---- worker ----

resource "google_cloud_run_v2_job" "worker" {
  name                = "${local.name}-worker"
  location            = var.region
  deletion_protection = false

  template {
    template {
      service_account = google_service_account.sa["backend"].email
      timeout         = "3600s"
      max_retries     = 0 # Failed sources are retried at the next run
      containers {
        image   = "${local.registry}/backend:${var.image_tag}"
        command = ["python", "-m", "app.worker", "--once"]
        resources {
          limits = { cpu = "1", memory = "1Gi" }
        }
        env {
          name  = "PUBLIC_URL"
          value = local.web_url
        }
        env {
          name  = "APP_LANGUAGE"
          value = var.language
        }
        dynamic "env" {
          for_each = local.backend_env
          content {
            name = env.key
            value_source {
              secret_key_ref {
                secret  = google_secret_manager_secret.s[env.value].secret_id
                version = "latest"
              }
            }
          }
        }
        volume_mounts {
          name       = "cloudsql"
          mount_path = "/cloudsql"
        }
      }
      volumes {
        name = "cloudsql"
        cloud_sql_instance {
          instances = [google_sql_database_instance.db.connection_name]
        }
      }
    }
  }
  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.backend,
  google_project_iam_member.backend_sql, google_sql_user.db, google_sql_database.db]
}

resource "google_cloud_run_v2_job_iam_member" "scheduler" {
  name     = google_cloud_run_v2_job.worker.name
  location = var.region
  role     = "roles/run.invoker"
  member   = google_service_account.sa["scheduler"].member
}

resource "google_cloud_scheduler_job" "worker" {
  name     = "${local.name}-worker"
  region   = var.region
  schedule = "*/15 * * * *" # The app decides each source's fetch interval
  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.worker.id}:run"
    oauth_token {
      service_account_email = google_service_account.sa["scheduler"].email
    }
  }
  depends_on = [google_cloud_run_v2_job_iam_member.scheduler]
}

# ---- web + IAP ----

resource "google_cloud_run_v2_service" "web" {
  name                = "${local.name}-web"
  location            = var.region
  deletion_protection = false
  iap_enabled         = !var.public_demo

  template {
    service_account = google_service_account.sa["web"].email
    scaling {
      max_instance_count = var.max_instances
    }
    containers {
      image = "${local.registry}/web:${var.image_tag}"
      dynamic "env" {
        for_each = merge(local.web_auth_env, {
          API_URL      = google_cloud_run_v2_service.api.uri
          API_AUDIENCE = google_cloud_run_v2_service.api.uri
          TZ           = var.timezone
        })
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name = "API_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.s["api-token"].secret_id
            version = "latest"
          }
        }
      }
    }
  }
  depends_on = [google_secret_manager_secret_version.s, google_secret_manager_secret_iam_member.web]
}

resource "google_project_service_identity" "iap" {
  provider   = google-beta
  service    = "iap.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_cloud_run_v2_service_iam_member" "iap_calls_web" {
  count    = var.public_demo ? 0 : 1
  name     = google_cloud_run_v2_service.web.name
  location = var.region
  role     = "roles/run.invoker"
  member   = google_project_service_identity.iap.member
}

resource "google_iap_web_cloud_run_service_iam_member" "users" {
  for_each               = toset(var.public_demo ? [] : var.allowed_members)
  location               = var.region
  cloud_run_service_name = google_cloud_run_v2_service.web.name
  role                   = "roles/iap.httpsResourceAccessor"
  member                 = each.value
}

output "url" {
  value = local.web_url
}

output "registry" {
  value = local.registry
}

# public_demo: anyone on the internet can reach the web service. PatchCompass's own sign-in and rate limit are what stands in front
resource "google_cloud_run_v2_service_iam_member" "public" {
  count    = var.public_demo ? 1 : 0
  name     = google_cloud_run_v2_service.web.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

output "admin_password" {
  description = "public_demo: password of the administrator 'admin' (terraform output -raw admin_password)"
  value       = var.public_demo ? random_password.admin.result : null
  sensitive   = true
}
