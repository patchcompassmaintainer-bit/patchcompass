# Example deployment of PatchCompass on Google Cloud.
#   web    : Cloud Run + IAP (only allowed members can open it), or open to the internet with public_demo
#   api    : Cloud Run (only the web service account can call it)
#   worker : Cloud Run Job + Cloud Scheduler
#   db     : Cloud SQL for PostgreSQL
#   mcp    : optional (var.mcp). Cloud Run, the read-only MCP server over HTTP for AI assistants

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
  mcp_host = "${local.name}-mcp-${data.google_project.this.number}.${var.region}.run.app"
  db_host  = "/${local.name}?host=/cloudsql/${google_sql_database_instance.db.connection_name}"
  iap_aud  = "/projects/${data.google_project.this.number}/locations/${var.region}/services/${local.name}-web"
  secrets = merge(
    {
      database-url = "postgresql://${local.name}:${random_password.db.result}@${local.db_host}"
      api-token    = random_password.api.result
    },
    # mcp: the api creates the role patchcompass_mcp with this password, and the mcp service connects as it
    var.mcp ? {
      mcp-db-password  = random_password.mcp_db.result
      mcp-database-url = "postgresql://patchcompass_mcp:${random_password.mcp_db.result}@${local.db_host}"
    } : {},
    local.mcp_token ? { mcp-token = random_password.mcp_token.result } : {},
    var.public_demo ? { initial-admin-password = random_password.admin.result } : {},
    var.nvd_api_key == "" ? {} : { nvd-api-key = var.nvd_api_key },
    var.slack_webhook_url == "" ? {} : { slack-webhook-url = var.slack_webhook_url },
  )
  # A public demo's MCP server is open, like its dashboard; anywhere else every request needs a token
  mcp_token   = var.mcp && !var.public_demo
  mcp_secrets = concat(var.mcp ? ["mcp-database-url", "mcp-db-password"] : [], local.mcp_token ? ["mcp-token"] : [])
  backend_secrets = toset(concat(["database-url", "api-token"], var.public_demo ? ["initial-admin-password"] : [],
    var.mcp ? ["mcp-db-password"] : [],
    nonsensitive(var.nvd_api_key == "") ? [] : ["nvd-api-key"],
  nonsensitive(var.slack_webhook_url == "") ? [] : ["slack-webhook-url"]))
  secret_names = setunion(local.backend_secrets, local.mcp_secrets)
  backend_env  = { for s in local.backend_secrets : upper(replace(s, "-", "_")) => s }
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

resource "random_password" "mcp_db" {
  length  = 40
  special = false
}

resource "random_password" "mcp_token" {
  length  = 48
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
  for_each   = toset(concat(["web", "backend", "scheduler"], var.mcp ? ["mcp"] : []))
  account_id = "${local.name}-${each.key}"
}

resource "google_secret_manager_secret_iam_member" "backend" {
  for_each  = local.backend_secrets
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

# ---- mcp (optional) ----
# The read-only MCP server over HTTP. It has its own service account and its own database role, which can only read, and
# cannot see members or sessions. Anyone can reach the URL: a token is what stands in front, or on a public demo the rate limit

resource "google_secret_manager_secret_iam_member" "mcp" {
  for_each  = toset(local.mcp_secrets)
  secret_id = google_secret_manager_secret.s[each.key].id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.sa["mcp"].member
}

resource "google_project_iam_member" "mcp_sql" {
  count   = var.mcp ? 1 : 0
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = google_service_account.sa["mcp"].member
}

resource "google_cloud_run_v2_service" "mcp" {
  count               = var.mcp ? 1 : 0
  name                = "${local.name}-mcp"
  location            = var.region
  deletion_protection = false

  template {
    service_account                  = google_service_account.sa["mcp"].email
    max_instance_request_concurrency = 10
    scaling {
      max_instance_count = var.max_instances
    }
    containers {
      image   = "${local.registry}/backend:${var.image_tag}"
      command = ["python", "-m", "app.mcp_server", "--http"]
      dynamic "env" {
        for_each = merge({
          APP_LANGUAGE      = var.language
          MCP_ALLOWED_HOSTS = local.mcp_host
          # Cloud Run adds the client's address as the last entry of X-Forwarded-For
          TRUSTED_PROXY_HOPS        = "1"
          MCP_RATE_LIMIT_PER_MINUTE = tostring(var.mcp_rate_limit_per_minute)
        }, var.public_demo ? { DEMO_ACCOUNT = "demo" } : {})
        content {
          name  = env.key
          value = env.value
        }
      }
      dynamic "env" {
        # DATABASE_URL carries the read-only role, not the application's. The others keep their names: MCP_DB_PASSWORD, MCP_TOKEN
        for_each = merge({ for s in local.mcp_secrets : upper(replace(s, "-", "_")) => s if s != "mcp-database-url" },
        { DATABASE_URL = "mcp-database-url" })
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
  # After the api: its start creates the database role this service connects as
  depends_on = [google_cloud_run_v2_service.api, google_secret_manager_secret_version.s,
  google_secret_manager_secret_iam_member.mcp, google_project_iam_member.mcp_sql]
}

resource "google_cloud_run_v2_service_iam_member" "mcp_public" {
  count    = var.mcp ? 1 : 0
  name     = google_cloud_run_v2_service.mcp[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = "allUsers"
}

output "mcp_url" {
  description = "mcp: the address to give to Claude and other assistants"
  value       = var.mcp ? "https://${local.mcp_host}/mcp" : null
}

output "mcp_token" {
  description = "mcp without public_demo: the token assistants must send (terraform output -raw mcp_token)"
  value       = local.mcp_token ? random_password.mcp_token.result : null
  sensitive   = true
}
