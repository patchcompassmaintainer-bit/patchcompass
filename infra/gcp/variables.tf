variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "asia-northeast1"
}

variable "allowed_members" {
  description = "Members allowed to open the dashboard, e.g. group:security@example.com"
  type        = list(string)
}

variable "admin_email" {
  description = "Email address of the Google account of the first PatchCompass administrator (no user: prefix). They add the other members on the Members page"
  type        = string

  validation {
    condition     = can(regex("^[^@:\\s]+@[^@:\\s]+$", var.admin_email))
    error_message = "Set admin_email to a plain email address such as you@example.com, without the user: prefix."
  }
}

variable "image_tag" {
  description = "Tag of the images to deploy (such as a commit SHA)"
  type        = string
}

variable "db_tier" {
  type    = string
  default = "db-g1-small"
}

variable "timezone" {
  type    = string
  default = "Asia/Tokyo"
}

variable "language" {
  description = "Language of Slack notifications (en / ja)"
  type        = string
  default     = "en"
}

variable "nvd_api_key" {
  type      = string
  default   = ""
  sensitive = true
}

variable "slack_webhook_url" {
  type      = string
  default   = ""
  sensitive = true
}
