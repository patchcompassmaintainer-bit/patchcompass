variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "asia-northeast1"
}

variable "allowed_members" {
  description = "Members allowed to open the dashboard, e.g. group:security@example.com (not used with public_demo)"
  type        = list(string)
  default     = []
}

variable "admin_email" {
  description = "Email address of the Google account of the first PatchCompass administrator (no user: prefix). They add the other members on the Members page"
  type        = string
  default     = ""

  validation {
    condition     = var.public_demo || can(regex("^[^@:\\s]+@[^@:\\s]+$", var.admin_email))
    error_message = "Set admin_email to a plain email address such as you@example.com, without the user: prefix."
  }
}

variable "public_demo" {
  description = "Open the dashboard to the internet as a demo with sample data. IAP is not used: anyone can sign in as the view-only member 'demo', whose password is shown on the sign-in page, and the administrator signs in as 'admin' (terraform output -raw admin_password)"
  type        = bool
  default     = false
}

variable "demo_password" {
  description = "Password of the demo member. It is shown to everyone on the sign-in page, so it is not a secret"
  type        = string
  default     = "try-patchcompass"
}

variable "rate_limit_per_minute" {
  description = "public_demo: requests one address may make per minute before it gets 429 (counted per instance)"
  type        = number
  default     = 60
}

variable "mcp" {
  description = "Also run the read-only MCP server over HTTP, so that Claude and other assistants can query PatchCompass. Its URL is reachable from the internet: requests need a token (terraform output -raw mcp_token), except with public_demo, where it is open and rate limited"
  type        = bool
  default     = false
}

variable "mcp_rate_limit_per_minute" {
  description = "mcp: requests one address may make per minute before it gets 429. An address may make 10 times as many per hour, and all addresses together 4 times as many per minute (counted per instance). 0 turns the limit off, which public_demo does not allow"
  type        = number
  default     = 30
}

variable "max_instances" {
  description = "Most instances of web, of api and of mcp. This is also the ceiling on what Cloud Run can cost; 1 makes the rate limits exact"
  type        = number
  default     = 2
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
  description = "Language of Slack notifications (en / ja / zh)"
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
