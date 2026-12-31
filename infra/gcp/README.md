# Deploying to Google Cloud

**English** | [日本語](README.ja.md)

> [!WARNING]
> The [public demo](#public-demo) variant of this configuration has been applied to a real project. The IAP variant has been checked with `terraform validate` only: try it in a test project first. Cloud SQL and other resources are billed. Cloud SQL runs PostgreSQL 17 here while Docker Compose uses 18, so a backup taken from a Compose installation cannot be restored into it as is.

Requirements: `gcloud`, `terraform` 1.9 or later, `docker`, and a GCP project that belongs to an organization.

```sh
cp terraform.tfvars.example terraform.tfvars   # edit the values
export PROJECT=your-project REGION=asia-northeast1 TAG=0.1.0
gcloud auth application-default login
gcloud services enable cloudresourcemanager.googleapis.com serviceusage.googleapis.com --project $PROJECT

# 1. Create the image repository first
terraform init
terraform apply -target=google_artifact_registry_repository.images

# 2. Push the images (Cloud Run uses linux/amd64)
gcloud auth configure-docker $REGION-docker.pkg.dev
R=$REGION-docker.pkg.dev/$PROJECT/patchcompass
docker buildx build --platform linux/amd64 --target runtime -t $R/backend:$TAG --push ../../backend
docker buildx build --platform linux/amd64 -t $R/web:$TAG --push ../../frontend

# 3. Create the rest
terraform apply
```

- Open the `url` shown, with an account included in `allowed_members`.
- IAP decides who can reach the dashboard; PatchCompass decides what each person can do. These are two lists: a new person must be in `allowed_members` (Terraform) and be added on **Members**. `admin_email` becomes the first administrator, who adds the other members and their roles on **Members**. People allowed by IAP but not added as members see a message asking them to contact an administrator. `admin_email` is used only while there are no members: if it was wrong and nobody can manage members, correct the `login` of that row in the `users` table (Cloud SQL Studio), since changing the variable afterwards has no effect.
- To upgrade, push images with a new tag, change `image_tag` and run `terraform apply`.
- The worker starts every 15 minutes. "Refresh now" in the UI runs at its next start.
- **The state contains the database password and other secrets in plain text.** For team use, configure a GCS backend with restricted access.
- `nvd_api_key` and `slack_webhook_url` can be passed as environment variables, such as `TF_VAR_nvd_api_key`.

## MCP server

`mcp = true` adds a Cloud Run service with the [read-only MCP server](../../docs/mcp.md#from-other-machines-http), so that Claude and other assistants can query PatchCompass:

```sh
claude mcp add --transport http patchcompass "$(terraform output -raw mcp_url)" --header "Authorization: Bearer $(terraform output -raw mcp_token)"
```

- **IAP is not in front of this service**: its address is reachable from the internet, and the token is what protects it. Anyone who has the token can read what the tools return. To change the token, run `terraform apply -replace=random_password.mcp_token`.
- It runs under its own service account and connects as the database role `patchcompass_mcp`, which can only read and cannot see members, sessions or the audit log. It does not receive the application's database password.
- Each address may make `mcp_rate_limit_per_minute` requests (30 by default), ten times as many per hour, and all addresses together four times as many per minute. The count is kept per instance.
- Use the address in `mcp_url`. The service refuses requests made under its other Cloud Run address.

## Public demo

`public_demo = true` opens the dashboard to the internet instead of putting IAP in front of it, to show PatchCompass with sample data. The project does not need to belong to an organization.

```sh
cp demo.tfvars.example terraform.tfvars   # then follow the steps above
terraform output -raw admin_password      # the administrator signs in as "admin" with this
```

- Anyone can sign in as the view-only member `demo`; its password is printed on the sign-in page and cannot be changed in the app. Sign in as `admin` to load the sample data (**Assets** > import `examples/assets.csv`). Everything you register is visible to the world.
- Each address may make `rate_limit_per_minute` requests (60 by default: a page view is about one request) and 10 sign-in attempts per minute; more are answered with `429`. The count is kept in the web instance, so keep `max_instances = 1`. Requests over the limit still reach Cloud Run and are billed as requests: `max_instances` is what caps the cost, and a [budget alert](https://cloud.google.com/billing/docs/how-to/budgets) tells you when it rises. To turn floods away before they reach Cloud Run, put a load balancer with Cloud Armor, or another provider's proxy, in front.
- With `mcp = true` as well, the MCP server is open without a token, like the dashboard: `claude mcp add --transport http patchcompass-demo "$(terraform output -raw mcp_url)"`. It returns only what the `demo` member can see, and its rate limit cannot be turned off. It adds no fixed cost: the service runs only while it is being called.
- The cost is mostly Cloud SQL, which is billed all the time: `db-f1-micro` is the smallest instance and has no SLA.
- Right after the first `terraform apply`, signing in can fail for a minute or two until the permission that lets web call api takes effect. `/healthz` answers 404 on Cloud Run, which keeps that path for itself.
