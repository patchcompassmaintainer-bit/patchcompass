# Deploying to Google Cloud

**English** | [日本語](README.ja.md)

> [!WARNING]
> This configuration has been checked with `terraform validate`, but has not been applied to a real environment. Try it in a test project first. Cloud SQL and other resources are billed. Cloud SQL runs PostgreSQL 17 here while Docker Compose uses 18, so a backup taken from a Compose installation cannot be restored into it as is.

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
