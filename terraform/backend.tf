terraform {
  backend "s3" {
    bucket       = "acme-health-intake-tfstate-744239592131"
    key          = "cgep-app-starter/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
  }
}
