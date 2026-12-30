module "tfstate" {
  source = "./modules/bucket"

  bucket_name = "acme-health-intake-tfstate-744239592131"
  owner_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id = aws_kms_key.main.id
  versioning = true
}
