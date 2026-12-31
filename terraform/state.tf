module "tfstate" {
  source = "./modules/bucket"

  bucket_name = "acme-health-intake-tfstate-${data.aws_caller_identity.current.account_id}"
  owner_arn   = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id      = aws_kms_key.main.id
}
