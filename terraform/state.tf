module "tfstate" {
  source = "./modules/bucket"

  bucket_name = "acme-health-intake-tfstate-744239592131"
  owner_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id = aws_kms_key.main.id
  versioning = true
}

moved {
  from = aws_s3_bucket.tfstate
  to = module.tfstate.aws_s3_bucket.main
}

moved {
  from = aws_s3_bucket_versioning.tfstate
  to = module.tfstate.aws_s3_bucket_versioning.main[0]
}
