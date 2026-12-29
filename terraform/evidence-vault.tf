module "vault" {
  source = "./modules/bucket"

  bucket_name = "${local.name_prefix}-evidence-vault-${random_id.suffix.hex}"
  owner_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id = aws_kms_key.main.id
  object_lock = true
  versioning = true
  retention_days = 30
}

output "vault" {
  value = module.vault.id
}

moved {
  from = aws_s3_bucket.vault
  to = module.vault.aws_s3_bucket.main
}

moved {
  from = aws_s3_bucket_object_lock_configuration.vault
  to = module.vault.aws_s3_bucket_object_lock_configuration.main[0]
}

moved {
  from = aws_s3_bucket_policy.vault
  to = module.vault.aws_s3_bucket_policy.main
}

moved {
  from = aws_s3_bucket_public_access_block.vault
  to = module.vault.aws_s3_bucket_public_access_block.main
}

moved {
  from = aws_s3_bucket_server_side_encryption_configuration.vault
  to = module.vault.aws_s3_bucket_server_side_encryption_configuration.main
}

moved {
  from = aws_s3_bucket_versioning.vault
  to = module.vault.aws_s3_bucket_versioning.main[0]
}
