module "vault" {
  source = "./modules/bucket"

  bucket_name    = "${local.name_prefix}-evidence-vault-${random_id.suffix.hex}"
  owner_arn      = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id         = aws_kms_key.main.id
  object_lock    = true
  retention_days = 30
}

output "vault" {
  value       = module.vault.id
  description = "S3 bucket holding the signed evidence bundles."
}
