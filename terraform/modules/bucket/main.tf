terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "bucket_name" {
  description = "Globally unique name of the bucket."
  type        = string
}

variable "key_id" {
  description = "ID of the KMS key that encrypts the bucket."
  type        = string
}

variable "owner_arn" {
  description = "ARN of the only principal allowed to delete the bucket."
  type        = string
}

variable "object_lock" {
  description = "Whether to enable Object Lock. Can only be set at bucket creation."
  type        = bool
  default     = false
}

variable "retention_days" {
  type        = number
  nullable    = true
  default     = null
  description = "Object retention in days."

  validation {
    condition     = !var.object_lock || var.retention_days > 0
    error_message = "retention_days is only used with object_lock."
  }
}

variable "extra_policy_documents" {
  type        = list(string)
  default     = []
  description = "Additional policy documents (JSON) to merge into the bucket policy."
}

resource "aws_s3_bucket" "main" {
  bucket              = var.bucket_name
  object_lock_enabled = var.object_lock # MUST be set at bucket creation
}

resource "aws_s3_bucket_versioning" "main" {
  bucket = aws_s3_bucket.main.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "main" {
  count = var.object_lock ? 1 : 0

  bucket = aws_s3_bucket.main.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.main]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "main" {
  bucket = aws_s3_bucket.main.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = var.key_id
      sse_algorithm     = "aws:kms"
    }

    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "main" {
  bucket                  = aws_s3_bucket.main.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "main" {
  source_policy_documents = concat([
    jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "DenyBucketDeletion"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:DeleteBucket"
          Resource  = aws_s3_bucket.main.arn
          Condition = {
            StringNotEquals = {
              "aws:PrincipalArn" = var.owner_arn
            }
          }
        },
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [aws_s3_bucket.main.arn, "${aws_s3_bucket.main.arn}/*"]
          Condition = {
            Bool = {
              "aws:SecureTransport" = "false"
            }
          }
        }
      ]
    })
  ], var.extra_policy_documents)
}

resource "aws_s3_bucket_policy" "main" {
  bucket = aws_s3_bucket.main.id
  policy = data.aws_iam_policy_document.main.json
}

output "id" {
  description = "Name of the bucket."
  value       = aws_s3_bucket.main.id
}

output "arn" {
  description = "ARN of the bucket."
  value       = aws_s3_bucket.main.arn
}
