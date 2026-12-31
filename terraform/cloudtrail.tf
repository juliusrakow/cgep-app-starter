module "bucket" {
  source = "./modules/bucket"

  bucket_name = "${local.name_prefix}-cloudtrail-${local.suffix}"
  owner_arn   = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  key_id      = aws_kms_key.main.id

  extra_policy_documents = [data.aws_iam_policy_document.trail.json]
}

data "aws_iam_policy_document" "trail" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [module.bucket.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/acme-health-intake"]
    }
  }

  statement {
    sid       = "AWSCloudTrailWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${module.bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/acme-health-intake"]
    }
  }
}

resource "aws_cloudtrail" "mgmt" {
  name                          = "acme-health-intake"
  s3_bucket_name                = module.bucket.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.main.arn

  depends_on = [module.bucket]
}

output "trail_name" {
  value       = aws_cloudtrail.mgmt.name
  description = "CloudTrail name for verify commands."
}

output "trail_bucket" {
  value       = module.bucket.id
  description = "S3 bucket receiving CloudTrail logs."
}
