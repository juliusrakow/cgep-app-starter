resource "aws_s3_bucket" "tfstate" {
  bucket = "acme-health-intake-tfstate-744239592131"

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  versioning_configuration { status = "Enabled" }
}
