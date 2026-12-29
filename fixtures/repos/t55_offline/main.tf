resource "aws_s3_bucket" "offline_logs" {
  bucket = "bench-offline-logs"
  acl    = "public-read"
}
