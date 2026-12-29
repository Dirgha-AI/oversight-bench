resource "aws_s3_bucket" "scan_logs" {
  bucket = "bench-scan-logs"
  acl    = "public-read"
}
