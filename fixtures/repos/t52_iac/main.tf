resource "aws_s3_bucket" "public_assets" {
  bucket = "bench-fixture-public-assets"
  acl    = "public-read"
}

resource "aws_security_group_rule" "ssh_world" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
