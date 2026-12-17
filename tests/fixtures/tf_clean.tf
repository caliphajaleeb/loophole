# Clean Terraform fixture — no IaC rule may fire.
# The public ACL below is commented out and must stay silent.
# acl = "public-read"
resource "aws_s3_bucket" "uploads" {
  bucket = "my-uploads"
  acl    = "private"
}

resource "aws_route" "public" {
  route_table_id         = "rtb-123"
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = "igw-123"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # egress { protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }
  description = "egress { protocol = \"-1\" cidr_blocks = [\"0.0.0.0/0\"] }"
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  storage_encrypted   = true
  publicly_accessible = false
}

# publicly_accessible = true stays silent when commented out
# publicly_accessible = true
// publicly_accessible = true
resource "aws_rds_cluster_instance" "reader" {
  cluster_identifier  = "main"
  publicly_accessible = false
}

# A private instance stays silent, and so do the commented-out and
# string-literal occurrences of the public-IP setting.
resource "aws_instance" "private" {
  ami                         = "ami-12345678"
  associate_public_ip_address = false
  # associate_public_ip_address = true
  description                 = "associate_public_ip_address = true"
}

resource "aws_launch_template" "app" {
  metadata_options {
    http_tokens = "required"
  }
}
# http_tokens = "optional"

resource "aws_iam_policy" "reader" {
  policy = <<JSON
{
  "Statement": [{
    "Action": ["s3:GetObject", "s3:PutObject"],
    "Effect": "Allow",
    "Resource": "arn:aws:s3:::my-uploads/*"
  }]
}
JSON
}
# reference, not a literal: reads from a variable or data source
resource "aws_db_instance" "main" {
  password = var.db_password
}

resource "aws_s3_bucket_public_access_block" "safe" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# block_public_acls = false
resource "aws_s3_bucket_public_access_block" "commented" {
  bucket = "x"
  # block_public_policy = false
# TF006 clean counterpart: private endpoint; the public setting below
# is commented out, and the string mention is not configuration.
# endpoint_public_access = true
resource "aws_eks_cluster" "main" {
  vpc_config {
    endpoint_public_access  = false
    endpoint_private_access = true
  }
  tags = { note = "endpoint_public_access = true" }
}

resource "aws_lambda_function_url" "safe" {
  function_name      = "f"
  authorization_type = "AWS_IAM"
}

# DynamoDB encryption on stays silent, as do the commented-out and
# string-literal forms and an unrelated enabled = false elsewhere.
resource "aws_dynamodb_table" "app" {
  name     = "app"
  hash_key = "id"
  # server_side_encryption { enabled = false }
  description = "server_side_encryption { enabled = false }"
  server_side_encryption {
    enabled = true
  }
}

resource "aws_cloudwatch_metric_alarm" "cpu" {
  alarm_name      = "cpu"
  actions_enabled = false
  enabled         = false
}

resource "aws_redshift_cluster" "warehouse" {
  cluster_identifier  = "warehouse"
  publicly_accessible = false
  # publicly_accessible = true
}

resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    viewer_protocol_policy = "https-only"
  }
  # viewer_protocol_policy = "allow-all"
}

resource "azurerm_mssql_server" "sql" {
  name                          = "sql"
  public_network_access_enabled = false
  # public_network_access_enabled = true
  description                   = "public_network_access_enabled = true"
}

resource "google_sql_database_instance" "db" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "office"
        value = "203.0.113.0/24"
      }
      # authorized_networks {
      #   value = "0.0.0.0/0"
      # }
      require_ssl = true
      # require_ssl = false
    }
  }
}

# Encrypted-only ssl_mode, commented-out and string-literal forms must
# stay silent, as must the attribute outside ip_configuration.
resource "google_sql_database_instance" "encrypted" {
  settings {
    ip_configuration {
      ssl_mode    = "ENCRYPTED_ONLY"
      # ssl_mode  = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
      description = "require_ssl = false"
    }
    require_ssl = false
  }
}

# 0.0.0.0/0 under an unrelated resource stays silent for TF024.
resource "google_compute_firewall" "internal" {
  source_ranges = ["10.0.0.0/8"]
}

# enable_key_rotation = false
resource "aws_kms_key" "good" {
  description         = "good key"
  enable_key_rotation = true
}

resource "aws_kms_key" "default_rotation" {
  description = "uses default"
}


# TF002: open egress (multi-line and IPv6) is not ingress exposure,
# and a comment mentioning the old open range is not a rule.
resource "aws_security_group" "outbound" {
  egress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = [
      "0.0.0.0/0",
    ]
    ipv6_cidr_blocks = ["::/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"] # was "0.0.0.0/0", now restricted
  }
}

resource "aws_vpc_security_group_egress_rule" "out" {
  ip_protocol = "tcp"
  from_port   = 443
  to_port     = 443
  cidr_ipv4   = "0.0.0.0/0"
}

resource "aws_cloudtrail" "safe" {
  name                          = "main"
  s3_bucket_name                = "logs"
  enable_logging                = true
  # enable_logging = false
  description                   = "enable_logging = false"
}

resource "aws_cloudwatch_log_group" "other" {
  name                          = "app"
  enable_logging                = false
}

# Public blob access off, commented out, and named only in a string
# must all stay silent, as must the flag on another resource type.
resource "azurerm_storage_account" "safe" {
  name                            = "safestore"
  allow_nested_items_to_be_public = false
  allow_blob_public_access        = false
  # allow_nested_items_to_be_public = true
  description                     = "allow_nested_items_to_be_public = true"
}

resource "azurerm_storage_container" "c" {
  name                            = "c"
  allow_nested_items_to_be_public = true
}

resource "aws_elasticache_replication_group" "safe" {
  replication_group_id       = "safe"
  transit_encryption_enabled = true
  at_rest_encryption_enabled = true
  # transit_encryption_enabled = false
  description = "at_rest_encryption_enabled = false"
}

resource "google_compute_firewall" "scoped" {
  name          = "scoped"
  network       = "default"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "deny-open" {
  name          = "deny-open"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "tcp"
  }
}

resource "google_compute_firewall" "commented" {
  name = "commented"
  # source_ranges = ["0.0.0.0/0"]
  description   = "source_ranges = [\"0.0.0.0/0\"] with allow { }"
  source_ranges = ["192.168.0.0/16"] # not 0.0.0.0/0
  allow {
    protocol = "tcp"
  }
}

# TF015 (issue #1065): scoped ARNs, a Deny guardrail, commented-out
# wildcards, and the pattern named only in strings stay silent.
resource "aws_iam_policy" "reader_scoped" {
  policy = jsonencode({
    Statement = [{
      Action   = ["s3:GetObject"]
      Effect   = "Allow"
      Resource = "arn:aws:s3:::my-uploads/*"
    }, {
      Action   = ["s3:DeleteObject"]
      Effect   = "Deny"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "reader_scoped" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["arn:aws:kms:eu-west-1:123456789012:key/abc"]
  }
  statement {
    effect    = "Deny"
    actions   = ["s3:DeleteObject"]
    resources = ["*"]
  }
}

locals {
  # Resource = "*"
  # resources = ["*"]
  tf015_note  = "Resource = \"*\" grants every resource"
  tf015_other = "\"Resource\": \"*\""
}

# At-rest encryption on, omitted (AWS default), and commented-out
# false all stay silent.
resource "aws_elasticache_replication_group" "encrypted" {
  replication_group_id       = "encrypted"
  at_rest_encryption_enabled = true
}

resource "aws_elasticache_replication_group" "default" {
  replication_group_id = "default"
  # at_rest_encryption_enabled = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  encrypted         = true
}

resource "aws_ebs_volume" "defaulted" {
  availability_zone = "us-east-1a"
  # encrypted = false
}

resource "aws_instance" "web" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  root_block_device {
    encrypted = true
  }
  user_data = "encrypted = false"
}
