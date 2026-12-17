# Vulnerable Terraform fixture — TF001..TF004, TF012 and TF022 must each fire.
# Vulnerable Terraform fixture — TF001..TF004, TF012 and TF024 must each fire.
# Vulnerable Terraform fixture — TF001..TF004 and TF008 must each fire.
resource "aws_s3_bucket" "uploads" {
  bucket = "my-uploads"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "egress_all" {
  type              = "egress"
  from_port         = 0
  to_port           = 65535
  protocol          = "tcp"
  cidr_blocks       = ["::/0"]
  security_group_id = "sg-123"
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  storage_encrypted   = false
  publicly_accessible = true
}

resource "aws_rds_cluster_instance" "reader" {
  cluster_identifier  = "main"
  publicly_accessible = true
}

resource "aws_instance" "web" {
  ami                         = "ami-12345678"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
}

resource "aws_kms_key" "data" {
  description         = "data key"
  enable_key_rotation = false
}

resource "aws_launch_template" "app" {
  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_iam_policy" "admin" {
  policy = <<JSON
{
  "Statement": [{
    "Action": "*",
    "Effect": "Allow",
    "Resource": "*"
  }]
}
JSON
}

# TF004: the wildcard inside an action list fires too.
resource "aws_iam_policy" "admin_json_list" {
  policy = <<JSON
{
  "Statement": [{
    "Action": ["*"],
    "Effect": "Allow",
    "Resource": "*"
  }]
}
JSON
}

# TF004: the HCL jsonencode spellings fire too.
resource "aws_iam_policy" "admin_hcl" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]
      Resource = "*"
    }]
  })
}
# SEC001 / SEC002 (issue #485): credentials in IaC are literals
variable "db" {
  default = "changeme" # placeholder: stays silent
}
api_key  = "sk9Qm2Lp8Zr4Tv6Wb1Yc3Nd7"
password = "Sk9qm2Lp8Zr4Tv"
# SEC003 / SEC004 / SEC006 (issue #485): the same shapes as in code
resource "local_file" "k" {
  content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"
}
aws_key = "AKIAIOSFODNN7REALKEY"
provider_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
resource "aws_eks_cluster" "main" {
  vpc_config {
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_lambda_function_url" "u" {
  function_name      = "f"
  authorization_type = "NONE"
}

resource "aws_dynamodb_table" "app" {
  name     = "app"
  hash_key = "id"
  server_side_encryption {
    enabled = false
  }
}

resource "aws_redshift_cluster" "warehouse" {
  cluster_identifier  = "warehouse"
  publicly_accessible = true
}

resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
  ordered_cache_behavior {
    path_pattern           = "/static/*"
    viewer_protocol_policy = "allow-all"
  }
}

resource "azurerm_mssql_server" "sql" {
  name                          = "sql"
  public_network_access_enabled = true
}

resource "google_sql_database_instance" "db" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }
  }
}

resource "google_sql_database_instance" "cleartext" {
  settings {
    ip_configuration {
      require_ssl = false
    }
  }
}

resource "google_sql_database_instance" "cleartext_new" {
  settings {
    ip_configuration {
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
  }
}

# TF002: the open range sits on its own line of a multi-line list, in
# the IPv6 list, and in a standalone ingress-rule resource.
resource "aws_security_group" "ssh" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = [
      "10.0.0.0/8",
      "0.0.0.0/0",
    ]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
  cidr_ipv6   = "::/0"
}

resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = "logs"
  enable_logging                = false
}

resource "azurerm_storage_account" "app" {
  name                            = "appstore"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_account" "legacy" {
  name                     = "legacystore"
  allow_blob_public_access = true
}

resource "aws_elasticache_replication_group" "app" {
  replication_group_id       = "app"
  transit_encryption_enabled = false
  at_rest_encryption_enabled = false
}

resource "google_compute_firewall" "app" {
  name          = "app"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# TF015 (issue #1065): a scoped action on every resource, in the
# jsonencode form and in an aws_iam_policy_document statement. The
# JSON policy above already carries "Resource": "*".
resource "aws_iam_policy" "reader_all" {
  policy = jsonencode({
    Statement = [{
      Action   = ["s3:GetObject"]
      Effect   = "Allow"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "reader_all" {
  statement {
    actions   = ["kms:Decrypt"]
    resources = ["*"]
  }
  statement {
    actions = ["s3:GetObject"]
    resources = [
      "*",
    ]
  }
}

resource "aws_elasticache_replication_group" "cache" {
  replication_group_id        = "cache"
  at_rest_encryption_enabled  = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  encrypted         = false
}

resource "aws_instance" "web" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  root_block_device {
    encrypted = false
  }
  ebs_block_device {
    device_name = "/dev/sdf"
    encrypted   = false
  }
}
