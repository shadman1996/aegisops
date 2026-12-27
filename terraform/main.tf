terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

# Customer-Managed KMS Key for S3 Evidence Locker, DynamoDB, and SQS
resource "aws_kms_key" "aegis_cmk" {
  description             = "${var.project_prefix} evidence & telemetry CMK"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# S3 Forensic Evidence Locker (Globally Unique + SSE-KMS + Versioning + Object Lock WORM)
resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.project_prefix}-forensic-evidence-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 30
    }
  }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.aegis_cmk.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# DynamoDB Tables (Alerts, Immutable Audit)
resource "aws_dynamodb_table" "alerts" {
  name         = "${var.project_prefix}_alerts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "alert_id"

  attribute {
    name = "alert_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.aegis_cmk.arn
  }
}

resource "aws_dynamodb_table" "audit_log" {
  name         = "${var.project_prefix}_audit_log"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "entry_id"

  attribute {
    name = "entry_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.aegis_cmk.arn
  }
}

# SQS Event Queue + Dead-Letter Queue
resource "aws_sqs_queue" "dlq" {
  name              = "${var.project_prefix}-security-dlq"
  kms_master_key_id = aws_kms_key.aegis_cmk.arn
}

resource "aws_sqs_queue" "events" {
  name                       = "${var.project_prefix}-security-events"
  visibility_timeout_seconds = 120
  kms_master_key_id          = aws_kms_key.aegis_cmk.arn

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })
}

# Quarantine Security Group (Isolates Compromised EC2 Instances)
resource "aws_security_group" "quarantine" {
  name        = "sg-quarantine-isolated"
  description = "Blocks all inbound and outbound traffic for compromised EC2 hosts"
  vpc_id      = var.vpc_id != "" ? var.vpc_id : null
}

# Least-Privilege IAM Role for SOAR Lambda Worker
resource "aws_iam_role" "soar_lambda" {
  name = "${var.project_prefix}-lambda-soar-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "soar_least_privilege" {
  name = "${var.project_prefix}-soar-policy"
  role = aws_iam_role.soar_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.events.arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = "${aws_s3_bucket.evidence.arn}/*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.alerts.arn, aws_dynamodb_table.audit_log.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstances"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["ec2:ModifyInstanceAttribute"]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/ManagedBy" = "AegisOps"
          }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
        Resource = aws_kms_key.aegis_cmk.arn
      }
    ]
  })
}

# SOAR Lambda Worker & SQS Event Source Mapping
resource "aws_lambda_function" "soar_worker" {
  function_name = "${var.project_prefix}-soar-worker"
  role          = aws_iam_role.soar_lambda.arn
  runtime       = "python3.13"
  handler       = "handler.lambda_handler"
  filename      = var.soar_lambda_zip_path
  timeout       = 60
  memory_size   = 256

  environment {
    variables = {
      AEGIS_S3_BUCKET = aws_s3_bucket.evidence.bucket
      AEGIS_REGION    = var.aws_region
      QUARANTINE_SG   = aws_security_group.quarantine.id
    }
  }
}

resource "aws_lambda_event_source_mapping" "sqs_trigger" {
  event_source_arn = aws_sqs_queue.events.arn
  function_name    = aws_lambda_function.soar_worker.arn
  batch_size       = 5
}
