variable "aws_region" {
  description = "AWS deployment region for AegisOps"
  type        = string
  default     = "us-east-1"
}

variable "project_prefix" {
  description = "Prefix for AegisOps AWS resources"
  type        = string
  default     = "aegisops"
}

variable "vpc_id" {
  description = "Optional VPC ID where sg-quarantine-isolated is created (defaults to account default VPC if empty)"
  type        = string
  default     = ""
}

variable "soar_lambda_zip_path" {
  description = "Path to packaged SOAR Lambda deployment zip file"
  type        = string
  default     = "build/soar_worker.zip"
}
