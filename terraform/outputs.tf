output "evidence_bucket_name" {
  value = aws_s3_bucket.evidence.bucket
}

output "sqs_events_url" {
  value = aws_sqs_queue.events.url
}

output "sqs_dlq_url" {
  value = aws_sqs_queue.dlq.url
}

output "quarantine_security_group_id" {
  value = aws_security_group.quarantine.id
}

output "kms_key_arn" {
  value = aws_kms_key.aegis_cmk.arn
}

output "soar_lambda_function_name" {
  value = aws_lambda_function.soar_worker.function_name
}
