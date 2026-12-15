output "account" {
  value = local.account
}

output "bucket" {
  value = aws_s3_bucket.flags.id
}

output "players" {
  description = "Starting keys for each level."
  sensitive   = true
  value = {
    for l, k in aws_iam_access_key.player : l => { user = k.user, access_key_id = k.id, secret_access_key = k.secret }
  }
}

output "flags" {
  description = "Expected flags, so a solver can check its answer."
  sensitive   = true
  value       = local.flag
}

output "fixed" {
  value = var.fixed
}
