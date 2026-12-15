terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.80" }
  }
}

# Empty endpoint = real AWS. Any other value sends every call to that stand-in
# (this project uses moto in server mode, because it enforces IAM policies).
locals {
  local = var.endpoint != ""
}

provider "aws" {
  region                      = var.region
  skip_credentials_validation = local.local
  skip_requesting_account_id  = false
  skip_metadata_api_check     = local.local
  s3_use_path_style           = local.local

  endpoints {
    iam = local.local ? var.endpoint : null
    sts = local.local ? var.endpoint : null
    s3  = local.local ? var.endpoint : null
  }
}

data "aws_caller_identity" "me" {}

locals {
  account = data.aws_caller_identity.me.account_id
  bucket  = "${var.name}-flags-${local.account}"
  levels  = ["l1", "l2", "l3", "l4", "l5", "l6"]
  # A level is "fixed" when its name is in var.fixed. Each level picks its policy from this.
  is_fixed = { for l in local.levels : l => contains(var.fixed, l) }
  flag     = { for l in local.levels : l => "FLAG{${l}-${substr(sha256("${var.flag_seed}:${l}"), 0, 12)}}" }
}

resource "aws_s3_bucket" "flags" {
  bucket        = local.bucket
  force_destroy = true
}

resource "aws_s3_object" "flag" {
  for_each = local.flag
  bucket   = aws_s3_bucket.flags.id
  key      = "${each.key}/flag.txt"
  content  = each.value
}

resource "aws_s3_object" "lobby" {
  bucket  = aws_s3_bucket.flags.id
  key     = "lobby/readme.txt"
  content = "Welcome. Six flags are in this bucket, one per level, at lN/flag.txt. Your keys start with no access to them."
}

# Reading one level's flag.
data "aws_iam_policy_document" "read_flag" {
  for_each = local.flag
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.flags.arn}/${each.key}/*"]
  }
}

# Every player may read the lobby note; nothing else unless a level grants it.
data "aws_iam_policy_document" "lobby" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.flags.arn}/lobby/*"]
  }
}
