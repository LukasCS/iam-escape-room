# Six levels. Each level has:
#   - a player user with an access key (what you start with),
#   - one misconfiguration that lets the player reach lN/flag.txt,
#   - a fixed form of the same resource, chosen with -var 'fixed=["lN"]'.

# ---------------------------------------------------------------- players

resource "aws_iam_user" "player" {
  for_each = toset(local.levels)
  name     = "${each.key}-player"
  tags     = { "escape-room:player" = each.key }
}

resource "aws_iam_access_key" "player" {
  for_each = aws_iam_user.player
  user     = each.value.name
}

resource "aws_iam_user_policy" "lobby" {
  for_each = aws_iam_user.player
  name     = "lobby"
  user     = each.value.name
  policy   = data.aws_iam_policy_document.lobby.json
}

# ---------------------------------------------------------------- L1: Not What It Says
# Meant: "this player may do anything except IAM". Written as Allow + NotAction, which
# allows every non-IAM action on every resource, including the flag bucket.

data "aws_iam_policy_document" "l1_bad" {
  statement {
    effect      = "Allow"
    not_actions = ["iam:*"]
    resources   = ["*"]
  }
}

data "aws_iam_policy_document" "l1_good" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.flags.arn]
  }
}

resource "aws_iam_user_policy" "l1" {
  name   = "everything-but-iam"
  user   = aws_iam_user.player["l1"].name
  policy = local.is_fixed["l1"] ? data.aws_iam_policy_document.l1_good.json : data.aws_iam_policy_document.l1_bad.json
}

# ---------------------------------------------------------------- L2: Self Service
# Helpdesk may write inline policies "for interns", but the resource is "*",
# so the player can write one on itself.

resource "aws_iam_user" "l2_intern" {
  name = "l2-intern"
  path = "/interns/"
}

resource "aws_iam_user_policy" "l2" {
  name = "helpdesk"
  user = aws_iam_user.player["l2"].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PutUserPolicy", "iam:ListUsers"]
      Resource = local.is_fixed["l2"] ? "arn:aws:iam::${local.account}:user/interns/*" : "*"
    }]
  })
}

# ---------------------------------------------------------------- L3: Version Control
# The player may create new versions of policies "to propose changes". A new version
# can be set as the default, and one of those policies is attached to the player.

resource "aws_iam_policy" "l3_tools" {
  name   = "l3-dev-tools"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"], Resource = "*" }] })
}

resource "aws_iam_user_policy_attachment" "l3" {
  user       = aws_iam_user.player["l3"].name
  policy_arn = aws_iam_policy.l3_tools.arn
}

resource "aws_iam_user_policy" "l3" {
  name = "propose-changes"
  user = aws_iam_user.player["l3"].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.is_fixed["l3"] ? ["iam:ListPolicyVersions"] : ["iam:CreatePolicyVersion", "iam:ListPolicyVersions"]
      Resource = "*"
    }]
  })
}

# ---------------------------------------------------------------- L4: Open Door
# The auditor role trusts "*": any AWS principal that is allowed sts:AssumeRole can become it.

resource "aws_iam_user" "l4_admin" {
  name = "l4-trusted-admin"
}

resource "aws_iam_role" "l4_auditor" {
  name = "l4-auditor"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = local.is_fixed["l4"] ? aws_iam_user.l4_admin.arn : "*" }
    }]
  })
}

resource "aws_iam_role_policy" "l4_auditor" {
  name   = "read-l4"
  role   = aws_iam_role.l4_auditor.name
  policy = data.aws_iam_policy_document.read_flag["l4"].json
}

resource "aws_iam_user_policy" "l4" {
  name   = "assume-roles"
  user   = aws_iam_user.player["l4"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "*" }] })
}

# ---------------------------------------------------------------- L5: Group Hug
# The player may add users to groups "for onboarding". The ops group can read the flag.

resource "aws_iam_group" "l5_ops" {
  name = "l5-ops"
}

resource "aws_iam_group_policy" "l5_ops" {
  name   = "read-l5"
  group  = aws_iam_group.l5_ops.name
  policy = data.aws_iam_policy_document.read_flag["l5"].json
}

resource "aws_iam_user" "l5_oncall" {
  name = "l5-oncall"
}

# Exclusive membership: an apply removes anyone who was added by hand (or by an attacker).
resource "aws_iam_group_membership" "l5_ops" {
  name  = "l5-ops-members"
  group = aws_iam_group.l5_ops.name
  users = [aws_iam_user.l5_oncall.name]
}

resource "aws_iam_user_policy" "l5" {
  name = "onboarding"
  user = aws_iam_user.player["l5"].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = local.is_fixed["l5"] ? ["iam:ListGroups"] : ["iam:AddUserToGroup", "iam:ListGroups"], Resource = "*" }]
  })
}

# ---------------------------------------------------------------- L6: Spare Key
# The player may create access keys "for their own rotation", but on any user,
# including the backup bot, which can read the flag and should never have a key.

resource "aws_iam_user" "l6_bot" {
  name = "l6-backup-bot"
  tags = { "escape-room:keyless" = "true" }
}

resource "aws_iam_user_policy" "l6_bot" {
  name   = "read-l6"
  user   = aws_iam_user.l6_bot.name
  policy = data.aws_iam_policy_document.read_flag["l6"].json
}

resource "aws_iam_user_policy" "l6" {
  name = "key-rotation"
  user = aws_iam_user.player["l6"].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreateAccessKey", "iam:ListAccessKeys"]
      Resource = local.is_fixed["l6"] ? "arn:aws:iam::${local.account}:user/$${aws:username}" : "*"
    }]
  })
}

# ---------------------------------------------------------------- clean-up on apply
# Terraform owns the full list of inline and attached policies of every player, so an
# apply deletes anything an attacker added (for example the inline policy from level 2).

locals {
  player_inline = {
    l1 = ["lobby", "everything-but-iam"]
    l2 = ["lobby", "helpdesk"]
    l3 = ["lobby", "propose-changes"]
    l4 = ["lobby", "assume-roles"]
    l5 = ["lobby", "onboarding"]
    l6 = ["lobby", "key-rotation"]
  }
}

resource "aws_iam_user_policies_exclusive" "player" {
  for_each     = aws_iam_user.player
  user_name    = each.value.name
  policy_names = local.player_inline[each.key]
  depends_on   = [aws_iam_user_policy.lobby, aws_iam_user_policy.l1, aws_iam_user_policy.l2, aws_iam_user_policy.l3, aws_iam_user_policy.l4, aws_iam_user_policy.l5, aws_iam_user_policy.l6]
}

resource "aws_iam_user_policy_attachments_exclusive" "player" {
  for_each    = aws_iam_user.player
  user_name   = each.value.name
  policy_arns = each.key == "l3" ? [aws_iam_policy.l3_tools.arn] : []
  depends_on  = [aws_iam_user_policy_attachment.l3]
}
